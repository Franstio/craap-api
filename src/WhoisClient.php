<?php
declare(strict_types=1);

/** Minimal WHOIS client (port 43). Never returns raw WHOIS text (may contain personal data). */
final class WhoisClient
{
    private const MULTI_LEVEL_SUFFIXES = [
        'co.id','or.id','go.id','ac.id','web.id','sch.id','my.id','biz.id','desa.id','mil.id','net.id','ponpes.id',
        'co.uk','org.uk','ac.uk','gov.uk','com.au','net.au','org.au','co.nz','co.jp','co.in','com.sg','com.my',
        'com.br','co.za','com.cn','com.hk','com.tw',
    ];
    private const FALLBACK_SERVERS = [
        'id'  => 'whois.id',
        'com' => 'whois.verisign-grs.com',
        'net' => 'whois.verisign-grs.com',
        'org' => 'whois.publicinterestregistry.org',
    ];
    private static array $serverCache = [];

    public static function registrableDomain(string $host): string
    {
        $labels = explode('.', strtolower(trim($host, '.')));
        if (count($labels) <= 2) return implode('.', $labels);
        $lastTwo = implode('.', array_slice($labels, -2));
        $take = in_array($lastTwo, self::MULTI_LEVEL_SUFFIXES, true) ? 3 : 2;
        return implode('.', array_slice($labels, -$take));
    }

    public function lookup(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return $this->result('not_applicable', 'Tidak berlaku (alamat IP)', $host);
        }

        $domain = self::registrableDomain($host);
        $tld = substr($domain, strrpos($domain, '.') + 1);

        try {
            $server = $this->serverFor($tld);
            if ($server === null) {
                return $this->result('unavailable', 'WHOIS tidak tersedia', $domain, null, 'Server WHOIS untuk TLD ini tidak ditemukan.');
            }
            $raw = $this->query($server, $domain);

            // Thin registries (e.g. .com) point to the registrar's own WHOIS server.
            if (preg_match('/Registrar WHOIS Server:\s*([a-z0-9.-]+)/i', $raw, $m)
                && strtolower($m[1]) !== $server) {
                try {
                    $raw2 = $this->query(strtolower($m[1]), $domain);
                    if (trim($raw2) !== '' && !$this->looksNotFound($raw2)) {
                        $raw = $raw . "\n" . $raw2;
                        $server = strtolower($m[1]);
                    }
                } catch (Throwable) { /* keep registry answer */ }
            }
        } catch (Throwable $e) {
            return $this->result('unavailable', 'WHOIS tidak tersedia', $domain, null, $e instanceof ApiException ? $e->getMessage() : 'Koneksi ke server WHOIS gagal.');
        }

        $f = $this->parse($raw);
        $found = $f['created_at'] || $f['registrar'] || preg_match('/^\s*domain name:/im', $raw);

        if (!$found) {
            return $this->looksNotFound($raw)
                ? $this->result('not_found', 'Domain tidak terdaftar', $domain, $server)
                : $this->result('unknown', 'Respons WHOIS tidak dikenali', $domain, $server);
        }

        $age = $f['created_at'] ? (int) floor((time() - strtotime($f['created_at'])) / 86400) : null;
        $flags = [];
        if ($age !== null && $age < 180) $flags[] = 'recently_registered';
        if ($f['expires_at'] && strtotime($f['expires_at']) < time()) $flags[] = 'expired';

        return $this->result('registered', 'Terdaftar', $domain, $server, null, $f + ['age_days' => $age, 'flags' => $flags]);
    }

    private function result(string $status, string $label, string $domain, ?string $server = null, ?string $error = null, array $extra = []): array
    {
        return array_merge([
            'status' => $status, 'label' => $label, 'domain' => $domain, 'whois_server' => $server,
            'registrar' => null, 'created_at' => null, 'updated_at' => null, 'expires_at' => null,
            'age_days' => null, 'name_servers' => [], 'domain_status' => [], 'flags' => [], 'error' => $error,
        ], $extra);
    }

    private function serverFor(string $tld): ?string
    {
        if (isset(self::$serverCache[$tld])) return self::$serverCache[$tld];
        $server = null;
        try {
            $raw = $this->query('whois.iana.org', $tld);
            if (preg_match('/^\s*(?:refer|whois):\s*([a-z0-9.-]+)\s*$/mi', $raw, $m)) {
                $server = strtolower($m[1]);
            }
        } catch (Throwable) { /* fall through to fallback map */ }
        $server ??= self::FALLBACK_SERVERS[$tld] ?? null;
        return self::$serverCache[$tld] = $server;
    }

    private function query(string $server, string $q): string
    {
        if (!preg_match('/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/i', $server)) {
            throw new ApiException(502, 'whois_bad_server', 'Server WHOIS tidak valid.');
        }
        $ips = NetGuard::resolvePublicIps($server);
        $addr = str_contains($ips[0], ':') ? "[{$ips[0]}]" : $ips[0];

        $fp = @stream_socket_client("tcp://$addr:43", $errno, $errstr, 5);
        if (!$fp) throw new ApiException(502, 'whois_unreachable', 'Server WHOIS tidak dapat dihubungi.');
        stream_set_timeout($fp, 6);
        fwrite($fp, $q . "\r\n");

        $out = '';
        while (!feof($fp) && strlen($out) < 65536) {
            $chunk = fread($fp, 4096);
            if ($chunk === false || $chunk === '') break;
            $out .= $chunk;
        }
        fclose($fp);
        return $out;
    }

    private function looksNotFound(string $raw): bool
    {
        return (bool) preg_match('/(no match|not found|no data found|no entries found|status:\s*free|domain is available|is available for registration)/i', $raw);
    }

    private function parse(string $raw): array
    {
        $out = ['registrar' => null, 'created_at' => null, 'updated_at' => null, 'expires_at' => null,
                'name_servers' => [], 'domain_status' => []];

        foreach (preg_split('/\r?\n/', $raw) as $line) {
            if (!preg_match('/^\s*([A-Za-z][A-Za-z0-9 \/_-]*?)\s*:\s*(.+?)\s*$/', $line, $m)) continue;
            $key = strtolower($m[1]);
            $val = $m[2];

            if (in_array($key, ['registrar', 'sponsoring registrar'], true)) {
                $out['registrar'] ??= $val;
            } elseif (in_array($key, ['creation date', 'created', 'created on', 'registered on', 'domain registration date', 'registration time'], true)) {
                $out['created_at'] ??= $this->date($val);
            } elseif (in_array($key, ['updated date', 'last updated', 'last modified', 'last update', 'changed'], true)) {
                $out['updated_at'] ??= $this->date($val);
            } elseif (in_array($key, ['registry expiry date', 'registrar registration expiration date', 'expiry date', 'expiration date', 'expires on', 'paid-till'], true)) {
                $out['expires_at'] ??= $this->date($val);
            } elseif (in_array($key, ['name server', 'nserver', 'nameserver'], true)) {
                $out['name_servers'][] = strtolower(explode(' ', $val)[0]);
            } elseif (in_array($key, ['domain status', 'status'], true)) {
                $out['domain_status'][] = explode(' ', $val)[0];
            }
        }
        $out['name_servers']  = array_values(array_unique($out['name_servers']));
        $out['domain_status'] = array_values(array_unique($out['domain_status']));
        return $out;
    }

    private function date(string $v): ?string
    {
        $t = strtotime(trim(preg_replace('/\s*\(.*\)\s*$/', '', $v)));
        return $t ? gmdate('c', $t) : null;
    }
}
