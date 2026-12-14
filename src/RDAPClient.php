<?php
declare(strict_types=1);

/**
 * RDAP client (HTTPS on port 443). Drop-in replacement for WhoisClient::lookup():
 * returns the same array shape. Only registrar/dates/name servers/status are kept;
 * registrant (personal) data is never returned.
 * Needs WhoisClient.php, NetGuard.php and ApiException.php to stay in src/.
 */
final class RDAPClient
{
    private const BOOTSTRAP_URL = 'https://data.iana.org/rdap/dns.json';
    private const BOOTSTRAP_TTL = 86400; // seconds
    private const GENERIC_HOST  = 'rdap.org';
    private const FALLBACK_SERVERS = [
        'com' => ['https://rdap.verisign.com/com/v1/'],
        'net' => ['https://rdap.verisign.com/net/v1/'],
        'org' => ['https://rdap.publicinterestregistry.org/rdap/'],
    ];
    private static ?array $bootstrap = null;

    public function lookup(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return $this->result('not_applicable', 'Tidak berlaku (alamat IP)', $host);
        }

        $domain = WhoisClient::registrableDomain($host);
        if (!preg_match('/^[a-z0-9-]+(\.[a-z0-9-]+)+$/', $domain)) {
            return $this->result('unavailable', 'RDAP tidak tersedia', $domain, null, 'Nama domain tidak valid untuk RDAP.');
        }
        $tld = substr($domain, strrpos($domain, '.') + 1);

        $bases = $this->serversFor($tld);
        $bases[] = 'https://' . self::GENERIC_HOST . '/';   // last resort: public RDAP redirector
        $error = 'Server RDAP tidak dapat dihubungi.';

        foreach (array_values(array_unique($bases)) as $base) {
            try {
                [$code, $body, $server] = $this->get(rtrim($base, '/') . '/domain/' . $domain);
            } catch (Throwable $e) {
                $error = $e instanceof ApiException ? $e->getMessage() : $error;
                continue;
            }

            if ($code === 404) {
                if ($server !== self::GENERIC_HOST) {      // answer came from the authoritative server
                    return $this->result('not_found', 'Domain tidak terdaftar', $domain, $server);
                }
                $error = 'RDAP untuk TLD ini tidak tersedia.';
                continue;
            }
            if ($code !== 200) {
                $error = "Server RDAP mengembalikan HTTP $code.";
                continue;
            }

            $json = json_decode($body, true);
            if (!is_array($json) || (($json['objectClassName'] ?? '') !== 'domain' && empty($json['ldhName']))) {
                return $this->result('unknown', 'Respons RDAP tidak dikenali', $domain, $server);
            }

            $f = $this->extract($json);
            $age = $f['created_at'] ? (int) floor((time() - strtotime($f['created_at'])) / 86400) : null;
            $flags = [];
            if ($age !== null && $age < 180) $flags[] = 'recently_registered';
            if ($f['expires_at'] && strtotime($f['expires_at']) < time()) $flags[] = 'expired';

            return $this->result('registered', 'Terdaftar', $domain, $server, null, $f + ['age_days' => $age, 'flags' => $flags]);
        }

        return $this->result('unavailable', 'RDAP tidak tersedia', $domain, null, $error);
    }

    private function result(string $status, string $label, string $domain, ?string $server = null, ?string $error = null, array $extra = []): array
    {
        return array_merge([
            'status' => $status, 'label' => $label, 'domain' => $domain, 'whois_server' => $server, 'source' => 'rdap',
            'registrar' => null, 'created_at' => null, 'updated_at' => null, 'expires_at' => null,
            'age_days' => null, 'name_servers' => [], 'domain_status' => [], 'flags' => [], 'error' => $error,
        ], $extra);
    }

    /** Pulls only non-personal fields from an RDAP domain object. */
    private function extract(array $j): array
    {
        $out = ['registrar' => null, 'created_at' => null, 'updated_at' => null, 'expires_at' => null,
                'name_servers' => [], 'domain_status' => []];

        foreach ($j['events'] ?? [] as $e) {
            $action = strtolower((string) ($e['eventAction'] ?? ''));
            $date = $this->date((string) ($e['eventDate'] ?? ''));
            if ($action === 'registration')      $out['created_at'] ??= $date;
            elseif ($action === 'last changed')  $out['updated_at'] ??= $date;
            elseif ($action === 'expiration')    $out['expires_at'] ??= $date;
        }

        foreach ($j['entities'] ?? [] as $en) {
            if (in_array('registrar', $en['roles'] ?? [], true)) {
                $out['registrar'] ??= $this->vcardName($en['vcardArray'] ?? null);
            }
        }

        foreach ($j['nameservers'] ?? [] as $ns) {
            if (!empty($ns['ldhName'])) $out['name_servers'][] = strtolower((string) $ns['ldhName']);
        }
        foreach ($j['status'] ?? [] as $s) {   // "client transfer prohibited" -> "clientTransferProhibited" (same style as WHOIS)
            $out['domain_status'][] = lcfirst(str_replace(' ', '', ucwords((string) $s)));
        }

        $out['name_servers']  = array_values(array_unique($out['name_servers']));
        $out['domain_status'] = array_values(array_unique($out['domain_status']));
        return $out;
    }

    private function vcardName(mixed $vcard): ?string
    {
        foreach ($vcard[1] ?? [] as $prop) {
            if (($prop[0] ?? '') === 'fn' && isset($prop[3]) && is_string($prop[3]) && $prop[3] !== '') return $prop[3];
        }
        return null;
    }

    private function date(string $v): ?string
    {
        $t = strtotime($v);
        return $t ? gmdate('c', $t) : null;
    }

    /** RDAP base URLs (https only) for a TLD, from the IANA bootstrap file (cached 24 h in the temp dir). */
    private function serversFor(string $tld): array
    {
        return $this->bootstrap()[$tld] ?? self::FALLBACK_SERVERS[$tld] ?? [];
    }

    private function bootstrap(): array
    {
        if (self::$bootstrap !== null) return self::$bootstrap;

        $cache = sys_get_temp_dir() . '/craap_rdap_dns.json';
        $json = null;
        if (is_file($cache) && time() - (int) filemtime($cache) < self::BOOTSTRAP_TTL) {
            $json = @file_get_contents($cache) ?: null;
        }
        if ($json === null) {
            try {
                [$code, $body] = $this->get(self::BOOTSTRAP_URL, 2097152);
                if ($code === 200) { $json = $body; @file_put_contents($cache, $body, LOCK_EX); }
            } catch (Throwable) { /* use fallback servers */ }
        }

        $map = [];
        $data = $json !== null ? json_decode($json, true) : null;
        foreach ($data['services'] ?? [] as $svc) {
            $urls = array_values(array_filter($svc[1] ?? [], fn($u) => is_string($u) && str_starts_with($u, 'https://')));
            if (!$urls) continue;
            foreach ($svc[0] ?? [] as $t) $map[strtolower((string) $t)] = $urls;
        }
        return self::$bootstrap = $map;
    }

    /**
     * HTTPS GET with SSRF protection: every hop must resolve to public IPs and is pinned to the validated IP.
     * @return array{0:int,1:string,2:string} status code, body, host that answered
     */
    private function get(string $url, int $maxBytes = 524288): array
    {
        for ($hop = 0; $hop < 4; $hop++) {
            $p = parse_url($url);
            $host = strtolower((string) ($p['host'] ?? ''));
            if (($p['scheme'] ?? '') !== 'https' || !preg_match('/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/', $host) || (($p['port'] ?? 443) !== 443)) {
                throw new ApiException(502, 'rdap_bad_url', 'URL RDAP tidak valid.');
            }
            $ip = NetGuard::resolvePublicIps($host)[0];
            if (str_contains($ip, ':')) $ip = "[$ip]";

            $location = null;
            $body = '';
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_TIMEOUT        => 8,
                CURLOPT_USERAGENT      => 'CRAAP-Web-Assistant/1.0 (RDAP check)',
                CURLOPT_HTTPHEADER     => ['Accept: application/rdap+json, application/json'],
                CURLOPT_PROTOCOLS      => CURLPROTO_HTTPS,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_RESOLVE        => ["$host:443:$ip"],
                CURLOPT_HEADERFUNCTION => function ($c, $h) use (&$location) {
                    if (stripos($h, 'location:') === 0) $location = trim(substr($h, 9));
                    return strlen($h);
                },
                CURLOPT_WRITEFUNCTION  => function ($c, $d) use (&$body, $maxBytes) {
                    $body .= $d;
                    return strlen($body) > $maxBytes ? 0 : strlen($d);
                },
            ]);
            curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $failed = curl_errno($ch) !== 0 && $code === 0;
            curl_close($ch);

            if ($failed) throw new ApiException(502, 'rdap_unreachable', 'Server RDAP tidak dapat dihubungi.');
            if (in_array($code, [301, 302, 303, 307, 308], true) && $location) {
                $url = str_starts_with($location, '/') ? "https://$host$location" : $location;
                continue;
            }
            return [$code, $body, $host];
        }
        throw new ApiException(502, 'rdap_redirects', 'Terlalu banyak pengalihan RDAP.');
    }
}
