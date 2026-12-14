<?php
declare(strict_types=1);

/** Technical audit of a URL: HTTPS status, SSL/TLS certificate, WHOIS and domain structure. */
final class UrlInspector
{
    private const MAX_REDIRECTS = 5;
    private const SUSPICIOUS_TLDS = ['xyz','top','click','tk','ml','ga','cf','gq','icu','buzz','work','rest','cyou','monster','sbs'];

    // public function __construct(private WhoisClient $whois) {}
    public function __construct(private RDAPClient|WhoisClient $whois) {}

    public function inspect(string $raw): array
    {
        $n = $this->normalize($raw);
        $ips = NetGuard::resolvePublicIps($n['host']);

        $https  = $this->checkHttps($n['url']);
        $ssl    = $this->checkSsl($n['host'], $ips);
        $whois  = $this->whois->lookup($n['host']);
        $domain = $this->analyzeDomain($n['host']);
        $score  = $this->score($https, $ssl, $whois, $domain);

        return [
            'input'            => ['url' => $n['url'], 'host' => $n['host'], 'scheme_assumed' => $n['scheme_assumed']],
            'https'            => $https,
            'ssl'              => $ssl,
            'whois'            => $whois,
            'domain_structure' => $domain,
            'technical_score'  => $score,
            'summary'          => $this->summary($https, $ssl, $whois, $domain),
            'checked_at'       => gmdate('c'),
        ];
    }

    // ---------------------------------------------------------------- input

    private function normalize(string $raw): array
    {
        $raw = trim($raw);
        if ($raw === '' || strlen($raw) > 2048) {
            throw new ApiException(422, 'invalid_url', 'Tautan kosong atau terlalu panjang.');
        }
        $assumed = false;
        if (!preg_match('#^[a-z][a-z0-9+.-]*://#i', $raw)) {
            $raw = 'http://' . $raw;      // no scheme given: start from http and see if it upgrades to https
            $assumed = true;
        }

        $p = parse_url($raw);
        $scheme = strtolower($p['scheme'] ?? '');
        if ($p === false || !in_array($scheme, ['http', 'https'], true) || empty($p['host'])) {
            throw new ApiException(422, 'invalid_url', 'Tautan tidak valid. Gunakan format http:// atau https://.');
        }
        if (isset($p['user']) || isset($p['pass'])) {
            throw new ApiException(422, 'invalid_url', 'Tautan dengan kredensial tidak diperbolehkan.');
        }
        if (isset($p['port']) && !in_array((int) $p['port'], [80, 443], true)) {
            throw new ApiException(422, 'invalid_port', 'Hanya port 80 dan 443 yang diperbolehkan.');
        }

        $host = strtolower(rtrim(trim($p['host'], '[]'), '.'));
        if (preg_match('/[^\x20-\x7e]/', $host) && function_exists('idn_to_ascii')) {
            $host = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46) ?: $host;
        }
        $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;
        if (!$isIp && !preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/', $host)) {
            throw new ApiException(422, 'invalid_host', 'Nama domain tidak valid.');
        }

        $url = $scheme . '://' . ($isIp && str_contains($host, ':') ? "[$host]" : $host)
             . (isset($p['port']) ? ':' . $p['port'] : '')
             . ($p['path'] ?? '/')
             . (isset($p['query']) ? '?' . $p['query'] : '');

        return ['url' => $url, 'host' => $host, 'scheme_assumed' => $assumed];
    }

    // ---------------------------------------------------------------- HTTPS

    private function checkHttps(string $url): array
    {
        $chain = [];
        $current = $url;
        $status = null;
        $error = null;

        for ($hop = 0; $hop <= self::MAX_REDIRECTS; $hop++) {
            $p = parse_url($current);
            $host = strtolower(trim($p['host'] ?? '', '[]'));
            $port = $p['port'] ?? (($p['scheme'] ?? '') === 'https' ? 443 : 80);

            try {
                $ips = NetGuard::resolvePublicIps($host);
            } catch (ApiException $e) {
                $error = $e->getMessage();
                break;
            }

            $res = $this->request($current, $host, (int) $port, $ips[0]);
            $chain[] = ['url' => $current, 'status' => $res['status']];
            $status = $res['status'];

            if ($res['error'] && !$status) { $error = $res['error']; break; }

            if (in_array($status, [301, 302, 303, 307, 308], true) && $res['location']) {
                $next = $this->absolutize($current, $res['location']);
                $np = parse_url($next);
                if (!$np || !in_array(strtolower($np['scheme'] ?? ''), ['http', 'https'], true)
                    || (isset($np['port']) && !in_array((int) $np['port'], [80, 443], true))) {
                    $error = 'Pengalihan ke tujuan yang tidak diperbolehkan.';
                    break;
                }
                $current = $next;
                if ($hop === self::MAX_REDIRECTS) $error = 'Terlalu banyak pengalihan.';
                continue;
            }
            break;
        }

        $finalScheme = strtolower((string) parse_url($current, PHP_URL_SCHEME));
        $reachable = $status !== null && $status > 0 && $error === null;
        $active = $reachable && $finalScheme === 'https';
        $inputScheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));

        return [
            'status'               => $active ? 'active' : ($reachable ? 'inactive' : 'unreachable'),
            'label'                => $active ? 'Aktif' : ($reachable ? 'Tidak aktif' : 'Tidak dapat dijangkau'),
            'active'               => $active,
            'input_scheme'         => $inputScheme,
            'final_url'            => $current,
            'redirected_to_https'  => $active && $inputScheme === 'http',
            'http_status'          => $status,
            'redirect_chain'       => $chain,
            'error'                => $error,
        ];
    }

    private function request(string $url, string $host, int $port, string $ip): array
    {
        $attempt = function (bool $useGet) use ($url, $host, $port, $ip): array {
            $location = null;
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_NOBODY         => !$useGet,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_TIMEOUT        => 8,
                CURLOPT_USERAGENT      => 'CRAAP-Web-Assistant/1.0 (technical check)',
                CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_RESOLVE        => ["$host:$port:$ip"],   // pin to the validated IP (anti DNS-rebinding)
                CURLOPT_HEADERFUNCTION => function ($c, $h) use (&$location) {
                    if (stripos($h, 'location:') === 0) $location = trim(substr($h, 9));
                    return strlen($h);
                },
            ]);
            if ($useGet) {
                curl_setopt($ch, CURLOPT_RANGE, '0-0');
                $size = 0;
                curl_setopt($ch, CURLOPT_WRITEFUNCTION, function ($c, $d) use (&$size) {
                    $size += strlen($d);
                    return $size > 65536 ? 0 : strlen($d);
                });
            }
            curl_exec($ch);
            $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $err = curl_errno($ch) && $code === 0 ? curl_error($ch) : null;
            curl_close($ch);
            return ['status' => $code ?: null, 'location' => $location, 'error' => $err];
        };

        $r = $attempt(false);                                   // HEAD first
        if (in_array($r['status'], [400, 403, 405, 501], true)) {
            $r = $attempt(true);                                // some servers reject HEAD
        }
        return $r;
    }

    private function absolutize(string $base, string $loc): string
    {
        if (preg_match('#^[a-z][a-z0-9+.-]*://#i', $loc)) return $loc;
        $b = parse_url($base);
        $origin = $b['scheme'] . '://' . $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');
        if (str_starts_with($loc, '//')) return $b['scheme'] . ':' . $loc;
        if (str_starts_with($loc, '/'))  return $origin . $loc;
        $dir = rtrim(dirname($b['path'] ?? '/'), '/');
        return $origin . $dir . '/' . $loc;
    }

    // ---------------------------------------------------------------- SSL/TLS

    private function checkSsl(string $host, array $ips): array
    {
        $ip = $ips[0];
        $addr = str_contains($ip, ':') ? "[$ip]" : $ip;
        $ctxOpts = fn(bool $verify) => stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'verify_peer'       => $verify,
            'verify_peer_name'  => $verify,
            'peer_name'         => $host,
            'SNI_enabled'       => true,
            'SNI_server_name'   => $host,
        ]]);

        $verified = true;
        $fp = @stream_socket_client("ssl://$addr:443", $errno, $errstr, 6, STREAM_CLIENT_CONNECT, $ctxOpts(true));
        $reason = null;
        if (!$fp) {
            $verified = false;
            $reason = trim((string) $errstr) ?: null;
            // Retry without verification only to inspect why the certificate is rejected.
            $fp = @stream_socket_client("ssl://$addr:443", $e2, $s2, 6, STREAM_CLIENT_CONNECT, $ctxOpts(false));
            if (!$fp) {
                return $this->sslResult('unreachable', 'Tidak tersedia', false, ['error' => 'Koneksi TLS pada port 443 gagal.']);
            }
        }

        $params = stream_context_get_params($fp);
        $meta = stream_get_meta_data($fp);
        fclose($fp);

        $cert = $params['options']['ssl']['peer_certificate'] ?? null;
        $info = $cert ? openssl_x509_parse($cert) : false;
        if (!$info) {
            return $this->sslResult('unreachable', 'Tidak tersedia', false, ['error' => 'Sertifikat tidak dapat dibaca.']);
        }

        $from = (int) $info['validFrom_time_t'];
        $to   = (int) $info['validTo_time_t'];
        $now  = time();

        if ($to < $now)        { $status = 'expired';       $label = 'Kedaluwarsa'; }
        elseif ($from > $now)  { $status = 'not_yet_valid'; $label = 'Belum berlaku'; }
        elseif (!$verified)    { $status = 'untrusted';     $label = 'Tidak tepercaya'; }
        else                   { $status = 'valid';         $label = 'Berlaku'; }

        return $this->sslResult($status, $label, $status === 'valid', [
            'protocol'       => $meta['crypto']['protocol'] ?? null,
            'subject_cn'     => $info['subject']['CN'] ?? null,
            'issuer'         => $info['issuer']['O'] ?? ($info['issuer']['CN'] ?? null),
            'alt_names'      => $this->sanList($info['extensions']['subjectAltName'] ?? ''),
            'valid_from'     => gmdate('c', $from),
            'valid_to'       => gmdate('c', $to),
            'days_remaining' => (int) floor(($to - $now) / 86400),
            'error'          => $status === 'untrusted' ? ($reason ?? 'Sertifikat gagal diverifikasi (self-signed, rantai tidak lengkap, atau nama tidak cocok).') : null,
        ]);
    }

    private function sslResult(string $status, string $label, bool $valid, array $extra = []): array
    {
        return array_merge([
            'status' => $status, 'label' => $label, 'valid' => $valid,
            'protocol' => null, 'subject_cn' => null, 'issuer' => null, 'alt_names' => [],
            'valid_from' => null, 'valid_to' => null, 'days_remaining' => null, 'error' => null,
        ], $extra);
    }

    private function sanList(string $san): array
    {
        preg_match_all('/DNS:([^,\s]+)/', $san, $m);
        return array_slice($m[1] ?? [], 0, 20);
    }

    // ---------------------------------------------------------------- domain structure

    private function analyzeDomain(string $host): array
    {
        $flags = [];
        $add = function (string $code, string $msg, string $sev) use (&$flags) {
            $flags[] = ['code' => $code, 'severity' => $sev, 'message' => $msg];
        };

        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $add('ip_address', 'Situs memakai alamat IP, bukan nama domain.', 'high');
        } else {
            $reg = WhoisClient::registrableDomain($host);
            $regLabels = explode('.', $reg);
            $name = $regLabels[0];
            $tld = end($regLabels);
            $depth = count(explode('.', $host)) - count($regLabels);

            if (str_contains($host, 'xn--'))  $add('punycode', 'Domain memakai punycode (xn--), bisa menyamarkan karakter mirip.', 'medium');
            if ($depth >= 3)                  $add('deep_subdomain', "Subdomain berlapis ($depth tingkat).", 'medium');
            if (substr_count($name, '-') >= 3) $add('many_hyphens', 'Nama domain mengandung banyak tanda hubung.', 'medium');
            elseif (str_contains($name, '-'))  $add('hyphen', 'Nama domain mengandung tanda hubung.', 'low');
            if (preg_match_all('/\d/', $name) / max(strlen($name), 1) > 0.3) $add('many_digits', 'Nama domain banyak mengandung angka.', 'medium');
            if (strlen($name) > 30)           $add('long_name', 'Nama domain sangat panjang.', 'medium');
            if (in_array($tld, self::SUSPICIOUS_TLDS, true)) $add('risky_tld', "Ekstensi .$tld sering disalahgunakan situs spam.", 'medium');
        }

        $sev = array_column($flags, 'severity');
        if (in_array('high', $sev, true))       { $status = 'suspicious'; $label = 'Mencurigakan'; }
        elseif (in_array('medium', $sev, true)) { $status = 'review';     $label = 'Perlu dicek'; }
        elseif ($flags)                         { $status = 'review';     $label = 'Perlu dicek'; }
        else                                    { $status = 'ok';         $label = 'Aman'; }

        return ['status' => $status, 'label' => $label, 'flags' => $flags];
    }

    // ---------------------------------------------------------------- scoring & summary

    /** Technical score: HTTPS 30 + SSL 30 + domain structure 20 + WHOIS 20 = 100. */
    private function score(array $https, array $ssl, array $whois, array $domain): array
    {
        $h = $https['active'] ? 30 : 0;
        $s = $ssl['valid'] ? 30 : 0;
        $d = match ($domain['status']) { 'ok' => 20, 'review' => 10, default => 0 };
        $w = match ($whois['status']) {
            'registered' => in_array('recently_registered', $whois['flags'], true) || in_array('expired', $whois['flags'], true) ? 8 : 20,
            'unavailable', 'unknown', 'not_applicable' => 10,   // neutral: could not be determined
            default => 0,
        };
        $total = $h + $s + $d + $w;
        return ['percent' => $total, 'breakdown' => ['https' => $h, 'ssl' => $s, 'domain_structure' => $d, 'whois' => $w]];
    }

    private function summary(array $https, array $ssl, array $whois, array $domain): array
    {
        $lvl = fn(bool $good, bool $warn = false) => $good ? 'good' : ($warn ? 'warn' : 'bad');
        $age = $whois['age_days'];
        $whoisText = $whois['label'] . ($age !== null ? ' · ' . ($age >= 365 ? intdiv($age, 365) . ' tahun' : $age . ' hari') : '');

        return [
            ['key' => 'https',            'label' => 'HTTPS',                'value' => $https['label'],  'level' => $lvl($https['active'], $https['status'] === 'unreachable')],
            ['key' => 'ssl',              'label' => 'Sertifikat SSL/TLS',   'value' => $ssl['label'],    'level' => $lvl($ssl['valid'], $ssl['status'] === 'unreachable')],
            ['key' => 'domain_structure', 'label' => 'Struktur domain',      'value' => $domain['label'], 'level' => $lvl($domain['status'] === 'ok', $domain['status'] === 'review')],
            ['key' => 'whois',            'label' => 'Registrasi Domain (RDAP)',                'value' => $whoisText,       'level' => $lvl($whois['status'] === 'registered' && !$whois['flags'], in_array($whois['status'], ['registered', 'unavailable', 'unknown', 'not_applicable'], true))],
        ];
    }
}
