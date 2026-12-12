<?php
declare(strict_types=1);

/** SSRF protection: only public IP addresses may be contacted by the server. */
final class NetGuard
{
    /** @return string[] public IPs for the host (IPv4 first). Throws ApiException otherwise. */
    public static function resolvePublicIps(string $host): array
    {
        $host = trim($host, '[]');
        $ips = [];

        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $ips[] = $host;
        } else {
            $records = @dns_get_record($host, DNS_A | DNS_AAAA) ?: [];
            foreach ($records as $r) {
                if (isset($r['ip']))   $ips[] = $r['ip'];
                if (isset($r['ipv6'])) $ips[] = $r['ipv6'];
            }
        }

        if (!$ips) {
            throw new ApiException(422, 'dns_unresolved', 'Domain tidak dapat di-resolve (DNS tidak ditemukan).');
        }

        foreach ($ips as $ip) {
            $isPublic = filter_var(
                $ip,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            );
            if ($isPublic === false) {
                throw new ApiException(422, 'blocked_host', 'Alamat jaringan privat atau internal tidak diperbolehkan.');
            }
        }

        usort($ips, fn($a, $b) => str_contains($a, ':') <=> str_contains($b, ':')); // IPv4 first
        return array_values(array_unique($ips));
    }
}
