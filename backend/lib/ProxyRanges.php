<?php
/**
 * ServerScrub — addresses that are a proxy, not a visitor.
 *
 * WHY THIS EXISTS
 * ---------------
 * FROM A LIVE SERVER. Two Cloudflare edge addresses were sitting in
 * /etc/csf/csf.deny with our name on them:
 *
 *     104.21.83.159   Mon Oct 26 18:45
 *     172.67.178.100  Tue Oct 27 06:30
 *
 * A site on that server sits behind Cloudflare. Its logs record the Cloudflare
 * EDGE as the client, because the real address only ever arrives in a header.
 * So the brute-force sweep counted every failed login that came through that
 * edge as one attacker, crossed the threshold, and blocked the proxy.
 *
 * That is wrong twice over. The attacker simply returns through a different
 * edge address, of which there are thousands -- so the block achieves nothing.
 * And every genuine visitor routed through those two edges is now dropped: the
 * site is down for a slice of its audience, with nothing in that site's own
 * logs to explain it, because the requests never reach the server at all.
 *
 * Blocking a shared proxy is never the right answer. Either the real client is
 * recoverable from the log line, in which case act on THAT, or it is not, in
 * which case the honest outcome is to decline and say why -- not to drop the
 * proxy and call it a block.
 *
 * MAINTAINING THE LIST
 * --------------------
 * A static copy, deliberately. The alternative is fetching
 * https://www.cloudflare.com/ips-v4 on the blocking path, which puts a network
 * round trip -- and a failure mode -- between an attack and the response to it.
 * These ranges change very rarely; Cloudflare has announced every change years
 * in advance. Only ranges that are certain belong here: a wrong entry here is
 * an attacker this product will not block, which is worse than an omission.
 */

class ProxyRanges
{
    /**
     * Cloudflare, https://www.cloudflare.com/ips/ — verified against the two
     * addresses above: 104.21.83.159 falls in 104.16.0.0/13 and
     * 172.67.178.100 in 172.64.0.0/13.
     */
    public const CLOUDFLARE = [
        '173.245.48.0/20',  '103.21.244.0/22', '103.22.200.0/22',
        '103.31.4.0/22',    '141.101.64.0/18', '108.162.192.0/18',
        '190.93.240.0/20',  '188.114.96.0/20', '197.234.240.0/22',
        '198.41.128.0/17',  '162.158.0.0/15',  '104.16.0.0/13',
        '104.24.0.0/14',    '172.64.0.0/13',   '131.0.72.0/22',
        '2400:cb00::/32',   '2606:4700::/32',  '2803:f800::/32',
        '2405:b500::/32',   '2405:8100::/32',  '2a06:98c0::/29',
        '2c0f:f248::/32',
    ];

    /** name => ranges. Adding a provider is adding one entry here. */
    public static function providers(): array
    {
        return ['Cloudflare' => self::CLOUDFLARE];
    }

    /**
     * Which provider owns this address, or null if none does.
     *
     * @return string|null e.g. "Cloudflare"
     */
    public static function nameFor(string $ip): ?string
    {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) { return null; }
        foreach (self::providers() as $name => $ranges) {
            foreach ($ranges as $cidr) {
                if (self::inRange($ip, $cidr)) { return $name; }
            }
        }
        return null;
    }

    /** Do these two ranges (or addresses) share an address? */
    public static function overlap(string $a, string $b): bool
    {
        return self::inRange(explode('/', $a, 2)[0], $b) || self::inRange(explode('/', $b, 2)[0], $a);
    }

    /** The proxy whose ranges overlap this one, or null (range blocks, SERV-183). */
    public static function rangeName(string $cidr): ?string
    {
        foreach (self::providers() as $name => $ranges) {
            foreach ($ranges as $r) {
                if (self::overlap($r, $cidr)) { return $name; }
            }
        }
        return null;
    }

    /** True when the address belongs to any known shared proxy. */
    public static function isProxy(string $ip): bool
    {
        return self::nameFor($ip) !== null;
    }

    /**
     * Is $ip inside $cidr?
     *
     * Compares packed bytes, so one implementation covers IPv4 and IPv6 and
     * neither needs the 32-bit arithmetic that silently misbehaves on a /13.
     * An address and a range of different families never match.
     */
    public static function inRange(string $ip, string $cidr): bool
    {
        if (strpos($cidr, '/') === false) { return $ip === $cidr; }
        [$net, $bits] = explode('/', $cidr, 2);
        $bits = (int) $bits;

        $a = @inet_pton($ip);
        $b = @inet_pton($net);
        if ($a === false || $b === false) { return false; }
        if (strlen($a) !== strlen($b)) { return false; }   // v4 vs v6
        if ($bits < 0 || $bits > strlen($a) * 8) { return false; }

        $whole = intdiv($bits, 8);
        $rest  = $bits % 8;
        if ($whole > 0 && strncmp($a, $b, $whole) !== 0) { return false; }
        if ($rest === 0) { return true; }

        $mask = chr((0xFF << (8 - $rest)) & 0xFF);
        return (($a[$whole] & $mask) === ($b[$whole] & $mask));
    }

    /**
     * The visitor a proxy recorded on a log line, or null.
     *
     * Call it only for a line whose connecting address (its first field) is a
     * proxy you trust. X-Forwarded-For grows at the end: each proxy adds the
     * address it saw, and everything before that came from the client. So the
     * last entry is the visitor, or the one before it when our own web server
     * added the connecting proxy last. This used to be the FIRST entry, which
     * let anyone behind Cloudflare choose the address we blocked.
     *
     * The request line, referrer and user agent are quoted fields too, and the
     * client writes all of them: only fields after those are read. Fields are
     * told by content, because log formats differ; one without the header
     * yields nothing. Two fields that disagree yield nothing either.
     *
     * A hop that is not an address is passed over, never believed. Only the
     * hops the proxy added are needed, and those must be addresses.
     */
    /**
     * X-Forwarded-For split into hops, furthest first. Each is an address,
     * without a port, or null where the text is not one: kept in place, so a
     * reader can tell a hop the proxy added from what the client wrote first.
     * Bounded: at most the last 64 hops of the first 8 KB.
     *
     * @return array<int,string|null>
     */
    public static function hops(string $header): array
    {
        $out = [];
        foreach (array_slice(explode(',', substr($header, -8192)), -64) as $t) {
            $t = trim($t);
            if (preg_match('/^\[([0-9A-Fa-f:.]+)\](?::\d+)?$/D', $t, $m)) { $t = $m[1]; }
            elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/D', $t, $m)) { $t = $m[1]; }
            $out[] = filter_var($t, FILTER_VALIDATE_IP) !== false ? $t : null;
        }
        return $out;
    }

    public static function clientFromLine(string $line): ?string
    {
        // Apache writes a quote inside a field as \", so it does not end one.
        if (!preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $line, $m)) { return null; }
        $from = @inet_pton((string) strtok($line, ' '));
        $found = null;
        foreach (array_slice($m[1], 3) as $field) {
            $hops = self::hops($field);
            // One without any address is some other quoted field.
            if (!array_filter($hops)) { continue; }
            $ip = array_pop($hops);
            if ($ip !== null && $hops && $from !== false && inet_pton($ip) === $from) { $ip = array_pop($hops); }
            if ($ip === null) { continue; }
            // Another proxy, or this network: who is behind it is not known.
            if (self::isProxy($ip) || filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) { continue; }
            if ($found !== null && $found !== $ip) { return null; }
            $found = $ip;
        }
        return $found;
    }
}
