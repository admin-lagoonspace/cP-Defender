<?php

/**
 * The first question of every request to the standalone panel, asked by its
 * router before anything else is loaded: may this request come in?
 *
 * From this machine, the name must be localhost or 127.0.0.1: a page elsewhere
 * may point a name of its own at 127.0.0.1 and have the browser ask. From
 * another machine, nothing once the panel has moved.
 * Without panel.json the installation has not been moved yet and everything
 * stays as it was. No database, no session, no header from the visitor is
 * trusted for the address.
 */
class PanelAccessGate
{
    public static function isLoopback(string $ip): bool
    {
        if (stripos($ip, '::ffff:') === 0) { $ip = substr($ip, 7); }
        return $ip === '::1' || strpos($ip, '127.') === 0;
    }

    /**
     * Who is asking, for the sign-in limit: the address, or on this machine the
     * account that opened the connection ("uid:0" for root, which is how an SSH
     * tunnel as root arrives). From the kernel's socket table, not from anything
     * the visitor sends. Unknown stays the address.
     */
    public static function who(string $remote, int $remotePort, int $localPort, string $local = ''): string
    {
        if (!self::isLoopback($remote) || $remotePort <= 0 || $localPort <= 0) { return $remote; }
        // Only an open connection (01): a closed one (TIME_WAIT) is listed as
        // root's, whoever made it. php -S does not give the address it was
        // reached on, so without it the client end and our port must match,
        // and every match must belong to the same account.
        $port = sprintf(':%04X', $localPort);
        $uids = [];
        foreach (['/proc/net/tcp' => false, '/proc/net/tcp6' => true] as $t => $six) {
            $mine = self::procAddr($remote, $remotePort, $six);
            $ours = $local === '' ? '' : self::procAddr($local, $localPort, $six);
            if ($mine === '' || ($local !== '' && $ours === '')) { continue; }
            $h = @fopen($t, 'r');
            if ($h === false) { continue; }
            for ($n = 0; $n < 100000 && ($l = fgets($h, 512)) !== false; $n++) {
                $f = preg_split('/\s+/', trim($l));
                if (count($f) > 7 && $f[1] === $mine && $f[3] === '01'
                    && ($ours !== '' ? $f[2] === $ours : substr($f[2], -5) === $port)) {
                    $uids[(int) $f[7]] = true;
                }
            }
            fclose($h);
        }
        return count($uids) === 1 ? 'uid:' . key($uids) : $remote;
    }

    /** An address and port as /proc/net/tcp(6) writes them, or '' if it cannot be one there. */
    private static function procAddr(string $ip, int $port, bool $six): string
    {
        if (stripos($ip, '::ffff:') === 0 && strpos($ip, '.') !== false) { $ip = substr($ip, 7); }
        $b = @inet_pton($ip);
        if ($b === false) { return ''; }
        if (strlen($b) === 4 && $six) { $b = str_repeat("\0", 10) . "\xff\xff" . $b; }
        if (strlen($b) === 16 && !$six) { return ''; }
        $hex = '';
        foreach (str_split($b, 4) as $w) { $hex .= strtoupper(bin2hex(strrev($w))); }
        return $hex . sprintf(':%04X', $port);
    }

    /** '' = come in; otherwise the text of the refusal. */
    public static function refusal(string $stateFile, string $remote, string $host, ?int $now = null): string
    {
        $now = $now ?? time();
        if (self::isLoopback($remote)) {
            if (!preg_match('/^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$/Di', $host)) {
                return 'This address is not the panel. Open http://localhost:31150/ through the SSH tunnel.';
            }
            return '';
        }
        $s = is_file($stateFile) ? json_decode((string) @file_get_contents($stateFile), true) : null;
        if (!is_array($s) || ($s['listen'] ?? '') !== 'local') { return ''; }
        return 'The panel is reached through an SSH tunnel.';
    }
}
