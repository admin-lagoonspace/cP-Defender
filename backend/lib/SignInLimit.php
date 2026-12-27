<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

/**
 * Failed sign-ins on the standalone panel slow down.
 *
 * Per address and per network (/24; IPv6 /48), longer with each failure, at
 * most a minute. Not per user name: one count for the name, shared by every
 * new address, let a bot that never stopped keep the owner out from anywhere
 * new (Shakaal 1, 16 Dec: not in after 30 minutes, with one bot address).
 * A try is counted BEFORE the password is looked at, in one transaction, so
 * that requests sent together do not each get a free one. During the wait the
 * request is refused at once and not held: the panel may be a single process.
 * Such a refusal does not make the wait longer.
 *
 * THE OWNER GETS IN. Somebody who keeps failing slows his own address and
 * network, not the owner's; an address the owner signed in from before is not
 * held by its network; and `serverscrub signin-limit clear` forgets everything.
 *
 * The address is the one of the connection. Behind a proxy that is the proxy's,
 * for everybody: a header could say anything.
 */
class SignInLimit
{
    const FREE     = 3;            // failures before the first wait, per address
    const FREE_NET = 10;           // and per network (/24, /48)
    const MAX_WAIT = 60;           // seconds
    const FORGET   = 3600;         // without a failure
    const KNOWN    = 30 * 86400;   // an address somebody signed in from
    const ROWS     = 5000;

    const UNCOUNTED_WAIT = 5;     // seconds, when a try cannot be counted

    /** @var (callable():int)|null test seam */
    public static $clock = null;

    /** Why the last claim() refused a try it could not count; '' if it did not. */
    private static $uncounted = '';

    public static function uncounted(): string
    {
        return self::$uncounted;
    }

    private static function now(): int
    {
        return self::$clock !== null ? (int) (self::$clock)() : time();
    }

    /** One IPv6 customer has a whole /64. */
    private static function address(string $ip): string
    {
        if (preg_match('/^uid:\d+$/D', $ip)) { return $ip; }   // an account on this machine
        $b = @inet_pton($ip);
        if ($b === false) { return 'unknown'; }
        if (strlen($b) === 16 && strpos($b, str_repeat("\0", 10) . "\xff\xff") === 0) { return (string) inet_ntop(substr($b, 12)); }
        return strlen($b) === 16 ? inet_ntop(substr($b, 0, 8) . str_repeat("\0", 8)) . '/64' : (string) inet_ntop($b);
    }

    /** The network an address is in: IPv4 /24, IPv6 /48. '' for none. */
    private static function network(string $addr): string
    {
        if (strpos($addr, 'uid:') === 0 || $addr === 'unknown') { return ''; }
        $b = @inet_pton(preg_replace('#/\d+$#', '', $addr));
        if ($b === false) { return ''; }
        return strlen($b) === 4 ? inet_ntop(substr($b, 0, 3) . "\0") . '/24'
                                : inet_ntop(substr($b, 0, 6) . str_repeat("\0", 10)) . '/48';
    }

    /**
     * May this try go ahead? 0 = yes, and it is already counted as a failure;
     * call succeeded() when it was none. Otherwise the seconds to wait.
     *
     * A try that cannot be counted is refused (uncounted() says why), from
     * anywhere but an account on this machine. It let every try through
     * uncounted while the database was locked for more than the 10 s busy
     * timeout (finding 48): a migration, a scan's writes or a prune switched
     * the limit off for the whole internet. The refusal is not a failure, so
     * it cannot hold the owner out once the database answers again; and the
     * SSH tunnel stays open: root's, uid:0, the one the install and the
     * docs tell the owner to open (ssh -N -L ... root@server). Any other
     * account on this machine is refused like an address (finding 50): a web
     * shell as a site user reached 127.0.0.1 and got the owner's uncounted
     * tries for as long as the lock lasted.
     */
    /** The owner's SSH tunnel as the kernel names it: root's connection. */
    public const TUNNEL = 'uid:0';

    public static function claim(string $ip, string $user): int
    {
        self::$uncounted = '';
        $now  = self::now();
        $addr = self::address($ip);
        $db   = Database::get();
        try {
            $db->exec('BEGIN IMMEDIATE');
            // A row from the future is from before the clock was set back.
            Database::query("DELETE FROM signin_limits WHERE last > ? OR last < ? OR (last < ? AND who NOT LIKE 'known:%')",
                            [$now, $now - self::KNOWN, $now - self::FORGET]);
            $who = ['address:' . $addr => self::FREE];
            // Many addresses in one network count together, more loosely, so
            // that a /24 cannot get three free tries per address. Not for an
            // address somebody signed in from before, and not for an account
            // on this machine (the SSH tunnel, told apart by the kernel),
            // which has its own count: a site user cannot slow anybody else.
            $net = self::network($addr);
            if ($net !== '' && Database::fetchOne('SELECT 1 AS x FROM signin_limits WHERE who=?', ['known:' . $addr]) === null) {
                $who['net:' . $net] = self::FREE_NET;
            }
            $wait  = 0;
            $fails = [];
            foreach (array_keys($who) as $w) {
                $r = Database::fetchOne('SELECT fails, until FROM signin_limits WHERE who=?', [$w]);
                $fails[$w] = (int) ($r['fails'] ?? 0) + 1;
                $wait = max($wait, (int) ($r['until'] ?? 0) - $now);
            }
            if ($wait > 0) {
                $db->exec('COMMIT');
                return min($wait, self::MAX_WAIT);
            }
            foreach ($fails as $w => $n) {
                $free = $who[$w];
                $next = $n < $free ? 0 : min(self::MAX_WAIT, 1 << min(10, $n - $free));
                Database::query('INSERT OR REPLACE INTO signin_limits (who, fails, last, until) VALUES (?, ?, ?, ?)',
                                [$w, min($n, 1000), $now, $now + $next]);
            }
            Database::query("DELETE FROM signin_limits WHERE who IN (SELECT who FROM signin_limits
                             WHERE who NOT LIKE 'known:%' ORDER BY last DESC LIMIT -1 OFFSET ?)", [self::ROWS]);
            $db->exec('COMMIT');
            return 0;
        } catch (Throwable $e) {
            try { $db->exec('ROLLBACK'); } catch (Throwable $x) { }
            if ($addr === self::TUNNEL) {
                // A full disk is when the owner needs the panel: through the
                // tunnel, slow, not shut.
                Logger::warn('Failed sign-ins could not be counted (tunnel try allowed, slowed): ' . $e->getMessage());
                sleep(1);
                return 0;
            }
            self::$uncounted = $e->getMessage();
            Logger::warn('Failed sign-ins could not be counted; the try from ' . $addr . ' was refused: ' . $e->getMessage());
            return self::UNCOUNTED_WAIT;
        }
    }

    /**
     * A site owner signed in (SERV-142): the count for the address starts
     * again, as after the administrator's sign-in, but the address is NOT
     * recorded as one somebody signed in from. That record loosens the
     * network count and, with SERV-141, keeps an address off the firewall;
     * both are for the administrator's addresses, not every customer's.
     */
    public static function forgive(string $ip): void
    {
        $addr = self::address($ip);
        try {
            Database::query('DELETE FROM signin_limits WHERE who IN (?, ?)', ['address:' . $addr, 'net:' . self::network($addr)]);
        } catch (Throwable $e) {
            Logger::warn('The sign-in limit could not be reset: ' . $e->getMessage());
        }
    }

    public static function succeeded(string $ip, string $user): void
    {
        $addr = self::address($ip);
        try {
            Database::query('DELETE FROM signin_limits WHERE who IN (?, ?)', ['address:' . $addr, 'net:' . self::network($addr)]);
            Database::query('INSERT OR REPLACE INTO signin_limits (who, fails, last, until) VALUES (?, 0, ?, 0)', ['known:' . $addr, self::now()]);
        } catch (Throwable $e) {
            Logger::warn('The sign-in limit could not be reset: ' . $e->getMessage());
        }
    }

    /**
     * When somebody last signed in from this address (IPv6: its /64), within
     * KNOWN; otherwise null. Brute force reads it so that an address the owner
     * uses is never blocked at the firewall, whoever else shares it.
     */
    public static function knownSince(string $ip): ?int
    {
        try {
            $r = Database::fetchOne('SELECT last FROM signin_limits WHERE who=? AND last >= ?',
                                    ['known:' . self::address($ip), self::now() - self::KNOWN]);
        } catch (Throwable $e) {
            return null;   // no table yet: nobody has signed in through this panel
        }
        return $r === null ? null : (int) $r['last'];
    }

    /** Addresses and names that are slowed at this moment. */
    public static function waiting(): int
    {
        return (int) (Database::fetchOne('SELECT COUNT(*) AS c FROM signin_limits WHERE until > ?', [self::now()])['c'] ?? 0);
    }

    public static function clear(): void
    {
        Database::query('DELETE FROM signin_limits');
    }
}
