<?php
/**
 * Which logs an account cannot write, for everything that blocks from a log.
 *
 * Shakaal 64 (a0d4417): any account user could get any address blocked by
 * writing `logger -t kernel 'Firewall: *TCP_IN Blocked* SRC=<victim> ...'`.
 * rsyslog put the line in /var/log/messages and the port-scan reader took it
 * as a dropped probe. The same holds for every file syslog feeds -- secure,
 * auth.log, maillog, mail.log, messages, syslog: anything that can write to
 * /dev/log (every account, every PHP script) writes there, under any tag.
 * So "sshd[123]: Failed password for root from <victim>" was a block, too.
 *
 * Trusted here:
 *   - the journal, filtered on fields journald takes from the kernel, not
 *     from the message: _UID (SCM_CREDENTIALS), _SYSTEMD_UNIT (the sender's
 *     cgroup), _TRANSPORT=kernel (only the kernel, or root via /dev/kmsg);
 *   - a file a daemon writes itself (exim_mainlog, cPanel's login_log,
 *     vsftpd.log, Apache's logs), when it is not a syslog file, is owned by
 *     root or a system account, and neither it nor its folder can be written
 *     by an account.
 * Anything else is not read for blocking; the panel says why.
 */
declare(strict_types=1);

require_once __DIR__ . '/Database.php';

class LogTrust
{
    /** Files rsyslog / syslog-ng fill from /dev/log: anyone can write a line. */
    public const SYSLOG_FILES = [
        '/var/log/secure', '/var/log/auth.log', '/var/log/messages', '/var/log/syslog',
        '/var/log/maillog', '/var/log/mail.log', '/var/log/mail.err', '/var/log/mail.warn',
        '/var/log/kern.log', '/var/log/daemon.log', '/var/log/user.log', '/var/log/cron',
    ];
    /**
     * Users a website's code runs as (mod_php, CGI): never a trusted writer.
     * Not a uid range: on prod magicspam-daemon is uid 1001 and a system
     * service, while hosting accounts are whatever cPanel created.
     */
    public const WEB_USERS = ['nobody', 'apache', 'www-data', 'nginx', 'httpd', 'lsadm'];
    /** @var array<int,string>|null uid => why it is not trusted */
    private static ?array $untrusted = null;
    /** Journal entries read per call, at most. */
    public const JOURNAL_MAX = 20000;

    /** DEVELOPMENT ONLY: callable(string $cmd): array{code:int,out:string}. */
    public static $runner = null;

    /**
     * Null when only root or a system daemon can write this file; otherwise
     * why it must not be read for blocking.
     */
    public static function file(string $path): ?string
    {
        $root = rtrim((string) getenv('SG_SYS_ROOT'), '/');
        $real = @realpath($path);
        foreach ([$path, $real === false ? '' : $real] as $p) {
            $p = str_replace('\\', '/', (string) $p);
            if ($p === '') { continue; }
            $bare = $root !== '' && strpos($p, $root . '/') === 0 ? substr($p, strlen($root)) : $p;
            if (in_array($bare, self::SYSLOG_FILES, true)) {
                return $bare . ' is filled by syslog, which every account can write to';
            }
        }
        if ($real === false) { return $path . ' cannot be read'; }
        clearstatcache(true, $real);
        $st = @stat($real);
        if ($st === false) { return $path . ' cannot be read'; }
        if (DIRECTORY_SEPARATOR === '\\') { return null; }          // no owners on Windows test runs
        if (($why = self::untrustedUid((int) $st['uid'])) !== null) { return $path . ' belongs to ' . $why; }
        if ($st['mode'] & 0002) { return $path . ' can be written by everyone'; }
        if (($st['mode'] & 0020) && self::accountGroup((int) $st['gid'])) { return $path . ' can be written by an account\'s group'; }
        $d = @stat(dirname($real));
        if ($d === false || (($d['mode'] & 0002) && !($d['mode'] & 01000)) || self::untrustedUid((int) $d['uid']) !== null) {
            return 'the folder of ' . $path . ' can be changed by an account';
        }
        return null;
    }

    /**
     * Journal entries matching $matches (journalctl FIELD=value terms: the
     * same field repeated is OR, different fields AND), after the cursor kept
     * in setting $cursorKey, or since $since on the first read. Each entry is
     * its field map. Null when there is no journal to read.
     * @param string[] $matches
     * @return array<int,array<string,string>>|null
     */
    public static function journal(array $matches, string $cursorKey, int $since, bool $kernel = false): ?array
    {
        $cursor = $cursorKey !== '' ? (string) (Database::setting($cursorKey, '') ?? '') : '';
        $cmd = 'journalctl --no-pager -q -o json -n ' . self::JOURNAL_MAX . ($kernel ? ' -k' : '')
             . ($cursor !== '' ? ' --after-cursor=' . escapeshellarg($cursor) : ' --since=' . escapeshellarg(date('Y-m-d H:i:s', $since)))
             . ' ' . implode(' ', array_map('escapeshellarg', $matches)) . ' 2>/dev/null';
        $r = self::run($cmd);
        if ($r['code'] === 127) { return null; }
        if ($r['code'] !== 0 && trim($r['out']) === '') {
            // A cursor from a rotated-away journal: start again from $since.
            if ($cursor !== '') { Database::setSetting($cursorKey, ''); return self::journal($matches, $cursorKey, $since, $kernel); }
            return $r['code'] === 1 ? [] : null;
        }
        $out = []; $last = '';
        foreach (preg_split('/\R/', $r['out']) ?: [] as $l) {
            if ($l === '' || $l[0] !== '{') { continue; }
            $j = json_decode($l, true);
            if (!is_array($j)) { continue; }
            $e = [];
            foreach ($j as $k => $v) {
                if (is_array($v)) {          // non-UTF-8 values arrive as byte arrays
                    $v = implode('', array_map(function ($b) { return is_int($b) ? chr($b & 0xff) : ''; }, $v));
                }
                $e[(string) $k] = (string) $v;
            }
            $last = $e['__CURSOR'] ?? $last;
            $out[] = $e;
        }
        if ($cursorKey !== '' && $last !== '') { Database::setSetting($cursorKey, $last); }
        return $out;
    }

    /** Is a journal there to ask? */
    public static function hasJournal(): bool
    {
        if (self::$runner !== null) { return (self::$runner)('journalctl --version')['code'] === 0; }
        foreach (['/usr/bin/journalctl', '/bin/journalctl'] as $j) { if (@is_executable($j)) { return true; } }
        return false;
    }

    /** Web roots looked at for their owner, at most (plain Linux, SERV-175). */
    public const WEB_ROOTS_MAX = 2000;
    /** Where plain Linux keeps sites when they are not under /home. */
    public const WEB_ROOT_GLOBS = ['/var/www/*', '/srv/www/*', '/srv/*', '/home*/*/public_html', '/var/www/vhosts/*'];
    /** Tests only: path => owner uid (stat() on the test machine says root for all). */
    public static $owner = null;

    /**
     * Why a uid is not a trusted writer, or null: a hosting account, or a
     * user websites run as. Root and system services (magicspam, mailnull,
     * dovecot) are trusted whatever their number.
     *
     * Hosting accounts: cPanel's account list. On plain Linux (SERV-175,
     * Shakaal 4.42.0 #70) only users with a home under /home counted, so a
     * site owner whose home is /var/www/site or /srv/site could write log
     * lines as a trusted user. Now: a home under /home*, or uid >= 1000 with
     * a login shell, or the owner of a web root (a folder in WEB_ROOT_GLOBS or
     * a discovered site's folder) whatever its number. A uid >= 1000 with
     * no shell and no web root is a service, and trusted.
     */
    public static function untrustedUid(int $uid): ?string
    {
        if ($uid === 0) { return null; }
        if (self::$untrusted === null) {
            $root = rtrim((string) getenv('SG_SYS_ROOT'), '/');
            $cp = $root . '/var/cpanel/users';
            $names = is_dir($cp) ? array_flip(array_filter((array) @scandir($cp), function ($n) { return $n !== '' && $n[0] !== '.'; })) : null;
            self::$untrusted = [];
            $owners = $names === null ? self::webRootOwners($root) : [];
            foreach (@file($root . '/etc/passwd', FILE_IGNORE_NEW_LINES) ?: [] as $l) {
                $p = explode(':', $l);
                if (count($p) < 7) { continue; }
                $u = (int) $p[2];
                if (in_array($p[0], self::WEB_USERS, true)) { self::$untrusted[$u] = 'the web server user ' . $p[0] . ', which every website runs as'; }
                elseif ($names !== null) {
                    if (isset($names[$p[0]])) { self::$untrusted[$u] = 'the hosting account ' . $p[0]; }
                } elseif ($u !== 0 && (preg_match('#^/home\d*/[^/]+/?$#', $p[5]) || isset($owners[$u])
                          || ($u >= 1000 && $u !== 65534 && !preg_match('#/(?:nologin|false|sync|shutdown|halt)$#', trim($p[6]))))) {
                    self::$untrusted[$u] = 'the account ' . $p[0] . (isset($owners[$u]) ? ', which owns the site folder ' . $owners[$u] : '');
                }
            }
            self::$untrusted[65534] = self::$untrusted[65534] ?? 'nobody, which websites run as';
        }
        return self::$untrusted[$uid] ?? null;
    }

    /**
     * uid => the first web root it owns, on plain Linux. Metadata only (one
     * stat per folder), at most WEB_ROOTS_MAX folders: the globs above and
     * the folders CMS discovery found. Root-owned folders name nobody.
     * @return array<int,string>
     */
    private static function webRootOwners(string $root): array
    {
        $dirs = [];
        foreach (self::WEB_ROOT_GLOBS as $g) {
            foreach (glob($root . $g, GLOB_ONLYDIR) ?: [] as $d) {
                if (count($dirs) >= self::WEB_ROOTS_MAX) { break 2; }
                if (strpos($d, '/home/virtfs/') === false) { $dirs[] = $d; }
            }
        }
        try {
            foreach (Database::fetchAll('SELECT DISTINCT install_path FROM cms_installs LIMIT ' . self::WEB_ROOTS_MAX) as $r) {
                if (count($dirs) >= self::WEB_ROOTS_MAX) { break; }
                $dirs[] = $root . (string) $r['install_path'];
            }
        } catch (Throwable $e) { }   // discovery has not run: the globs alone
        $out = [];
        foreach ($dirs as $d) {
            if (is_link($d)) { continue; }
            $u = self::$owner !== null ? (self::$owner)($d) : @fileowner($d);
            if ($u !== false && $u !== null && (int) $u !== 0 && !isset($out[(int) $u])) {
                $out[(int) $u] = $root !== '' && strpos($d, $root) === 0 ? substr($d, strlen($root)) : $d;
            }
        }
        return $out;
    }

    private static function accountGroup(int $gid): bool
    {
        return self::untrustedUid($gid) !== null;      // an account's own group shares its number
    }

    /** Tests only. */
    public static function reset(): void { self::$untrusted = null; self::$runner = null; self::$owner = null; }

    /** @return array{code:int,out:string} */
    private static function run(string $cmd): array
    {
        if (self::$runner !== null) { return (self::$runner)($cmd); }
        if (DIRECTORY_SEPARATOR === '\\' || !function_exists('exec')) { return ['code' => 127, 'out' => '']; }
        $o = []; $rc = 0;
        @exec('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin timeout 60 ' . $cmd, $o, $rc);
        return ['code' => (int) $rc, 'out' => implode("\n", $o)];
    }
}
