<?php

require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/SiteInventory.php';

/**
 * ServerScrub — which mailboxes exist, and how old their folders are (SERV-194).
 *
 * READS LISTS AND FOLDER DATES, NOTHING ELSE. No message folder is ever
 * listed, no message is ever opened, and no password or hash leaves this
 * class:
 *
 *   cPanel   <home>/etc/<domain>/passwd: name, uid, gid, home. The hashes are
 *            in the shadow file beside it, which is never opened.
 *   Linux    a Dovecot passwd-file carries the hash in field 2 of the same
 *            line. The line is split and only field 1 (name) and field 6
 *            (home) are kept; the rest is dropped before the next line is
 *            read. A Postfix virtual mailbox map has no hash at all.
 *            Failing both, `doveadm user '*'` lists names only.
 *
 * Folder dates are lstat() of the mailbox folder and its cur/new/tmp folders
 * -- never their contents. A link is never followed: an account can point
 * mail/<domain>/<name> anywhere.
 *
 * BOUNDED. At most MAX_ACCOUNTS accounts and MAX_MAILBOXES mailboxes, and a
 * deadline; past either, what was not read is said, never assumed empty.
 * Accounts are found from cPanel's account list (SiteInventory) and
 * /etc/passwd, never by walking
 * /home, so /home/virtfs is never entered.
 */
class MailboxInventory
{
    public const MAX_ACCOUNTS = 5000;
    public const MAX_MAILBOXES = 50000;
    /** A passwd file bigger than this is not a mailbox list. */
    private const MAX_FILE = 8388608;

    /** @var string prefix for every path; tests point it at a sandbox */
    public static $root = '';
    /** @var callable|null fn(array $argv): array{rc:int,out:string}; tests replace it */
    public static $run = null;

    public static function isCpanel(): bool
    {
        return is_dir(self::$root . '/usr/local/cpanel') && is_dir(self::cpanelUsersDir());
    }

    /**
     * Every account to look at, in a stable order.
     * @return array{accounts:array<string,string>,source:array}  account => home
     */
    public static function accounts(): array
    {
        if (self::isCpanel()) { return self::cpanelAccounts(); }
        // Plain Linux: virtual mailboxes belong to a domain, not a login, so
        // the "account" is the domain and comes out of the mailbox list.
        return ['accounts' => [], 'source' => ['name' => 'accounts', 'ok' => true, 'reason' => '']];
    }

    /** cPanel's account folder under self::$root. SiteInventory alone knows where it is (SERV-137). */
    private static function cpanelUsersDir(): string
    {
        return dirname(SiteInventory::cpanelUserFile(self::$root, 'x'));
    }

    private static function cpanelAccounts(): array
    {
        $dir = self::cpanelUsersDir();
        $h = @opendir($dir);
        if (!$h) {
            return ['accounts' => [], 'source' => ['name' => 'cPanel account list', 'ok' => false,
                    'reason' => 'not checked: ' . $dir . ' cannot be read']];
        }
        $names = [];
        while (($f = readdir($h)) !== false) {
            if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,31}$/', $f) || $f === 'system' || $f === 'root') { continue; }
            if (is_file("$dir/$f")) { $names[] = $f; }
        }
        closedir($h);
        sort($names);
        $homes = self::passwdHomes();
        $out = [];
        foreach ($names as $n) { $out[$n] = $homes[$n] ?? (self::$root . '/home/' . $n); }
        return ['accounts' => $out, 'source' => ['name' => 'cPanel account list', 'ok' => true, 'reason' => '']];
    }

    /** @return array<string,string> login => home, from /etc/passwd (no hashes there) */
    private static function passwdHomes(): array
    {
        $out = [];
        foreach ((array) @file(self::$root . '/etc/passwd', FILE_IGNORE_NEW_LINES) as $l) {
            $p = explode(':', (string) $l);
            if (count($p) >= 6 && $p[5] !== '') { $out[$p[0]] = self::$root . $p[5]; }
        }
        return $out;
    }

    /**
     * The mailboxes of one cPanel account. System mailboxes (names cPanel
     * starts with "_") and the account's own default mailbox are left out:
     * neither is something an attacker adds.
     *
     * @return array{mailboxes:array<string,array>,ok:bool,reason:string}
     */
    public static function cpanelMailboxes(string $account, string $home): array
    {
        $etc = $home . '/etc';
        $st = @lstat($etc);
        if (!is_array($st)) { return ['mailboxes' => [], 'ok' => true, 'reason' => '']; }   // no mail set up
        if (($st['mode'] & 0170000) !== 0040000) {
            return ['mailboxes' => [], 'ok' => false, 'reason' => 'not checked: etc folder is not a folder'];
        }
        $out = [];
        $bad = 0;
        foreach ((array) @scandir($etc) as $dom) {
            $dom = (string) $dom;
            if (!preg_match('/^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+$/i', $dom)) { continue; }
            $dst = @lstat("$etc/$dom");
            if (!is_array($dst) || ($dst['mode'] & 0170000) !== 0040000) { continue; }
            $pw = "$etc/$dom/passwd";
            if (!@lstat($pw)) { continue; }
            $c = AccountRead::contents($pw, self::MAX_FILE);
            if ($c === false) { $bad++; continue; }
            foreach (explode("\n", (string) $c) as $l) {
                $local = strtolower((string) strstr($l, ':', true));
                if ($local === '' || $local[0] === '_' || !preg_match('/^[a-z0-9._+-]{1,64}$/', $local)) { continue; }
                $mb = $local . '@' . strtolower($dom);
                $out[$mb] = ['mailbox' => $mb, 'account' => $account, 'domain' => strtolower($dom)]
                          + self::folderDates("$home/mail/$dom/$local");
            }
            unset($c);
        }
        return ['mailboxes' => $out, 'ok' => $bad === 0,
                'reason' => $bad ? "not checked: $bad mailbox list(s) could not be read safely" : ''];
    }

    /**
     * Earliest mtime and ctime of a mailbox folder and its cur/new/tmp, by
     * lstat only. A mailbox nobody uses keeps the dates it was created with;
     * one in use moves on, so these are "no later than" its creation, never a
     * guess at the creation itself. null when there is no folder.
     *
     * @return array{mtime:?int,ctime:?int}
     */
    public static function folderDates(string $dir): array
    {
        $m = null; $c = null;
        foreach (['', '/cur', '/new', '/tmp'] as $sub) {
            $st = @lstat($dir . $sub);
            if (!is_array($st) || ($st['mode'] & 0170000) !== 0040000) {
                if ($sub === '') { return ['mtime' => null, 'ctime' => null]; }
                continue;
            }
            $m = $m === null ? (int) $st['mtime'] : min($m, (int) $st['mtime']);
            $c = $c === null ? (int) $st['ctime'] : min($c, (int) $st['ctime']);
        }
        return ['mtime' => $m, 'ctime' => $c];
    }

    /** Dovecot/Postfix mailbox lists looked at on plain Linux, first found wins per file. */
    public const LINUX_LISTS = ['/etc/dovecot/users', '/etc/dovecot/passwd', '/etc/postfix/vmailbox',
                                '/etc/postfix/virtual_mailbox', '/etc/postfix/vmailbox_maps'];

    /**
     * Mailboxes on plain Linux (Dovecot/Postfix virtual users).
     *
     * @param string[] $lists files to read; empty = LINUX_LISTS
     * @return array{mailboxes:array<string,array>,sources:array}
     */
    public static function linuxMailboxes(array $lists = [], string $mailBase = '/var/vmail'): array
    {
        $lists = $lists ?: self::LINUX_LISTS;
        $out = [];
        $src = [];
        $any = false;
        foreach ($lists as $f) {
            $p = self::$root . $f;
            if (!@lstat($p)) { continue; }
            $any = true;
            $h = @fopen($p, 'rb');
            if (!$h) { $src[] = ['name' => $f, 'ok' => false, 'reason' => 'not checked: cannot be read']; continue; }
            $n = 0; $skipped = 0;
            while (($l = fgets($h, 65536)) !== false && count($out) < self::MAX_MAILBOXES) {
                $l = trim($l);
                if ($l === '' || $l[0] === '#') { continue; }
                $home = '';
                if (strpos($l, ':') !== false) {
                    // passwd-file: user:{hash}:uid:gid:gecos:home:shell:extra.
                    // Field 2 is never assigned to anything.
                    $parts = explode(':', $l, 8);
                    $user = $parts[0];
                    $home = isset($parts[5]) && $parts[5] !== '' ? self::$root . $parts[5] : '';
                    unset($parts);
                } else {
                    // Postfix map: user@domain  domain/user/
                    $parts = preg_split('/\s+/', $l, 2);
                    $user = $parts[0];
                    if (isset($parts[1]) && $parts[1] !== '') {
                        $v = rtrim($parts[1], '/');
                        $home = self::$root . ($v[0] === '/' ? $v : rtrim($mailBase, '/') . '/' . $v);
                    }
                }
                $l = '';
                $user = strtolower($user);
                if (!preg_match('/^([a-z0-9._+-]{1,64})@([a-z0-9.-]+\.[a-z0-9-]+)$/', $user, $m)) { $skipped++; continue; }
                $dates = ['mtime' => null, 'ctime' => null];
                if ($home !== '') {
                    $dates = self::folderDates(is_dir("$home/Maildir") ? "$home/Maildir" : $home);
                }
                $out[$user] = ['mailbox' => $user, 'account' => $m[2], 'domain' => $m[2]] + $dates;
                $n++;
            }
            fclose($h);
            $src[] = ['name' => $f, 'ok' => true,
                      'reason' => $skipped ? "$skipped entr" . ($skipped === 1 ? 'y' : 'ies') . ' without a domain not checked' : ''];
        }
        if (!$any) {
            // Names only (SQL or LDAP userdbs that can be iterated).
            $r = self::exec(['doveadm', 'user', '*']);
            if ($r['rc'] === 0) {
                foreach (explode("\n", $r['out']) as $u) {
                    $u = strtolower(trim($u));
                    if (count($out) >= self::MAX_MAILBOXES) { break; }
                    if (preg_match('/^([a-z0-9._+-]{1,64})@([a-z0-9.-]+\.[a-z0-9-]+)$/', $u, $m)) {
                        $out[$u] = ['mailbox' => $u, 'account' => $m[2], 'domain' => $m[2], 'mtime' => null, 'ctime' => null];
                    }
                }
                $src[] = ['name' => 'doveadm user list', 'ok' => true,
                          'reason' => 'names only: creation time is when ServerScrub first saw each mailbox'];
            } else {
                $src[] = ['name' => 'mailbox list', 'ok' => false,
                          'reason' => 'not checked: no Dovecot passwd-file or Postfix virtual mailbox map found, and doveadm could not list users'];
            }
        }
        if (count($out) >= self::MAX_MAILBOXES) {
            $src[] = ['name' => 'mailbox list', 'ok' => false,
                      'reason' => 'not checked past ' . self::MAX_MAILBOXES . ' mailboxes'];
        }
        return ['mailboxes' => $out, 'sources' => $src];
    }

    /** @return array{rc:int,out:string} */
    public static function exec(array $argv): array
    {
        if (self::$run !== null) { return (self::$run)($argv); }
        if (DIRECTORY_SEPARATOR !== '/') { return ['rc' => 127, 'out' => '']; }
        $cmd = (is_executable('/usr/bin/timeout') ? 'timeout 15 ' : '') . implode(' ', array_map('escapeshellarg', $argv)) . ' 2>/dev/null';
        $o = []; $rc = 0;
        @exec($cmd, $o, $rc);
        return ['rc' => (int) $rc, 'out' => implode("\n", $o)];
    }
}
