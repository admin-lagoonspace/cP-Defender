<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

/**
 * Can one hacked site read another customer's database password? (SERV-90)
 *
 * Two things together make it possible: Apache following links between
 * accounts, and a wp-config.php that other accounts can read. The product
 * said nothing about either. This reports both, as advice: it never changes
 * Apache or a permission, never restarts anything, and never reads a
 * wp-config.php's contents (only its mode, owner and path).
 *
 * "Another account can read" is worked out per account, as the kernel does
 * it: owner, group (primary and supplementary) or other bits on the file and
 * the search bit on every folder above it. Where PHP runs as a shared user
 * (Apache's module), every account's code runs as that user, so it counts as
 * another account too -- a 644 file behind a 750 user:nobody public_html is
 * open to every site on the server then, and closed when PHP runs as the
 * account.
 *
 * Bounded: the sites come from CMS discovery (no walk of /home, never
 * /home/virtfs), at most MAX_SITES and MAX_SECS; a cut is stated. Apache's
 * configuration: at most MAX_CONF files of 2 MB. SG_SYS_ROOT prefixes the
 * system paths (/etc, /proc, /opt, /usr) in tests; site paths are used as
 * discovery stored them.
 *
 * Access lists: the file's own, and those of the folders above it whose
 * mode bits shut an account out (one getfacl per such folder, cached for the
 * run: about two per account). A folder whose list cannot be read makes the
 * file "could not be determined", never "protected by its folder" (SERV-90
 * finding 40: an access list on public_html let another account read a file
 * the page called protected).
 */
class CrossAccount
{
    public const MAX_SITES = 5000;
    public const MAX_SECS  = 60;
    public const MAX_CONF  = 300;

    /** Per-run caches: account map and PHP handler facts. */
    private static ?array $acct = null;
    private static ?array $fpmUsers = null;
    private static ?string $defaultHandler = null;
    /** Per-run cache: folder => its getfacl lines, or null when unreadable. */
    private static array $dirAcl = [];

    private static function root(): string { return rtrim((string) getenv('SG_SYS_ROOT'), '/'); }

    /** Forget cached system facts (tests; each check() starts fresh). */
    public static function reset(): void
    {
        self::$acct = self::$fpmUsers = self::$defaultHandler = self::$linkState = null;
        self::$dirAcl = [];
    }

    // ── Link protection ──────────────────────────────────────────────────────

    /**
     * on | off | other | na | unknown, with why. From the configuration Apache
     * loads, never a default guessed for a file that could not be read.
     * @return array{state:string,detail:string}
     */
    /** linkProtection()['state'] for this run (judge() asks once per file). */
    private static $linkState = null;

    public static function linkProtection(): array
    {
        $r = self::root();
        foreach (['/proc/sys/fs/enforce_symlinksifowner'           => 'CloudLinux SecureLinks',
                  '/proc/sys/kernel/grsecurity/enforce_symlinksifowner' => 'a kernel patch (grsecurity)'] as $p => $who) {
            $sl = @file_get_contents("$r$p");
            if ($sl !== false && (int) trim($sl) >= 1) {
                return ['state' => 'other', 'detail' => "Protected another way: $who (enforce_symlinksifowner = "
                        . (int) trim($sl) . ') stops one account following links into another'];
            }
        }
        if (is_file("$r/usr/local/lsws/bin/litespeed") || is_file("$r/usr/local/lsws/bin/lshttpd")) {
            return ['state' => 'na', 'detail' => 'This server runs LiteSpeed, not Apache: Apache\'s link protection does not apply. '
                    . 'LiteSpeed\'s own "Follow Symbolic Link" and "Restrained" settings decide this'];
        }
        $conf = null;
        foreach (['/etc/apache2/conf/httpd.conf', '/etc/httpd/conf/httpd.conf', '/etc/apache2/apache2.conf'] as $c) {
            if (file_exists("$r$c")) { $conf = "$r$c"; break; }
        }
        if ($conf === null) {
            return is_dir("$r/etc/nginx")
                ? ['state' => 'na', 'detail' => 'This server runs nginx without Apache: Apache\'s link protection does not apply']
                : ['state' => 'unknown', 'detail' => 'No Apache configuration was found, so whether links between accounts are followed could not be determined'];
        }
        $seen = [];
        $vals = [];
        // ServerRoot: /etc/apache2 for cPanel's conf/httpd.conf, /etc/httpd for
        // the distribution's, /etc/apache2 for Debian's apache2.conf.
        $server = substr($conf, -strlen('/apache2.conf')) === '/apache2.conf' ? dirname($conf) : dirname($conf, 2);
        $err = self::readConf($conf, $server, $seen, $vals);
        if ($err !== '') {
            return ['state' => 'unknown', 'detail' => 'Apache\'s configuration could not be read (' . $err . '), so this could not be determined'];
        }
        if (!$vals) {
            return ['state' => 'off', 'detail' => 'SymlinkProtect is not set in Apache\'s configuration, so it is off (Apache\'s default)'];
        }
        $last = end($vals);
        $more = count(array_unique($vals)) > 1
            ? ' It is set ' . count($vals) . ' times with different values; the last one Apache reads applies.' : '';
        return ['state' => $last === 'on' ? 'on' : 'off', 'detail' => 'SymlinkProtect ' . ucfirst($last) . ' in Apache\'s configuration.' . $more];
    }

    /** Collect SymlinkProtect values in load order, following Include/IncludeOptional. '' or why not. */
    private static function readConf(string $file, string $server, array &$seen, array &$vals): string
    {
        if (isset($seen[$file])) { return ''; }
        if (count($seen) >= self::MAX_CONF) { return 'more than ' . self::MAX_CONF . ' files'; }
        $seen[$file] = true;
        $c = @file_get_contents($file, false, null, 0, 2097152);
        if ($c === false) { return 'cannot read ' . self::shown($file); }
        foreach (preg_split('/\r\n|\r|\n/', $c) ?: [] as $line) {
            $l = trim($line);
            if ($l === '' || $l[0] === '#') { continue; }
            if (preg_match('/^SymlinkProtect\s+(On|Off)\b/i', $l, $m)) { $vals[] = strtolower($m[1]); continue; }
            if (preg_match('/^Include(Optional)?\s+"?([^"\s]+)"?/i', $l, $m)) {
                $pat = $m[2][0] === '/' ? self::root() . $m[2] : $server . '/' . $m[2];
                $hits = glob($pat) ?: [];
                // Plain Include of a file that is not there stops Apache too.
                if (!$hits && $m[1] === '' && strpbrk($m[2], '*?[') === false) { return 'cannot read ' . self::shown($pat); }
                sort($hits);
                foreach ($hits as $h) {
                    if (is_dir($h)) { continue; }
                    if (($e = self::readConf($h, $server, $seen, $vals)) !== '') { return $e; }
                }
            }
        }
        return '';
    }

    private static function shown(string $p): string
    {
        $r = self::root();
        return $r !== '' && strpos($p, $r) === 0 ? substr($p, strlen($r)) : $p;
    }

    // ── wp-config.php readable by other accounts ─────────────────────────────

    /**
     * Every WordPress site's wp-config.php another account can read.
     * @return array{sites:int,checked:int,cut:int,readable:array,folder:array,unknown:array,error:string,acl_checked:bool}
     */
    public static function wpConfigs(?float $deadline = null): array
    {
        $deadline = $deadline ?? microtime(true) + self::MAX_SECS;
        $out = ['sites' => 0, 'checked' => 0, 'cut' => 0, 'readable' => [], 'folder' => [], 'unknown' => [], 'error' => '',
                // Without getfacl a file's access list cannot be read; the page says so.
                'acl_checked' => self::getfacl() !== null];
        try {
            $rows = Database::fetchAll("SELECT install_path, cpanel_user, domain FROM cms_installs
                                         WHERE cms_type='wordpress' AND install_path NOT LIKE '/home/virtfs/%'
                                         ORDER BY install_path LIMIT " . (self::MAX_SITES + 1));
        } catch (Throwable $e) {
            // No discovery yet: the list is not known, which is not "none".
            $out['error'] = 'the WordPress site list is not available yet (no CMS discovery has run)';
            return $out;
        }
        // One more than the cap was read, so "more than 5,000" is known.
        $out['sites'] = count($rows);
        foreach ($rows as $i => $r) {
            if ($i >= self::MAX_SITES || microtime(true) > $deadline) { $out['cut'] = count($rows) - $i; break; }
            $out['checked']++;
            $site = rtrim((string) $r['install_path'], '/');
            // WordPress also loads wp-config.php from the folder above.
            $f = is_file("$site/wp-config.php") ? "$site/wp-config.php"
               : (is_file(dirname($site) . '/wp-config.php') && !is_file(dirname($site) . '/wp-settings.php')
                  ? dirname($site) . '/wp-config.php' : null);
            if ($f === null || is_link($f)) { continue; }
            $e = self::judge($f);
            if ($e['verdict'] === 'ok') { continue; }
            $e['site'] = (string) ($r['domain'] ?: $site);
            $e['path'] = $f;
            $out[$e['verdict']][] = $e;
        }
        return $out;
    }

    /**
     * One file: readable | folder | unknown | ok, its mode, and the advice.
     */
    public static function judge(string $f): array
    {
        clearstatcache(true, $f);
        $st = @stat($f);
        if ($st === false) { return ['verdict' => 'unknown', 'mode' => '', 'why' => 'it could not be examined']; }
        $mode = $st['mode'] & 0777;
        $base = ['mode' => sprintf('%04o', $mode), 'owner' => self::name((int) $st['uid']), 'group' => self::grname((int) $st['gid'])];
        $acl = self::aclReaders($f, (int) $st['uid']);
        if ($acl === null) { return $base + ['verdict' => 'unknown', 'why' => 'its access list could not be read']; }

        $acct = self::accounts();
        $readers = $acct['uids'];
        // The web server's user reads through a link from any site whatever
        // runs PHP (finding 41); under DSO it is also every site's PHP.
        // Not under PHP-FPM/suPHP/CGI with link protection on (coordinator,
        // 18 Dec 2026): each site's PHP runs as its account, public_html
        // 0750:nobody keeps other accounts out, and Apache, the only one in,
        // does not follow another account's link. Counting it there listed
        // nearly every site of a real server. Under DSO, PHP itself is the
        // shared user: always a path.
        $web = self::webUid();
        if ($web !== null) {
            if (self::defaultHandler() === 'dso') { $readers[$web] = self::SHARED; }
            else {
                self::$linkState = self::$linkState ?? (string) (self::linkProtection()['state'] ?? 'unknown');
                if (!in_array(self::$linkState, ['on', 'other'], true)) { $readers[$web] = self::WEB; }
            }
        }
        unset($readers[(int) $st['uid']]);

        $byFile = $passed = [];
        $blockedAt = $unsure = null;
        foreach ($readers as $uid => $label) {
            $gids = $acct['groups'][$uid] ?? [];
            $via = self::bitFor($uid, $gids, $st, 4) ? 'mode' : (self::aclGrants($acl, $uid, $gids) ? 'access list' : null);
            if ($via === null) { continue; }
            $byFile[$uid] = $via;
            $shut = self::closedParent(dirname($f), $uid, $gids);
            if ($shut === null) { $passed[$uid] = $label; }
            elseif ($shut[1]) { $unsure = $unsure ?? $shut[0]; }
            elseif ($blockedAt === null) { $blockedAt = $shut[0]; }
        }
        if (!$byFile) { return $base + ['verdict' => 'ok']; }
        if (!$passed && $unsure !== null) {
            return $base + ['verdict' => 'unknown', 'why' => 'the access list of the folder ' . $unsure . ' could not be read'];
        }
        if (!$passed) {
            return $base + ['verdict' => 'folder', 'why' => 'readable by ' . (in_array('access list', $byFile, true) ? 'its access list' : 'mode')
                    . ', but the folder ' . $blockedAt . ' does not let other accounts in'];
        }
        $names = array_values($passed);
        $who = count($names) . ' other account' . (count($names) === 1 ? '' : 's');
        if (in_array(self::SHARED, $names, true)) { $who .= ' (including PHP\'s shared user, so every site)'; }
        elseif (in_array(self::WEB, $names, true)) { $who .= ' (including the web server\'s user, which a link from any site can use)'; }
        $how = array_values(array_unique(array_intersect_key($byFile, $passed)));
        return $base + ['verdict' => 'readable', 'readers' => count($names), 'who' => $who, 'how' => $how]
                     + self::advice((int) $st['uid'], $mode);
    }

    /** Does $uid get $bit (4 read, 1 search) on $st by owner, group or other bits? */
    private static function bitFor(int $uid, array $gids, array $st, int $bit): bool
    {
        $m = $st['mode'] & 0777;
        if ($uid === (int) $st['uid']) { return (bool) ($m & ($bit << 6)); }
        if (isset($gids[(int) $st['gid']])) { return (bool) ($m & ($bit << 3)); }
        return (bool) ($m & $bit);
    }

    public const SHARED = 'PHP\'s shared user';
    public const WEB    = 'the web server\'s user';

    /**
     * The first folder above the file that $uid cannot pass: [folder, unsure],
     * or null when every folder lets it through. Mode bits first; a folder
     * they shut is then asked for its access list, which can let $uid in.
     * unsure: that list could not be read.
     */
    private static function closedParent(string $dir, int $uid, array $gids): ?array
    {
        for ($d = $dir, $i = 0; $i < 32; $d = dirname($d), $i++) {
            $s = @stat($d);
            if ($s === false) { return [$d, true]; }
            if (!self::bitFor($uid, $gids, $s, 1)) {
                $lines = self::dirAcl($d);
                if ($lines === null) { return [$d, true]; }
                if (self::aclPermits($lines, $uid, $gids, (int) $s['uid'], (int) $s['gid'], 1) !== true) { return [$d, false]; }
            }
            if ($d === '/' || $d === '.' || $d === dirname($d)) { break; }
        }
        return null;
    }

    /** getfacl lines of a folder, cached for the run; null unreadable or no getfacl. */
    private static function dirAcl(string $d): ?array
    {
        if (array_key_exists($d, self::$dirAcl)) { return self::$dirAcl[$d]; }
        $bin = self::getfacl();
        if ($bin === null) { return self::$dirAcl[$d] = null; }
        $o = []; $rc = 1;
        @exec(escapeshellarg($bin) . ' -n -p --omit-header ' . escapeshellarg($d) . ' 2>/dev/null', $o, $rc);
        if (count(self::$dirAcl) > 20000) { self::$dirAcl = []; }
        return self::$dirAcl[$d] = $rc === 0 ? $o : null;
    }

    /**
     * POSIX access-list check (acl(5)) from `getfacl -n` lines: owner entry,
     * then a named user (masked), then the owning and named groups (masked;
     * any group matching but none granting is a refusal), then other.
     * null when the list has no extended entries (the mode bits decide).
     */
    public static function aclPermits(array $lines, int $uid, array $gids, int $ownerUid, int $ownerGid, int $bit): ?bool
    {
        $e = ['user' => [], 'group' => []];
        $base = ['user' => null, 'group' => null, 'mask' => null, 'other' => null];
        $ext = false;
        foreach ($lines as $l) {
            $l = trim(preg_replace('/\s*#.*$/', '', (string) $l));
            if (!preg_match('/^(user|group|mask|other):(\d*):([r-])([w-])([xX-])/', $l, $m)) { continue; }
            $p = ($m[3] === 'r' ? 4 : 0) | ($m[4] === 'w' ? 2 : 0) | ($m[5] !== '-' ? 1 : 0);
            if ($m[2] === '') { $base[$m[1]] = $p; continue; }
            $ext = true;
            $e[$m[1]][(int) $m[2]] = $p;
        }
        if (!$ext && $base['mask'] === null) { return null; }
        $mask = $base['mask'] ?? 7;
        if ($uid === $ownerUid) { return (bool) ((int) $base['user'] & $bit); }
        if (isset($e['user'][$uid])) { return (bool) ($e['user'][$uid] & $mask & $bit); }
        $matched = false;
        if (isset($gids[$ownerGid])) {
            $matched = true;
            if ((int) $base['group'] & $mask & $bit) { return true; }
        }
        foreach ($e['group'] as $g => $p) {
            if (!isset($gids[$g])) { continue; }
            $matched = true;
            if ($p & $mask & $bit) { return true; }
        }
        if ($matched) { return false; }
        return (bool) ((int) $base['other'] & $bit);
    }

    /** Does the file's own access list let $uid read? */
    private static function aclGrants(array $acl, int $uid, array $gids): bool
    {
        foreach ($acl as [$kind, $id]) {
            if (($kind === 'user' && $id === $uid) || ($kind === 'group' && isset($gids[$id]))) { return true; }
        }
        return false;
    }

    /**
     * The mode to advise, keeping the site working with how PHP runs for this
     * account. Where PHP runs as a shared user no mode both works and
     * protects, so none is given.
     */
    public static function advice(int $uid, int $mode): array
    {
        $h = self::phpRunsAs(self::name($uid));
        if ($h === 'user') {
            return ['advise' => '0600', 'advice' => 'PHP runs as the account here, so 600 keeps the site working and shuts other accounts out'];
        }
        if ($h === 'shared') {
            return ['advise' => null, 'advice' => 'PHP runs as a shared user here (Apache\'s module), so 600 would break the site and '
                    . '640 would not protect it. Run PHP as the account (PHP-FPM) first'];
        }
        return ['advise' => null, 'advice' => 'No mode is advised: how PHP runs for this account could not be determined (' . $h . ')'];
    }

    /** 'user', 'shared', or why it is not known. */
    public static function phpRunsAs(string $user): string
    {
        $r = self::root();
        if (self::$fpmUsers === null) {
            self::$fpmUsers = [];
            foreach (glob("$r/opt/cpanel/ea-php*/root/etc/php-fpm.d/*.conf") ?: [] as $pool) {
                $c = (string) @file_get_contents($pool, false, null, 0, 65536);
                if (preg_match_all('/^\s*user\s*=\s*"?([A-Za-z0-9._-]+)"?\s*$/mi', $c, $m)) {
                    foreach ($m[1] as $u) { self::$fpmUsers[$u] = true; }
                }
            }
        }
        if (isset(self::$fpmUsers[$user])) { return 'user'; }
        $h = self::defaultHandler();
        if (in_array($h, ['suphp', 'lsapi', 'cgi', 'fcgi', 'fpm'], true)) { return 'user'; }
        if ($h === 'dso') { return 'shared'; }
        return $h === '' ? 'cPanel\'s PHP handler file is missing or unreadable' : $h;
    }

    /** The default PHP version's handler, lower case; '' unreadable; a sentence when not named. */
    private static function defaultHandler(): string
    {
        if (self::$defaultHandler !== null) { return self::$defaultHandler; }
        $pc = @file_get_contents(self::root() . '/etc/cpanel/ea4/php.conf');
        if ($pc === false) { return self::$defaultHandler = ''; }
        if (!preg_match('/^default:\s*(\S+)/mi', $pc, $d) || !preg_match('/^' . preg_quote(trim($d[1], '"\''), '/') . ':\s*(\S+)/mi', $pc, $h)) {
            return self::$defaultHandler = 'the default PHP version\'s handler is not named in cPanel\'s PHP handler file';
        }
        $v = strtolower(trim($h[1], '"\''));
        return self::$defaultHandler = in_array($v, ['suphp', 'lsapi', 'cgi', 'fcgi', 'fpm', 'dso'], true) ? $v : 'unknown PHP handler "' . $v . '"';
    }

    /**
     * The web server's user, under every PHP handler: Apache follows a link
     * to the file as this user whatever runs PHP (finding 41). The handler
     * only decides the label and the advice.
     */
    private static function webUid(): ?int
    {
        $a = self::accounts();
        foreach (['nobody', 'apache', 'www-data'] as $n) {
            if (isset($a['byName'][$n])) { return $a['byName'][$n]; }
        }
        return null;
    }

    /** Named users and groups other than the owner the file's access list lets read: [[kind, id]]; null unreadable. */
    private static function aclReaders(string $f, int $owner): ?array
    {
        $bin = self::getfacl();
        if ($bin === null) { return []; }
        $o = []; $rc = 1;
        @exec(escapeshellarg($bin) . ' -n -p --omit-header --skip-base ' . escapeshellarg($f) . ' 2>/dev/null', $o, $rc);
        if ($rc !== 0) { return null; }
        $mask = 7;
        foreach ($o as $l) { if (preg_match('/^mask::([r-])/', trim($l), $m)) { $mask = $m[1] === 'r' ? 7 : 0; } }
        $who = [];
        foreach ($o as $l) {
            if ($mask && preg_match('/^(user|group):(\d+):r/', trim($l), $m) && !($m[1] === 'user' && (int) $m[2] === $owner)) {
                $who[] = [$m[1], (int) $m[2]];
            }
        }
        return $who;
    }

    private static function getfacl(): ?string
    {
        if (getenv('SG_NO_GETFACL')) { return null; }
        foreach (['/usr/bin/getfacl', '/bin/getfacl'] as $b) { if (is_executable($b)) { return $b; } }
        return null;
    }

    /**
     * Accounts (uid >= 500, with a home) and the groups each is in.
     * @return array{uids:array<int,string>,groups:array<int,array<int,bool>>,byName:array<string,int>}
     */
    public static function accounts(): array
    {
        if (self::$acct !== null) { return self::$acct; }
        $r = self::root();
        $uids = $groups = $byName = [];
        foreach (@file("$r/etc/passwd", FILE_IGNORE_NEW_LINES) ?: [] as $l) {
            $p = explode(':', $l);
            if (count($p) < 7) { continue; }
            $uid = (int) $p[2];
            $byName[$p[0]] = $uid;
            if ($uid >= 500 && $uid < 65534) { $uids[$uid] = $p[0]; }
            $groups[$uid][(int) $p[3]] = true;
        }
        foreach (@file("$r/etc/group", FILE_IGNORE_NEW_LINES) ?: [] as $l) {
            $p = explode(':', $l);
            if (count($p) < 4 || $p[3] === '') { continue; }
            foreach (explode(',', $p[3]) as $u) {
                if (isset($byName[$u])) { $groups[$byName[$u]][(int) $p[2]] = true; }
            }
        }
        return self::$acct = ['uids' => $uids, 'groups' => $groups, 'byName' => $byName];
    }

    private static function name(int $uid): string
    {
        $a = self::accounts();
        $n = array_search($uid, $a['byName'], true);
        if ($n !== false) { return (string) $n; }
        return function_exists('posix_getpwuid') && ($p = @posix_getpwuid($uid)) ? (string) $p['name'] : (string) $uid;
    }

    private static function grname(int $gid): string
    {
        return function_exists('posix_getgrgid') && ($g = @posix_getgrgid($gid)) ? (string) $g['name'] : (string) $gid;
    }

    // ── The check, kept for the panel ────────────────────────────────────────

    /**
     * Run both checks and store the result with its time. Accepted entries
     * (setting xacct_accepted: path => mode) are hidden until the mode lets
     * more in than when accepted.
     */
    public static function check(?int $now = null, ?float $deadline = null): array
    {
        $now = $now ?? time();
        self::reset();
        $link = self::linkProtection();
        $wp = self::wpConfigs($deadline);
        $acc = json_decode((string) (Database::setting('xacct_accepted', '{}') ?? '{}'), true) ?: [];
        $shown = [];
        $hidden = 0;
        foreach ($wp['readable'] as $e) {
            $was = $acc[$e['path']] ?? null;
            if ($was !== null && (octdec($e['mode']) & ~octdec((string) $was) & 0777) === 0) { $hidden++; continue; }
            $shown[] = $e;
        }
        $wp['readable'] = $shown;
        $wp['accepted'] = $hidden;
        $sev = null;
        if ($link['state'] === 'off' && $shown) { $sev = 'high'; }
        elseif ($link['state'] === 'off' || $shown) { $sev = 'medium'; }
        $res = ['checked_at' => $now, 'link' => $link, 'wp' => $wp, 'severity' => $sev];
        Database::setSetting('xacct_last', (string) json_encode($res));
        Logger::info('Cross-account check: link protection ' . $link['state'] . ', ' . count($shown) . ' wp-config.php readable by other accounts'
                     . ($wp['cut'] ? ', ' . $wp['cut'] . ' sites not checked' : ''));
        return $res;
    }

    public static function last(): ?array
    {
        $r = json_decode((string) (Database::setting('xacct_last', '') ?? ''), true);
        return is_array($r) ? $r : null;
    }

    /** Hide one entry until it gets worse. */
    public static function accept(string $path): bool
    {
        $last = self::last();
        foreach ($last['wp']['readable'] ?? [] as $e) {
            if ($e['path'] === $path) {
                $acc = json_decode((string) (Database::setting('xacct_accepted', '{}') ?? '{}'), true) ?: [];
                $acc[$path] = $e['mode'];
                Database::setSetting('xacct_accepted', (string) json_encode($acc));
                Logger::info('Cross-account: accepted ' . $path . ' at mode ' . $e['mode']);
                return true;
            }
        }
        return false;
    }
}
