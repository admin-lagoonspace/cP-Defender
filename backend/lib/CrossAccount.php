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
                ? self::nginx()
                : ['state' => 'unknown', 'detail' => 'No Apache configuration was found, so whether links between accounts are followed could not be determined'];
        }
        $seen = [];
        $vals = [];
        // ServerRoot: /etc/apache2 for cPanel's conf/httpd.conf, /etc/httpd for
        // the distribution's, /etc/apache2 for Debian's apache2.conf.
        $server = substr($conf, -strlen('/apache2.conf')) === '/apache2.conf' ? dirname($conf) : dirname($conf, 2);
        // SymlinkProtect is cPanel's (SERV-90); the distribution's Apache has
        // no such directive, so it is judged from Options instead.
        if (substr($conf, -strlen('/etc/apache2/conf/httpd.conf')) !== '/etc/apache2/conf/httpd.conf') {
            return self::plainApache($conf, $server);
        }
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

    /** Config lines read for plain Apache or nginx, all files together. */
    public const MAX_CONF_LINES = 200000;

    /**
     * Plain Apache (SERV-163): there is no SymlinkProtect outside cPanel, so
     * the page said "off" whatever the server did. Judged instead from the
     * Options each site folder gets: protected where FollowSymLinks is off or
     * SymLinksIfOwnerMatch is on. Server, VirtualHost and <Directory> Options
     * are merged as Apache does, shortest path first, from its default
     * (FollowSymLinks). A regex section, Options where this cannot follow
     * them, or a folder named with a variable: unknown, never a guess.
     * @return array{state:string,detail:string}
     */
    private static function plainApache(string $conf, string $server): array
    {
        $seen = []; $lines = [];
        $err = self::confLines($conf, $server, $seen, $lines, '#^Include(?:Optional)?\s+"?([^"\s]+)"?#i');
        if ($err !== '') {
            return ['state' => 'unknown', 'detail' => 'Apache\'s configuration could not be read (' . $err . '), so this could not be determined'];
        }
        $top = []; $vh = []; $dirs = []; $stack = []; $mainRoot = ''; $userDir = '';
        $why = function (string $s): array {
            return ['state' => 'unknown', 'detail' => 'Apache\'s configuration ' . $s . ', so whether links between accounts are followed could not be determined'];
        };
        foreach ($lines as $l) {
            if (preg_match('#^</\s*([A-Za-z]+)#', $l, $m)) {
                $t = array_pop($stack);
                if ($t !== null && $t['tag'] === 'directory' && isset($t['dir'])) { $dirs[] = $t['dir']; }
                continue;
            }
            if (preg_match('#^<\s*([A-Za-z]+)\s*([^>]*)>#', $l, $m)) {
                $tag = strtolower($m[1]); $arg = trim($m[2], " \t\"'");
                $e = ['tag' => $tag];
                if ($tag === 'virtualhost') { $vh[] = ['root' => '', 'name' => $arg, 'ops' => []]; $e['vh'] = count($vh) - 1; }
                if ($tag === 'directory') {
                    if ($arg === '' || $arg[0] === '~') { $e['regex'] = true; }
                    else { $e['dir'] = ['path' => rtrim($arg, '/') ?: '/', 'ops' => [], 'ao' => null, 'n' => count($dirs) + count($stack)]; }
                }
                if ($tag === 'directorymatch') { $e['regex'] = true; }
                $stack[] = $e;
                continue;
            }
            $in = array_values(array_filter($stack, function ($e) { return !in_array($e['tag'], ['ifmodule', 'ifdefine', 'ifversion'], true); }));
            $cur = $in ? $in[count($in) - 1] : null;
            if (preg_match('#^Options\s+(.+)$#i', $l, $m)) {
                $ops = preg_split('/\s+/', trim($m[1])) ?: [];
                if ($cur === null) { $top[] = $ops; continue; }
                if ($cur['tag'] === 'virtualhost') { $vh[$cur['vh']]['ops'][] = $ops; continue; }
                if ($cur['tag'] === 'directory' && empty($cur['regex'])) {
                    $k = count($stack) - 1;
                    while ($stack[$k]['tag'] !== 'directory') { $k--; }
                    $stack[$k]['dir']['ops'][] = $ops;
                    continue;
                }
                // Apache ignores the link options inside <Location>; elsewhere
                // (<Files>, regex sections) only a line that touches them matters.
                if (in_array($cur['tag'], ['location', 'locationmatch'], true)) { continue; }
                if (!preg_match('/(FollowSymLinks|SymLinksIfOwnerMatch|\bAll\b|\bNone\b)/i', $m[1]) && preg_match('/^[+-]/', trim($m[1]))) { continue; }
                return $why('sets the link options inside <' . $cur['tag'] . '>');
            }
            if (preg_match('#^AllowOverride\s+(.+)$#i', $l, $m) && $cur !== null && $cur['tag'] === 'directory' && empty($cur['regex'])) {
                $k = count($stack) - 1;
                while ($stack[$k]['tag'] !== 'directory') { $k--; }
                $stack[$k]['dir']['ao'] = trim($m[1]);
                continue;
            }
            if (preg_match('#^DocumentRoot\s+"?([^"\s]+)"?#i', $l, $m)) {
                $vi = null;
                foreach ($stack as $e) { if (isset($e['vh'])) { $vi = $e['vh']; } }
                if ($vi === null) { $mainRoot = $m[1]; } else { $vh[$vi]['root'] = $m[1]; }
                continue;
            }
            if (preg_match('#^ServerName\s+"?([^"\s]+)#i', $l, $m)) {
                foreach ($stack as $e) { if (isset($e['vh'])) { $vh[$e['vh']]['name'] = $m[1]; } }
                continue;
            }
            if ($cur === null && preg_match('#^UserDir\s+(\S+)#i', $l, $m)) { $userDir = trim($m[1], '"'); }
        }
        $roots = [];
        foreach ($vh as $v) { if ($v['root'] !== '') { $roots[] = ['path' => $v['root'], 'name' => $v['name'], 'ops' => $v['ops']]; } }
        if (!$roots && $mainRoot !== '') { $roots[] = ['path' => $mainRoot, 'name' => 'the main server', 'ops' => []]; }
        if ($userDir !== '' && strcasecmp($userDir, 'disabled') !== 0 && strcasecmp($userDir, 'enabled') !== 0 && $userDir[0] !== '/') {
            $roots[] = ['path' => '/home/*/' . $userDir, 'name' => 'UserDir', 'ops' => []];
        }
        if (!$roots) { return $why('names no site folder (DocumentRoot)'); }
        $open = [];
        foreach ($roots as $r) {
            $d = rtrim($r['path'], '/') ?: '/';
            if (strpos($d, '${') !== false || strpos($d, '$') !== false) { return $why('names a site folder with a variable (' . $d . ')'); }
            $f = ['follow' => true, 'owner' => false];
            foreach (array_merge($top, $r['ops']) as $ops) { $f = self::applyOptions($f, $ops); }
            $hit = array_values(array_filter($dirs, function ($x) use ($d) { return self::dirCovers($x['path'], $d); }));
            usort($hit, function ($a, $b) {
                return [substr_count($a['path'], '/'), $a['n']] <=> [substr_count($b['path'], '/'), $b['n']];
            });
            $ao = 'None';   // Apache 2.4's default
            foreach ($hit as $x) {
                foreach ($x['ops'] as $ops) { $f = self::applyOptions($f, $ops); }
                if ($x['ao'] !== null) { $ao = $x['ao']; }
            }
            if ($f['follow'] && !$f['owner']) { $open[] = $r['name'] . ' (' . $d . ')'; }
            // A site's own .htaccess may switch FollowSymLinks back on when
            // AllowOverride lets it set Options: the account decides, not the server.
            elseif (self::overrideFollows($ao)) { $open[] = $r['name'] . ' (' . $d . ', its .htaccess may turn FollowSymLinks on: AllowOverride ' . $ao . ')'; }
        }
        if ($open) {
            return ['state' => 'off', 'server' => 'apache', 'detail' => 'Apache follows links in ' . count($open) . ' of ' . count($roots) . ' site folder(s) without checking the owner (FollowSymLinks): '
                    . implode(', ', array_slice($open, 0, 3)) . (count($open) > 3 ? ', and ' . (count($open) - 3) . ' more' : '')];
        }
        return ['state' => 'on', 'detail' => 'In Apache\'s configuration every site folder (' . count($roots) . ') has FollowSymLinks off or SymLinksIfOwnerMatch on'];
    }

    /** One Options line applied to {follow, owner}: bare words replace, +/- modify. */
    private static function applyOptions(array $f, array $ops): array
    {
        $rel = $ops && ($ops[0][0] === '+' || $ops[0][0] === '-');
        if (!$rel) { $f = ['follow' => false, 'owner' => false]; }
        foreach ($ops as $o) {
            $sign = ($o[0] === '+' || $o[0] === '-') ? $o[0] : '+';
            $w = strtolower(ltrim($o, '+-'));
            $on = $sign === '+';
            if ($w === 'followsymlinks' || $w === 'all') { $f['follow'] = $on; }
            elseif ($w === 'symlinksifownermatch') { $f['owner'] = $on; }
            elseif ($w === 'none' && !$rel) { $f = ['follow' => false, 'owner' => false]; }
        }
        return $f;
    }

    /** Does AllowOverride $v let a .htaccess turn FollowSymLinks on? */
    private static function overrideFollows(string $v): bool
    {
        foreach (preg_split('/\s+/', strtolower(trim($v))) ?: [] as $t) {
            if ($t === 'all' || $t === 'options') { return true; }
            if (strpos($t, 'options=') === 0 && preg_match('/(^|[=,])(followsymlinks|all)(,|$)/', $t)) { return true; }
        }
        return false;
    }

    /** Does <Directory $p> (wildcards allowed) apply to folder $d? */
    private static function dirCovers(string $p, string $d): bool
    {
        if ($p === '/') { return true; }
        $pp = explode('/', trim($p, '/')); $dp = explode('/', trim($d, '/'));
        if (count($pp) > count($dp)) { return false; }
        return fnmatch(implode('/', $pp), implode('/', array_slice($dp, 0, count($pp))), FNM_PATHNAME);
    }

    /**
     * nginx (SERV-163): on where every server has disable_symlinks on or
     * if_not_owner (its own, else the http block's); nginx's default is off.
     * A location that sets it otherwise, or a config that cannot be read: unknown.
     * @return array{state:string,detail:string}
     */
    private static function nginx(): array
    {
        $r = self::root();
        $conf = "$r/etc/nginx/nginx.conf";
        if (!is_file($conf)) {
            return ['state' => 'unknown', 'detail' => 'nginx is installed but /etc/nginx/nginx.conf was not found, so this could not be determined'];
        }
        $seen = []; $lines = [];
        $err = self::confLines($conf, "$r/etc/nginx", $seen, $lines, '#^include\s+"?([^";\s]+)"?\s*;#i');
        if ($err !== '') {
            return ['state' => 'unknown', 'detail' => 'nginx\'s configuration could not be read (' . $err . '), so this could not be determined'];
        }
        $text = implode("\n", $lines);
        $stack = []; $http = null; $servers = []; $tok = '';
        foreach (preg_split('/([{};])/', $text, -1, PREG_SPLIT_DELIM_CAPTURE) ?: [] as $p) {
            if ($p === '{') {
                $w = strtolower((string) strtok(trim($tok), " \t\n"));
                $stack[] = $w;
                if ($w === 'server' && in_array('http', $stack, true)) { $servers[] = ['val' => null, 'name' => '', 'loc' => false]; }
                $tok = ''; continue;
            }
            if ($p === '}') { array_pop($stack); $tok = ''; continue; }
            if ($p !== ';') { $tok .= $p; continue; }
            $d = preg_split('/\s+/', trim($tok)) ?: []; $tok = '';
            $key = strtolower($d[0] ?? '');
            $here = $stack ? end($stack) : '';
            $inServer = in_array('server', $stack, true) && $servers;
            if ($key === 'disable_symlinks') {
                $v = strtolower($d[1] ?? '');
                if ($here === 'http') { $http = $v; }
                elseif ($here === 'server' && $inServer) { $servers[count($servers) - 1]['val'] = $v; }
                elseif ($inServer) { $servers[count($servers) - 1]['loc'] = true; }
            } elseif ($key === 'server_name' && $here === 'server' && $inServer) {
                $servers[count($servers) - 1]['name'] = (string) ($d[1] ?? '');
            }
        }
        if (!$servers) {
            return ['state' => 'unknown', 'detail' => 'nginx\'s configuration has no server block that this could read, so this could not be determined'];
        }
        $open = []; $loc = [];
        foreach ($servers as $i => $s) {
            $name = $s['name'] !== '' ? $s['name'] : 'server ' . ($i + 1);
            if ($s['loc']) { $loc[] = $name; }
            if (!in_array($s['val'] ?? $http ?? 'off', ['on', 'if_not_owner'], true)) { $open[] = $name; }
        }
        if ($open) {
            return ['state' => 'off', 'server' => 'nginx', 'detail' => 'nginx follows links without checking the owner in ' . count($open) . ' of ' . count($servers)
                    . ' server(s) (disable_symlinks off, nginx\'s default): ' . implode(', ', array_slice($open, 0, 3)) . (count($open) > 3 ? ', and ' . (count($open) - 3) . ' more' : '')];
        }
        if ($loc) {
            return ['state' => 'unknown', 'detail' => 'nginx sets disable_symlinks inside a location in ' . implode(', ', array_slice($loc, 0, 3)) . ', so this could not be determined for every folder'];
        }
        return ['state' => 'on', 'detail' => 'In nginx\'s configuration every server (' . count($servers) . ') has disable_symlinks on or if_not_owner'];
    }

    /** Non-comment lines in load order, following includes; '' or why not. */
    private static function confLines(string $file, string $server, array &$seen, array &$lines, string $inc): string
    {
        if (isset($seen[$file])) { return ''; }
        if (count($seen) >= self::MAX_CONF) { return 'more than ' . self::MAX_CONF . ' files'; }
        $seen[$file] = true;
        $c = @file_get_contents($file, false, null, 0, 2097152);
        if ($c === false) { return 'cannot read ' . self::shown($file); }
        $c = preg_replace('/\\\\\r?\n/', ' ', $c);
        foreach (preg_split('/\r\n|\r|\n/', (string) $c) ?: [] as $line) {
            $l = trim($line);
            if ($l === '' || $l[0] === '#') { continue; }
            if (count($lines) >= self::MAX_CONF_LINES) { return 'more than ' . self::MAX_CONF_LINES . ' lines'; }
            if (preg_match($inc, $l, $m)) {
                $pat = $m[1][0] === '/' ? self::root() . $m[1] : $server . '/' . $m[1];
                $hits = glob($pat) ?: [];
                if (!$hits && strpbrk($m[1], '*?[') === false && stripos($l, 'includeoptional') !== 0) { return 'cannot read ' . self::shown($pat); }
                sort($hits);
                foreach ($hits as $h) {
                    if (is_dir($h)) { continue; }
                    if (($e = self::confLines($h, $server, $seen, $lines, $inc)) !== '') { return $e; }
                }
                continue;
            }
            $lines[] = preg_replace('/\s+#.*$/', '', $l);
        }
        return '';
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
