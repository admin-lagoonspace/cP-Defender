<?php
/**
 * The working folder of the ALFA hacker toolkit (SERV-76).
 *
 * The toolkit makes a data folder named after itself beside whatever page it was
 * opened from, and keeps its own command scripts there, symbolic links to the
 * server's root or to other customers' files, and copies of other sites'
 * settings files with the database passwords in them. No rule knew the
 * folder: its scripts are Perl, Python and shell under an .alfa name that
 * neither engine opens, and a copied settings file is not malware by content.
 *
 * Only what is INSIDE is ever judged here. The folder sits in a site root,
 * next to the customer's real index.php. Links are counted from their own
 * text and never followed, opened or moved. Nothing a file says is returned:
 * the caller gets a path and a kind, so no password can reach a log, an alert
 * or a row. The monitor hands new folders to this same code (serverscrub
 * toolkit-check), so there is one verdict and one administrator alert.
 */
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/LinkWatch.php';

class ToolkitFolder
{
    public const MAX_FILES = 500;
    public const MAX_DEPTH = 4;
    public const MAX_READ  = 1048576;
    /** Nothing is listed past this, whatever is in the folder. */
    private const MAX_ENTRIES = 5000;

    /** Kept in step with _TOOLKIT_DIR in monitor.py. */
    private const DIR = '#^(.*?/(?:ALF[A]_DATA(?:__[0-9A-Fa-f]+)?|RIMURU))(?:/|$)#D';

    /** The top toolkit folder this path is, or is inside of; null when none. By name alone. */
    public static function of(string $path): ?string
    {
        $p = str_replace('\\', '/', $path);
        return (strpos($p, '/ALFA' . '_DATA') !== false || strpos($p, '/RIMURU') !== false) && preg_match(self::DIR, $p, $m) ? $m[1] : null;
    }

    /** Is the name proof by itself? RIMURU is a character's name as well, and a fan page may have such a folder. */
    public static function certain(string $dir): bool
    {
        return self::isTop($dir) && substr(str_replace('\\', '/', rtrim($dir, '/\\')), -6) !== 'RIMURU';
    }

    /** The same question as _CGI_ON in monitor.py, with the same 8 KB read. */
    private const CGI_ON = '/^\s*(?:(?:Add|Set)Handler\s+[^\n]*cgi-script|Options\s[^\n]*(?<!-)ExecCGI)/mi';

    /** The folder of an .htaccess that has the server run scripts; null for any other file, and for a cgi-bin. */
    public static function runsCgi(string $path): ?string
    {
        if (strcasecmp(basename($path), '.htaccess') !== 0 || is_link($path) || !is_file($path)) { return null; }
        $d = dirname(str_replace('\\', '/', $path));
        return strcasecmp(basename($d), 'cgi-bin') !== 0
            && preg_match(self::CGI_ON, (string) @file_get_contents($path, false, null, 0, 8192)) === 1 ? $d : null;
    }

    /**
     * Does a folder hold what such a toolkit needs: a command script, and
     * either an .htaccess that has the web server run scripts or a link to
     * outside the account? Read from the folder itself, 500 entries at most. A
     * cgi-bin is a place for exactly that.
     */
    public static function byContent(string $dir): bool
    {
        $dir = rtrim(str_replace('\\', '/', $dir), '/');
        if (strcasecmp(basename($dir), 'cgi-bin') === 0 || is_link($dir) || ($h = @opendir($dir)) === false) { return false; }
        $script = $run = false;
        for ($n = 0; $n < self::MAX_FILES && !($script && $run) && ($e = readdir($h)) !== false; $n++) {
            $p = $dir . '/' . $e;
            if ($e === '.' || $e === '..') { continue; }
            if (is_link($p)) {
                $run = $run || (LinkWatch::judge($p)['rule'] ?? '') === LinkWatch::RULE;
            } elseif (is_file($p)) {
                if (strcasecmp($e, '.htaccess') === 0) {
                    $run = $run || self::runsCgi($p) !== null;
                } else {
                    $c = (string) @file_get_contents($p, false, null, 0, 4096);
                    $script = $script || preg_match('/\A(?:\xEF\xBB\xBF)?\s*#!\s*\S*\b(?:perl|python|ruby|(?:ba|da|k|z|c|tc)?sh|env)/i', $c) === 1;
                }
            }
        }
        closedir($h);
        return $script && $run;
    }

    public static function isTop(string $dir): bool
    {
        return self::of($dir) === rtrim(str_replace('\\', '/', $dir), '/');
    }

    /**
     * The path as a customer may see it: the folder, not what is in it. The
     * toolkit names each copied settings file after the account it came from.
     */
    public static function forCustomer(string $path): string
    {
        return self::of($path) ?? $path;
    }

    /**
     * What the folder holds. $home is the account's home, for telling a link
     * that leaves it from one that does not.
     *
     * @return array{scripts:string[],configs:string[],files:int,more:bool,links:int,out:int,unread:int}
     */
    public static function examine(string $dir, string $home): array
    {
        $r = ['scripts' => [], 'configs' => [], 'files' => 0, 'more' => false, 'links' => 0, 'out' => 0, 'unread' => 0];
        $home  = rtrim(str_replace('\\', '/', $home), '/');
        $todo  = [[rtrim(str_replace('\\', '/', $dir), '/'), 1]];
        $seen  = 0;
        while ($todo) {
            [$d, $depth] = array_shift($todo);
            if (is_link($d)) { continue; }
            $h = @opendir($d);
            if ($h === false) { $r['unread']++; continue; }
            while (($n = readdir($h)) !== false) {
                if ($n === '.' || $n === '..') { continue; }
                if (++$seen > self::MAX_ENTRIES) { $r['more'] = true; $todo = []; break; }
                $p = $d . '/' . $n;
                if (is_link($p)) {
                    $r['links']++;
                    if (self::leaves($p, $d, $home)) { $r['out']++; }
                } elseif (is_dir($p)) {
                    if ($depth < self::MAX_DEPTH) { $todo[] = [$p, $depth + 1]; } else { $r['more'] = true; }
                } elseif (is_file($p)) {
                    if ($r['files'] >= self::MAX_FILES) { $r['more'] = true; continue; }
                    $r['files']++;
                    if ((int) @filesize($p) === 0) { continue; }
                    $c = @file_get_contents($p, false, null, 0, self::MAX_READ);
                    if ($c === false) { $r['unread']++; continue; }
                    $k = self::kind($p, $c);
                    if ($k !== null) { $r[$k][] = $p; }
                }
            }
            closedir($h);
        }
        return $r;
    }

    /** 'configs', 'scripts', or null for anything that does not run and holds no password. */
    public static function kind(string $path, string $c): ?string
    {
        $runs = preg_match('/(?<![\w$])(?<!->|::)(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s*\(/i', $c) === 1;
        if (!$runs && self::holdsCredentials($c)) { return 'configs'; }
        if (preg_match('/<\?(?:php\b|=)/i', $c) || (Heuristics::isPhpName($path) && strpos($c, '<?') !== false)) { return 'scripts'; }
        if (preg_match('/\A(?:\xEF\xBB\xBF)?\s*#!\s*\S*\b(?:perl|python|ruby|php|node|(?:ba|da|k|z|c|tc)?sh|env)/i', $c)) { return 'scripts'; }
        // A command script that lost its first line.
        return preg_match('/^\s*(?:use\s+(?:strict|warnings|CGI|Socket|IO::Socket)\b|import\s+(?:os|cgi|sys|socket|subprocess)\b'
                        . '|print\s*\(?\s*["\']Content-type:)/mi', $c) ? 'scripts' : null;
    }

    /** An application's settings with a database password in them: WordPress, WHMCS, Joomla, Laravel, Drupal, Magento, PrestaShop. */
    private static function holdsCredentials(string $c): bool
    {
        foreach ([
            '/DB_PASS(?:WORD|WD)?_?[\'"]?\s*(?:,|=>|=|:)[ \t]*[\'"]?[^\'"\s)]/i',
            '/\$db\s*\[[^;=]{0,60}\[\s*[\'"]password[\'"]\s*\]\s*=\s*[\'"][^\'"]/i',
        ] as $one) { if (preg_match($one, $c)) { return true; } }
        foreach ([
            ['/\$(?:db_?pass\w*|mysql_pass\w*|password)\s*=\s*[\'"][^\'"]/i', '/\$(?:db_?(?:user|name|host)\w*|user|db|host|mysql_(?:user|host|db)\w*)\s*=\s*[\'"]/i'],
            ['/[\'"]password[\'"]\s*=>\s*[\'"][^\'"]/i', '/[\'"](?:database|dbname|hostname|host)[\'"]\s*=>/i'],
            ['/<password>\s*(?:<!\[CDATA\[)?[^<\]\s]/i', '/<dbname>/i'],
        ] as [$pass, $with]) { if (preg_match($pass, $c) && preg_match($with, $c)) { return true; } }
        return false;
    }

    /** Does this link point out of the account? Read from its text alone; the target is never touched. */
    private static function leaves(string $link, string $dir, string $home): bool
    {
        $t = @readlink($link);
        if ($t === false || $t === '') { return false; }
        $t = str_replace('\\', '/', $t);
        $out = [];
        foreach (explode('/', $t[0] === '/' ? $t : $dir . '/' . $t) as $s) {
            if ($s === '' || $s === '.') { continue; }
            if ($s === '..') { array_pop($out); } else { $out[] = $s; }
        }
        $t = '/' . implode('/', $out);
        return $home === '' ? $t === '/' : strpos($t . '/', $home . '/') !== 0;
    }
}
