<?php
/**
 * CoreRewriter: plugin or theme code that writes the site's index.php,
 * wp-config.php, .htaccess or a WordPress core file from a timed job, or every
 * time the site loads (SERV-63).
 *
 * On 12 Dec 2026 two sites had their index.php repaired 94 and 62 times in a
 * day. The writer was a fake must-use plugin of some hundred KB with a WordPress
 * job every 30 seconds. Repairs stop after three since 4.41.3, but the writer
 * stayed: of four inert copies of its shape (content inline, encoded, padded,
 * kept in an option) the scan and the monitor each missed three.
 *
 * WHAT IT ASKS, of the code and never of names or bytes:
 *   1. is there a write (file_put_contents, fopen for writing, copy, rename,
 *      WP_Filesystem) whose target works out to one of those files;
 *   2. is the function it is in reached, inside this file, from a hook that
 *      the file schedules, or from one that runs on every load.
 * No genuine plugin has a reason to replace index.php that way. .htaccess and
 * wp-config.php are changed by many, so there it also takes content that does
 * not come from the file itself and is encoded, stored or a whole new file.
 *
 * It only reports. A migration or hardening tool could do this on purpose, and
 * a must-use plugin moved by mistake breaks a site.
 *
 * It reads one file. A job registered in one file and a write in another are
 * not connected. Mirrored by class CoreRewriter in monitor.py, step for step;
 * tests/fixtures/timed_core_rewriter.json is run through both.
 */
declare(strict_types=1);

require_once __DIR__ . '/PhpFlow.php';

final class CoreRewriter
{
    public const MAX = 2097152;
    private const MAX_TOKENS = 200000;
    private const MAX_FNS    = 3000;
    private const MAX_SINKS  = 400;
    private const MAX_STEPS  = 2000;

    private const PLACE = '#^(.*)/wp-content/(?:(mu-plugins|plugins|themes)/(?:.*/)?)?[^/]+\.php$#Di';
    private const TOP   = '#/wp-content/(?:[^/]+|mu-plugins/[^/]+|themes/[^/]+/functions)\.php$#Di';
    /** What maybe() looks for, on lower-case text. A target ends its string, or a variable follows. */
    private const ROOTS = '/abspath|__dir__|__file__|get_home_path|document_root|wp(?:_content|_plugin|mu_plugin)_dir/';
    private const NAMES = '/(?:index|wp-(?:config|load|settings|blog-header|login|cron|activate|signup|mail|comments-post|links-opml|trackback))\.php[\'"]|\.htaccess[\'"]|wp-(?:includes|admin)(?:\/[\w.\/-]*)?[\'"{$]/';
    private const WRITE = '/file_put_contents|fopen|put_contents|(?:copy|rename|move)[\'"\s]*\(|[\'"](?:copy|rename)[\'"]/';
    private const LOADS = '/(?:require|include)(?:_once)?[\s(]*(?:abspath|get_home_path\s*\(\s*\))\s*\.\s*(?:\'[^\']*\'|"[^"]*")[\s)]*;/';
    private const HOOKS = '/add_(?:action|filter)|wp_schedule_|plugin name:/';
    private const CODED = '/(?:base64_decode|str_rot13|strrev|hex2bin|\bchr)\s*\(/';
    private const PIECES = '/(?:base64_decode|str_rot13|strrev|hex2bin|\bchr)\s*\([^()]*\)\s*\.|\.\s*(?:base64_decode|str_rot13|strrev|hex2bin|chr)\s*\(/';
    private const TARGET = '#^\x01/(?:(index\.php|wp-(?:load|settings|blog-header|login|cron|activate|signup|mail|comments-post|links-opml|trackback)\.php|wp-(?:admin|includes)/.+\.php)|(wp-config\.php|(?:wp-(?:admin|includes)/)?\.htaccess))$#Ds';
    /** Hooks that run on every request, or on every dashboard page. */
    private const LOAD = ['muplugins_loaded', 'plugins_loaded', 'setup_theme', 'after_setup_theme', 'init', 'widgets_init', 'wp_loaded', 'parse_request',
                          'send_headers', 'wp', 'template_redirect', 'wp_head', 'wp_footer', 'shutdown', 'admin_init', 'cron_schedules'];
    private const ASKED = '/(?<![\w$])(?:current_user_can|check_admin_referer|check_ajax_referer|wp_verify_nonce)\s*\(|\$_(?:GET|POST|REQUEST)\b/i';
    private const READS = '/(?<![\w$])(?:file_get_contents|file|fread|fgets|stream_get_contents|insert_with_markers|extract_from_markers)\s*\(|->\s*(?:get_contents\w*|read)\s*\(/i';
    private const STORED = '/(?<![\w$])(?:get_option|get_site_option|get_transient|get_site_transient)\s*\(/i';
    private const DECODES = '/(?<![\w$])(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode)\s*\(/i';
    private const RULES = '/\b(?:RewriteRule|SetHandler|AddHandler|FilesMatch|ErrorDocument|Redirect(?:Match|Permanent)?)\b|auto_(?:prepend|append)_file/i';
    private const PASS = ['dirname', 'trailingslashit', 'untrailingslashit', 'rtrim', 'realpath', 'wp_normalize_path', 'base64_decode', 'str_rot13', 'strrev', 'hex2bin'];

    private string $txt;
    private string $code;
    /** This file, below the site: "\x01/wp-content/...". */
    private string $rel;
    /** @var array<int,int> opening bracket => its partner */
    private array $pair = [];
    /** @var array<int,array{name:string,open:int,close:int,params:string[],from:int}> */
    private array $fns = [];
    /** @var array<string,array<int,array{0:int,1:int,2:int,3:string}>> name => [offset, from, to, kind] */
    private array $sets = [];
    /** @var array<string,int[]>|null function name => just inside the bracket of each call; read when first asked for */
    private ?array $calls = null;
    private int $steps = 0;
    /** @var array<int,int> offset => its function, once all are known */
    private array $at = [];

    /**
     * Which file it writes and when, or null. Throws when the file is too
     * large or dense to judge: that is "not checked", never "clean".
     * @return array{target:string,timed:bool}|null
     */
    public static function find(string $path, string $content, ?string $lower = null): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (!preg_match(self::PLACE, $p, $m)) { return null; }
        $lower = $lower ?? strtolower($content);
        $top = preg_match(self::TOP, $p) === 1;
        if (!self::maybe($lower, $top)) { return null; }
        if (strlen($content) > self::MAX) { throw new RuntimeException('larger than ' . self::MAX . ' bytes'); }
        $mk = PhpFlow::masks(self::joined($content));
        // Could not be read: "not checked", never "clean".
        if ($mk === null) { throw new RuntimeException('the rule could not read its code'); }
        $r = new self($mk[0], $mk[1], "\x01" . substr($p, strlen($m[1])));
        return $r->judge($top || strpos($lower, 'plugin name:') !== false);
    }

    /**
     * Can this file be one at all? Plain searches, the rarest first, so that
     * nearly every file ends here: reading the code properly costs a hundred
     * times more. Names may be in pieces or encoded, so those are undone first.
     * Mirrored by maybe() in monitor.py.
     */
    private static function maybe(string $low, bool $top): bool
    {
        if (!$top && !preg_match(self::HOOKS, $low)) { return false; }
        if (!preg_match(self::ROOTS, $low)) { return false; }
        if (preg_match('/\\\\[x0-7]/', $low)) { $low = self::unescape($low); }
        // Loading a core file is what every plugin does.
        $low = preg_replace([self::LOADS, '/[\'"]\s*\.\s*[\'"]/'], '', $low);
        if ($low === null) { return true; }                             // PHP gave up: not "no", so it is read in full
        $name = preg_match(self::NAMES, $low) === 1;
        $write = ($name || preg_match(self::CODED, $low)) && preg_match(self::WRITE, $low) === 1;
        if ($name && $write) { return true; }
        // One of the two is encoded whole, or both are and in pieces.
        return $name || $write ? preg_match(self::CODED, $low) === 1 : preg_match(self::PIECES, $low) === 1;
    }

    /** 'ind' . 'ex.php' reads 'index.php'. */
    private static function joined(string $s): string
    {
        return preg_replace('/([\'"])\s*\.\s*\1/', '', $s) ?? $s;
    }

    private function __construct(string $txt, string $code, string $rel)
    {
        $this->txt = $txt; $this->code = $code; $this->rel = $rel;
    }

    private function judge(bool $topRuns): ?array
    {
        $sinks = $this->sinks();
        if (!$sinks) { return null; }
        $this->brackets();
        $this->functions();
        $this->assignments();
        $found = [];
        foreach ($sinks as [$at, $what]) {
            $fn = $this->fnAt($at);
            $a = $this->args($at);
            if ($what[0] === '$') {
                $names = $this->values($what, $at, $fn, 0);
                $what = '';
                foreach ($names as $n) { if (preg_match('/^(?:file_put_contents|fopen|copy|rename)$/Di', $n)) { $what = strtolower($n); } }
                if ($what === '') { continue; }
            }
            $two = in_array($what, ['copy', 'rename', 'move'], true);
            $t = $a[$two ? 1 : 0] ?? null;
            if ($t === null) { continue; }
            if ($what === 'fopen' && !preg_match('/^\s*[\'"](?:[wacx]|r\+|rb\+)/i', $this->slice($a[1] ?? [0, 0]))) { continue; }
            foreach ($this->values($this->slice($t), $t[0], $fn, 0) as $v) {
                if (!preg_match(self::TARGET, self::tidy($v), $m)) { continue; }
                $body = $what === 'fopen' ? $this->bodyOf($fn) : $this->expand($this->slice($two ? $a[0] : ($a[1] ?? [0, 0])), $at, $fn, 0);
                $found[] = [$fn, substr($m[0], 2), ($m[2] ?? '') !== '', $body, $two];
                break;
            }
        }
        if (!$found) { return $this->none(); }
        [$timed, $load] = $this->reached($topRuns);
        foreach ($found as [$fn, $target, $shared, $body, $copied]) {
            $t = isset($timed[$fn]);
            // Asked for by somebody signed in: the owner pressed a button.
            if (!$t && (!isset($load[$fn]) || preg_match(self::ASKED, $this->bodyOf($fn)))) { continue; }
            if ($shared) {
                if (preg_match(self::READS, $body)) { continue; }
                $new = $target === 'wp-config.php' ? strpos($body, '<?') !== false : preg_match(self::RULES, $body) === 1;
                if (!preg_match(self::DECODES, $body) && !($t && ($copied || $new || preg_match(self::STORED, $body)))) { continue; }
            }
            return ['target' => $target, 'timed' => $t];
        }
        return $this->none();
    }

    /** "No" only when everything was looked at. */
    private function none(): ?array
    {
        if ($this->steps > self::MAX_STEPS) { throw new RuntimeException('more to follow than the rule reads'); }
        return null;
    }

    /** Every call that writes, as [just inside its bracket, name]; $f(...) by the variable. */
    private function sinks(): array
    {
        $out = [];
        PhpFlow::all('/(?<![\w$])(function\s+)?(->\s*)?(?<!::)(\$\w+|file_put_contents|fopen|copy|rename|put_contents|move)\s*\(/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($m as $x) {
            if (($x[1][0] ?? '') !== '') { continue; }
            $n = $x[3][0][0] === '$' ? $x[3][0] : strtolower($x[3][0]);
            $meth = ($x[2][0] ?? '') !== '';
            if ($meth ? !in_array($n, ['put_contents', 'copy', 'move'], true) : in_array($n, ['put_contents', 'move'], true)) { continue; }
            $out[] = [$x[0][1] + strlen($x[0][0]), $n];
            if (count($out) >= self::MAX_SINKS) { break; }
        }
        return $out;
    }

    private function brackets(): void
    {
        $stack = []; $n = strlen($this->code); $k = 0;
        for ($i = strcspn($this->code, '(){}[]'); $i < $n; $i += 1 + strcspn($this->code, '(){}[]', $i + 1)) {
            if (++$k > self::MAX_TOKENS) { throw new RuntimeException('more brackets than the rule reads'); }
            $c = $this->code[$i];
            if ($c === '(' || $c === '{' || $c === '[') { $stack[] = [$i, $c === '(' ? ')' : ($c === '{' ? '}' : ']')]; continue; }
            while ($stack) {
                [$o, $want] = array_pop($stack);
                if ($want === $c) { $this->pair[$o] = $i; break; }
            }
        }
    }

    private function functions(): void
    {
        PhpFlow::all('/(?<![\w$>:])function\b\s*&?\s*(\w*)\s*\(/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        if (count($m) > self::MAX_FNS) { throw new RuntimeException('more functions than the rule reads'); }
        foreach ($m as $x) {
            $o = $x[0][1] + strlen($x[0][0]) - 1;
            if (!isset($this->pair[$o])) { continue; }
            $b = $this->pair[$o] + 1;
            $b += strcspn($this->code, '{;', $b);
            if (($this->code[$b] ?? '') !== '{') { continue; }
            preg_match_all('/\$(\w+)/', substr($this->code, $o, $this->pair[$o] - $o), $ps);
            $this->fns[] = ['name' => strtolower($x[1][0]), 'open' => $b, 'close' => $this->pair[$b] ?? strlen($this->code), 'params' => $ps[1], 'from' => $x[0][1]];
        }
    }

    private function fnAt(int $o): int
    {
        if (isset($this->at[$o])) { return $this->at[$o]; }
        $best = -1;
        foreach ($this->fns as $i => $f) {
            if ($f['open'] < $o && $o < $f['close'] && ($best < 0 || $f['open'] > $this->fns[$best]['open'])) { $best = $i; }
        }
        return $this->at[$o] = $best;
    }

    private function bodyOf(int $fn): string
    {
        return $fn < 0 ? $this->txt : (string) substr($this->txt, $this->fns[$fn]['open'], $this->fns[$fn]['close'] - $this->fns[$fn]['open']);
    }

    /** $a = ..; $this->a = ..; const A = ..; define('A', ..); foreach (.. as $a) */
    private function assignments(): void
    {
        PhpFlow::all('/(?:(\$\w+(?:\s*->\s*\w+)?)|\bconst\s+(\w+))\s*=(?![=>~])/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($m as $x) {
            $k = ($x[1][0] ?? '') !== '' ? self::key($x[1][0]) : (string) ($x[2][0] ?? '');
            $s = $x[0][1] + strlen($x[0][0]);
            $this->sets[$k][] = [$x[0][1], $s, $this->endOf($s), ''];
        }
        PhpFlow::all('/(?<![\w$>:])define\s*\(\s*[\'"](\w+)[\'"]\s*,/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($m as $x) {
            $s = $x[0][1] + strlen($x[0][0]);
            $this->sets[$x[1][0]][] = [$x[0][1], $s, $this->endOf($s), ''];
        }
        PhpFlow::all('/(?<![\w$>:])foreach\s*\(/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($m as $x) {
            $s = $x[0][1] + strlen($x[0][0]);
            $e = $this->pair[$s - 1] ?? $s;
            if ($e - $s < 4096 && preg_match('/\sas\s+(?:\$\w+\s*=>\s*)?&?(\$\w+)\s*$/iD', substr($this->code, $s, $e - $s), $v, PREG_OFFSET_CAPTURE)) {
                $this->sets[self::key($v[1][0])][] = [$x[0][1], $s, $s + $v[0][1], 'each'];
            }
        }
    }

    /** "$this -> dir" and "$x->dir" are both "->dir". */
    private static function key(string $v): string
    {
        $v = (string) preg_replace('/\s+/', '', $v);
        $i = strpos($v, '->');
        return $i === false ? $v : (string) substr($v, $i);
    }

    /** Where the expression at $at ends: a ; or a comma or closing bracket not its own. */
    private function endOf(int $at): int
    {
        $n = strlen($this->code);
        for ($i = $at + strcspn($this->code, ';,()[]{}', $at); $i < $n; $i += 1 + strcspn($this->code, ';,()[]{}', $i + 1)) {
            if (strpos('([{', $this->code[$i]) !== false && isset($this->pair[$i])) { $i = $this->pair[$i]; continue; }
            return $i;
        }
        return $n;
    }

    /** @return array<int,array{0:int,1:int}> */
    private function args(int $at): array
    {
        $out = []; $n = strlen($this->code);
        while (count($out) < 16) {
            $e = $this->endOf($at);
            $out[] = [$at, $e];
            if ($e >= $n || $this->code[$e] !== ',') { break; }
            $at = $e + 1;
        }
        return $out;
    }

    private function slice(array $r): string { return (string) substr($this->txt, $r[0], min(1048576, $r[1] - $r[0])); }

    /** @return int[] where this function is called */
    private function callsOf(string $name): array
    {
        if ($this->calls !== null) { return $this->calls[$name] ?? []; }
        $this->calls = [];
        $known = [];
        foreach ($this->fns as $f) { if ($f['name'] !== '') { $known[$f['name']] = true; } }
        PhpFlow::all('/(?<![\w$])(?<!function )(\w+)\s*\(/', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($m as $x) {
            $n = strtolower($x[1][0]);
            if (isset($known[$n])) { $this->calls[$n][] = $x[0][1] + strlen($x[0][0]); }
        }
        return $this->calls[$name] ?? [];
    }

    // ── What an expression works out to ─────────────────────────────────────

    /** @param string[] $a @param string[] $b @return string[] every $a with every $b, 8 at most */
    private static function times(array $a, array $b): array
    {
        $out = [];
        foreach ($a as $x) { foreach ($b as $y) { if (count($out) < 8) { $out[] = (string) substr($x . $y, 0, 4096); } } }
        return $out;
    }

    /**
     * Up to 8 texts: "\x01" stands for the site's own folder, "\x02" for what
     * is not known.
     * @return string[]
     */
    private function values(string $e, int $at, int $fn, int $d): array
    {
        if ($d > 12 || ++$this->steps > self::MAX_STEPS) { return ["\x02"]; }
        $out = [''];
        foreach (self::operands($e) as $o) { $out = self::times($out, $this->operand($o, $at, $fn, $d + 1)); }
        return $out;
    }

    /** The parts between the dots of one expression. @return string[] */
    private static function operands(string $e): array
    {
        $e = trim($e);
        if (strlen($e) > 65536) { return ['?']; }
        $out = []; $from = 0; $depth = 0; $n = strlen($e);
        for ($i = strcspn($e, '\'".()[]{}'); $i < $n; $i += 1 + strcspn($e, '\'".()[]{}', $i + 1)) {
            $c = $e[$i];
            if ($c === '"' || $c === "'") {
                for ($i++; $i < $n && $e[$i] !== $c; $i++) { if ($e[$i] === '\\') { $i++; } }
                if ($i >= $n) { break; }
            } elseif ($c === '.') {
                if ($depth === 0) { $out[] = trim(substr($e, $from, $i - $from)); $from = $i + 1; }
            } else { $depth += strpos('([{', $c) !== false ? 1 : -1; }
        }
        $out[] = trim((string) substr($e, $from));
        return array_slice($out, 0, 64);
    }

    /** @return string[] */
    private function operand(string $o, int $at, int $fn, int $d): array
    {
        $o = ltrim($o, "@ \t\r\n\\");
        if ($o === '') { return ["\x02"]; }
        if ($o[0] === "'") {
            return preg_match("/^'((?:[^'\\\\]|\\\\.)*+)'$/Ds", $o, $m) ? [str_replace(["\\'", '\\\\'], ["'", '\\'], $m[1])] : ["\x02"];
        }
        if ($o[0] === '"') {
            if (!preg_match('/^"((?:[^"\\\\]|\\\\.)*+)"$/Ds', $o, $m)) { return ["\x02"]; }
            $out = [''];
            foreach (preg_split('/(\{?\$\w+(?:->\w+)?\}?)/', $m[1], 33, PREG_SPLIT_DELIM_CAPTURE) ?: [] as $i => $s) {
                $out = self::times($out, $i % 2 ? $this->values(trim($s, '{}'), $at, $fn, $d) : [self::unescape($s)]);
            }
            return $out;
        }
        if ($o[0] === '(' && substr($o, -1) === ')') { return $this->values(substr($o, 1, -1), $at, $fn, $d); }
        if (preg_match('/^\$_SERVER\s*\[\s*[\'"]DOCUMENT_ROOT[\'"]\s*\]$/D', $o)) { return ["\x01"]; }
        if (preg_match('/^\$\w+(?:\s*->\s*\w+)?$/D', $o)) { return $this->named(self::key($o), $at, $fn, $d); }
        if (preg_match('/^\w+\s*::\s*(\$?\w+)$/D', $o, $m)) { return $this->named($m[1], $at, $fn, $d); }
        if (preg_match('/^\w+$/D', $o)) {
            switch ($o) {
                case 'ABSPATH':         return ["\x01/"];
                case 'WP_CONTENT_DIR':  return ["\x01/wp-content"];
                case 'WP_PLUGIN_DIR':   return ["\x01/wp-content/plugins"];
                case 'WPMU_PLUGIN_DIR': return ["\x01/wp-content/mu-plugins"];
                case '__FILE__':        return [$this->rel];
                case '__DIR__':         return [(string) substr($this->rel, 0, (int) strrpos($this->rel, '/'))];
                case 'DIRECTORY_SEPARATOR': return ['/'];
            }
            return preg_match('/^\d+$/D', $o) ? [$o] : $this->named($o, $at, $fn, $d);
        }
        if (!preg_match('/^(\w+)\s*\(([\s\S]*)\)$/D', $o, $m)) { return ["\x02"]; }
        $f = strtolower($m[1]);
        if ($f === 'get_home_path') { return ["\x01/"]; }
        if ($f === 'chr') { return preg_match('/^\s*(\d{1,3})\s*$/D', $m[2], $q) ? [chr((int) $q[1] & 255)] : ["\x02"]; }
        if (!in_array($f, self::PASS, true)) { return ["\x02"]; }
        $arg = $m[2]; $more = '';
        if (in_array($f, ['dirname', 'rtrim', 'base64_decode'], true) && preg_match('/^([\s\S]*),\s*(\d+|true|false|[\'"][^\'"]*[\'"])\s*$/iD', $arg, $q)) { $arg = $q[1]; $more = $q[2]; }
        $out = [];
        foreach ($this->values($arg, $at, $fn, $d) as $v) { $out[] = strpos($v, "\x02") !== false ? "\x02" : self::call($f, $v, $more); }
        return $out;
    }

    private static function call(string $f, string $v, string $more): string
    {
        switch ($f) {
            case 'dirname':
                $v = self::tidy($v);
                for ($i = preg_match('/^\d{1,2}$/D', $more) ? (int) $more : 1; $i > 0; $i--) { $v = strpos($v, '/') === false ? "\x02" : (string) substr($v, 0, (int) strrpos($v, '/')); }
                return $v;
            case 'trailingslashit':   return rtrim($v, '/') . '/';
            case 'untrailingslashit':
            case 'rtrim':             return rtrim($v, '/');
            case 'base64_decode':     return (string) base64_decode($v);
            case 'str_rot13':         return str_rot13($v);
            case 'strrev':            return strrev($v);
            case 'hex2bin':           return preg_match('/^(?:[0-9a-f]{2})*$/iD', $v) ? (string) hex2bin($v) : "\x02";
        }
        return $v;
    }

    /** What a variable, property or constant was last set to; a parameter, by its callers. @return string[] */
    private function named(string $k, int $at, int $fn, int $d): array
    {
        $best = null;
        foreach ($this->sets[$k] ?? [] as $s) {
            if ($s[1] <= $at && $at < $s[2]) { continue; }              // $f = $f . 'x'
            if ($k[0] === '$' && $fn >= 0) {
                // A static property is set outside the function; so is a global.
                $in = $this->fnAt($s[0]);
                if ($in === $fn ? $s[0] > $at : ($in !== -1 || ($best !== null && $this->fnAt($best[0]) === $fn))) { continue; }
            } elseif ($k[0] === '$' && ($this->fnAt($s[0]) !== -1 || $s[0] > $at)) { continue; }
            $best = $s;
        }
        $param = $k[0] === '$' && $fn >= 0 ? array_search(substr($k, 1), $this->fns[$fn]['params'], true) : false;
        if ($best !== null && !($param !== false && $this->fnAt($best[0]) !== $fn)) {
            $e = $this->slice([$best[1], $best[2]]);
            if ($best[3] !== 'each') { return $this->values($e, $best[1], $this->fnAt($best[0]), $d + 1); }
            if (!preg_match('/^\s*(?:array\s*\(|\[)/i', $e, $m)) { return ["\x02"]; }
            $out = [];
            foreach (array_slice($this->args($best[1] + strlen($m[0])), 0, 8) as $a) {
                $out[] = $this->values((string) preg_replace('/^\s*[\'"]?\w+[\'"]?\s*=>/', '', $this->slice($a)), $a[0], $fn, $d + 1)[0];
            }
            return $out;
        }
        $out = [];
        if ($param !== false && $this->fns[$fn]['name'] !== '') {
            foreach (array_slice($this->callsOf($this->fns[$fn]['name']), 0, 8) as $c) {
                $a = $this->args($c)[$param] ?? null;
                if ($a !== null) { $out[] = $this->values($this->slice($a), $a[0], $this->fnAt($c), $d + 1)[0]; }
            }
        }
        return $out ?: ["\x02"];
    }

    private static function unescape(string $s): string
    {
        return (string) preg_replace_callback('/\\\\(?:x([0-9a-fA-F]{1,2})|([0-7]{1,3})|(.))/s', function (array $m): string {
            if ($m[1] !== '') { return chr((int) hexdec($m[1])); }
            if (($m[2] ?? '') !== '') { return chr((int) octdec($m[2]) & 255); }
            return ['n' => "\n", 't' => "\t", 'r' => "\r"][$m[3]] ?? $m[3];
        }, $s);
    }

    /** a//b, a/./b and a/x/../b written plainly. */
    private static function tidy(string $p): string
    {
        $out = [];
        foreach (explode('/', $p) as $i => $s) {
            if ($i > 0 && ($s === '' || $s === '.')) { continue; }
            if ($s === '..' && $out) { array_pop($out); continue; }
            $out[] = $s;
        }
        return implode('/', $out);
    }

    /** An expression and everything its variables were set to, as one text to look through. */
    private function expand(string $e, int $at, int $fn, int $d): string
    {
        if ($d > 4 || strlen($e) > 65536 || ++$this->steps > self::MAX_STEPS) { return $e; }
        $out = $e;
        preg_match_all('/\$\w+(?:\s*->\s*\w+)?/', $e, $m);
        foreach (array_slice(array_values(array_unique($m[0])), 0, 16) as $v) {
            foreach (array_slice($this->sets[self::key($v)] ?? [], 0, 8) as $s) {
                if (($this->fnAt($s[0]) === $fn || $v !== self::key($v)) && !($s[1] <= $at && $at < $s[2]) && strlen($out) < 1048576) {
                    $out .= "\n" . $this->expand($this->slice([$s[1], $s[2]]), $s[1], $fn, $d + 1);
                }
            }
        }
        preg_match_all('/(?<![\w$])(\w+)\s*\(/', $e, $m);
        $called = array_map('strtolower', $m[1]);
        foreach ($this->fns as $i => $f) {
            if ($f['name'] !== '' && in_array($f['name'], $called, true) && strlen($out) < 1048576) { $out .= "\n" . $this->bodyOf($i); }
        }
        return $out;
    }

    // ── What runs it ────────────────────────────────────────────────────────

    /** Functions that a timed job, and that every load, leads to. @return array{0:array<int,bool>,1:array<int,bool>} */
    private function reached(bool $topRuns): array
    {
        $jobs = [];
        PhpFlow::all('/(?<![\w$>:])(wp_schedule_(?:single_)?event|as_(?:schedule_(?:recurring|single|cron)|enqueue_async)_action)\s*\(/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach (array_slice($m, 0, 64) as $x) {
            $n = strtolower($x[1][0]);
            $at = $x[0][1] + strlen($x[0][0]);
            $a = $this->args($at)[strpos($n, 'async') !== false ? 0 : (strpos($n, 'single') !== false ? 1 : 2)] ?? null;
            if ($a === null) { continue; }
            $jobs[trim($this->slice($a))] = true;
            foreach ($this->values($this->slice($a), $a[0], $this->fnAt($at), 0) as $v) { if (strpos($v, "\x02") === false) { $jobs['=' . $v] = true; } }
        }
        $timed = []; $load = []; $given = [];
        PhpFlow::all('/(?<![\w$>:])(add_action|add_filter|register_\w+|add_\w+_page|add_shortcode)\s*\(/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($m as $x) {
            $at = $x[0][1] + strlen($x[0][0]);
            $n = strtolower($x[1][0]);
            if ($n === 'register_shutdown_function') { continue; }
            $given[] = [$at, $this->pair[$at - 1] ?? $at];
            if ($n !== 'add_action' && $n !== 'add_filter') { continue; }
            $a = $this->args($at);
            if (!isset($a[1])) { continue; }
            $raw = trim($this->slice($a[0]));
            $is = isset($jobs[$raw]) ? 1 : 0;
            foreach ($this->values($raw, $a[0][0], $this->fnAt($at), 0) as $v) {
                if (isset($jobs['=' . $v])) { $is = 1; } elseif ($is === 0 && in_array($v, self::LOAD, true)) { $is = 2; }
            }
            if ($is === 0) { continue; }
            foreach ($this->callback($a[1]) as $f) { if ($is === 1) { $timed[$f] = true; } else { $load[$f] = true; } }
        }
        if ($topRuns) { $load[-1] = true; }
        return [$this->spread($timed, $given), $this->spread($load, $given)];
    }

    /** The functions of this file a callback names. @return int[] */
    private function callback(array $r): array
    {
        foreach ($this->fns as $i => $f) { if ($f['name'] === '' && $f['from'] >= $r[0] && $f['from'] < $r[1]) { return [$i]; } }
        // 'name', array($this, 'name'), [X::class, 'name'], 'X::name'
        $e = $this->slice($r);
        $n = preg_match('/[\'"](?:\w+::)?(\w+)[\'"]\s*[)\]]?\s*$/D', $e, $m) ? $m[1] : $this->values($e, $r[0], $this->fnAt($r[0]), 0)[0];
        $out = [];
        foreach ($this->fns as $i => $f) { if ($f['name'] !== '' && $f['name'] === strtolower($n)) { $out[] = $i; } }
        return $out;
    }

    /** Everything called from these, inside this file. */
    private function spread(array $set, array $given): array
    {
        if (!$set) { return []; }
        $edges = [];
        foreach ($this->fns as $i => $f) {
            if ($f['name'] !== '') {
                foreach ($this->callsOf($f['name']) as $c) { $edges[$this->fnAt($c)][$i] = true; }
                continue;
            }
            // A closure runs where it is written, unless it is handed to a hook.
            foreach ($given as [$a, $b]) { if ($f['from'] >= $a && $f['from'] < $b) { continue 2; } }
            $edges[$this->fnAt($f['from'])][$i] = true;
        }
        $todo = array_keys($set);
        while ($todo) {
            foreach (array_keys($edges[array_pop($todo)] ?? []) as $y) { if (!isset($set[$y])) { $set[$y] = true; $todo[] = $y; } }
        }
        return $set;
    }
}
