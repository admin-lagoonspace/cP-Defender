<?php
/**
 * Where a value in one PHP file comes from, and what has to be true for a line
 * of it to run.
 *
 * Two rules quarantine on the answer (Heuristics::sqlAdminCreator and
 * packedCode), so every answer errs one way: anything this cannot follow is
 * "no", and "no" means the finding is reported and the file stays. The first
 * version of those rules asked whether a random value was anywhere NEAR the
 * login name. A fixed $u['login'] beside a random $u['pass'] counted, and so
 * did code that only a class or an uncalled function contained; recovery
 * scripts and CSV imports were moved.
 *
 * It reads text, it is not a PHP parser. Array keys and properties are followed
 * separately, the last assignment before the use is the one that counts, and a
 * parameter holds what EVERY caller passes.
 *
 * Mirrored by class PhpFlow in backend/daemon/monitor.py, step for step.
 */
class PhpFlow
{
    private const MAX_BLOCKS = 4000;
    private const MAX_DEFS   = 600;
    private const MAX_FNS    = 64;
    private const MAX_STEPS  = 600;
    private const MAX_EXPR   = 4096;
    private const MAX_WAYS   = 400;      // offsets ways() looks at in one file

    /** False when the file is too big or too dense to follow: nothing may act on it. */
    public bool $ok = true;

    private string $txt;
    private string $code;
    /** @var callable fn(string $expr, PhpFlow $f, int $fn, int $before): bool */
    private $leaf;
    private int $steps = 0;
    private int $tries = 0;
    /** @var array<int,array{0:int,1:int,2:int}> open, close, header start */
    private array $blocks = [];
    /** @var array<int,array{0:int,1:int}> from this offset on, a statement began there */
    private array $starts = [[0, 0]];
    /** @var array<int,array{name:string,params:string[],open:int,close:int,class:bool}> */
    private array $fns = [];
    /** @var array<string,array<int,array{off:int,fn:int,key:?string,op:string,from:int,to:int,idx:?string,each:bool}>> */
    private array $defs = [];
    /** @var array<string,array> what was already read once: calls, returns and globals of a function, arguments at an offset */
    private array $seen = [];

    /**
     * @param string $txt  the file with comments and HTML blanked
     * @param string $code the same, and strings emptied, see masks(); same length
     */
    public function __construct(string $txt, string $code, callable $leaf)
    {
        $this->txt = $txt; $this->code = $code; $this->leaf = $leaf;
        $this->ok = strlen($txt) === strlen($code) && !self::has('/\b(?:endif|endswitch|goto)\b/i', $code)
                    && $this->readBlocks() && $this->readFunctions() && $this->readDefs();
    }

    private const MASK = '/<<<[ \t]*([\'"]?)([A-Za-z_\x80-\xff][\w\x80-\xff]*)\1\r?\n[\s\S]{0,65535}?\n[ \t]*\2(?![\w\x80-\xff])'
        . '|\'[^\'\\\\]*+(?:\\\\(?:[\s\S]|\z)[^\'\\\\]*+)*+(?:\'|\z)'
        . '|"[^"\\\\]*+(?:\\\\(?:[\s\S]|\z)[^"\\\\]*+)*+(?:"|\z)'
        // Comments and inline HTML without a lazy [\s\S]*?: on PHP without the
        // PCRE JIT that cost one step per byte, and a 600 KB comment ran out
        // of pcre.backtrack_limit, so masks() gave up and the file went unread.
        . '|\/\*(?:[^*]++|\*(?!\/))*+(?:\*\/|\z)'
        . '|(?:\/\/|#(?!\[))[^\n?]*+(?:\?(?!>)[^\n?]*+)*+'
        . '|\?>(?:[^<]++|<(?!\?(?:php|=)))*+(?:<\?php|<\?=|\z)/';

    /**
     * The two texts the constructor wants. In the second a string keeps its
     * contents only when it is a bare word, so 'login' is still a key while
     * SQL that mentions $a = 1 assigns nothing.
     *
     * @return array{0:string,1:string}|null
     */
    public static function masks(string $content): ?array
    {
        // Several rules ask about the same file in turn, and 2 MB take 0.1 s.
        static $last = [null, null];
        if ($last[0] !== $content) { $last = [$content, self::masksOf($content)]; }
        return $last[1];
    }

    private static function masksOf(string $content): ?array
    {
        $blank = function (string $s): string { return (string) preg_replace('/[^\n]/', ' ', $s); };
        // An unclosed heredoc is searched for to the end of its window, once for each <<<.
        if (substr_count($content, '<<<') > 64) { return null; }
        $open = strpos($content, '<?');
        if ($open === false) { return null; }
        $content = $blank(substr($content, 0, $open)) . substr($content, $open);
        $txt = preg_replace_callback(self::MASK, function (array $m) use ($blank): string {
            return $m[0][0] === '/' || $m[0][0] === '#' || $m[0][0] === '?' ? $blank($m[0]) : $m[0];
        }, $content);
        if (!is_string($txt)) { return null; }
        $code = preg_replace_callback(self::MASK, function (array $m) use ($blank): string {
            $s = $m[0];
            if (strpos('</#?', $s[0]) !== false) { return $blank($s); }
            return preg_match('/\A([\'"])\w{0,64}\1\z/', $s) ? $s : $s[0] . $blank((string) substr($s, 1, -1)) . (strlen($s) > 1 ? substr($s, -1) : '');
        }, $content);
        return is_string($code) ? [$txt, $code] : null;
    }

    /** Matches one call of all() keeps: more than any caller reads. */
    private const MAX_FOUND = 4096;

    /** all() stopped at MAX_FOUND since this was last cleared: the rest was not read. */
    public static bool $cut = false;

    /**
     * The same pattern, written so that a file made for it cannot make it slow.
     *
     * PCRE looks for a character every match must contain, up to 5,000 bytes
     * ahead, again from each place a match could begin. 2 MB of "user " took
     * /eval\s*\(\s*"/ 8 seconds that way, and 29 with other words. A second
     * branch that can never match means there is no such character; what is
     * found, and where, stays the same. Short texts do not need it.
     */
    public static function fast(string $rx, string $s): string
    {
        static $made = [];
        if (strlen($s) < 16384) { return $rx; }
        if (isset($made[$rx])) { return $made[$rx]; }
        if (count($made) > 1024) { $made = []; }
        $end = strrpos($rx, ['(' => ')', '{' => '}', '[' => ']', '<' => '>'][$rx[0]] ?? $rx[0]);
        // One that only looks at the start must go on looking only there.
        return $made[$rx] = preg_match('/\A.(?:\\\\A|\^|\(\*)/', $rx) ? $rx
            : $rx[0] . '(?:' . substr($rx, 1, $end - 1) . '|\\xff\\xfe(?!))' . substr($rx, $end);
    }

    /** preg_match() on a whole file: never slow, and "gave up" is not "no". */
    public static function has(string $rx, string $s, ?array &$m = null, int $flags = 0, int $at = 0): bool
    {
        $r = preg_match(self::fast($rx, $s), $s, $m, $flags, $at);
        if ($r === false) { throw new \RuntimeException('a pattern gave up (error ' . preg_last_error() . ')'); }
        return $r === 1;
    }

    /**
     * Is there an $a with a $b no more than $gap bytes after it, and none of
     * $stop between them? What /$a[^;]{0,gap}?$b/ asks; that reads $gap bytes
     * again from every $a, and 2 MB of "eval(" took 20 seconds.
     */
    public static function near(string $a, int $gap, string $b, string $s, string $stop = ';'): bool
    {
        return self::pairs($a, $gap, $b, $s, $stop, 1) !== [];
    }

    /**
     * The same, every such pair: [$a's match, $b's match], both with offsets.
     * Each $b is looked for once. $b must not match any of $stop. $jump: go on
     * after the pair, as preg_match_all() does, not at the next $a. Mirrors
     * pairs() in monitor.py.
     * @return array<int,array{0:array,1:array}>
     */
    public static function pairs(string $a, int $gap, string $b, string $s, string $stop = ';', int $max = self::MAX_FOUND, bool $jump = true): array
    {
        $out = []; $at = 0; $next = -1; $n = strlen($s); $x = [];
        while ($at <= $n && self::has($a, $s, $m, PREG_OFFSET_CAPTURE, $at)) {
            $end = $m[0][1] + strlen($m[0][0]);
            if ($next < $end) {
                if (!self::has($b, $s, $x, PREG_OFFSET_CAPTURE, $end)) { break; }
                $next = $x[0][1];
            }
            $at = max($end, $m[0][1] + 1);
            $len = $next - $end;
            if ($len > $gap || ($stop !== '' && strcspn($s, $stop, $end, $len) !== $len)) { continue; }
            $out[] = [$m, $x];
            if (count($out) >= $max) { if ($max === self::MAX_FOUND) { self::$cut = true; } break; }
            if ($jump) { $at = max($at, $next + strlen($x[0][0])); }
        }
        return $out;
    }

    /**
     * preg_match_all() that stops after MAX_FOUND matches. 1 MB of "$a=$b;" is
     * 170,000 matches; PHP ran out of its 128 MB holding them, which no catch can
     * stop, and one such file ended the scan (SERV-72). A pattern the engine
     * gives up on throws: that rule did not judge the file, and the scan says so.
     */
    public static function all(string $rx, string $s, ?array &$m = null, int $flags = 0): int
    {
        $sets = []; $at = 0; $n = strlen($s); $fast = self::fast($rx, $s);
        $one = $flags & (PREG_OFFSET_CAPTURE | PREG_UNMATCHED_AS_NULL);
        while ($at <= $n && count($sets) < self::MAX_FOUND) {
            $r = preg_match($fast, $s, $x, $one | PREG_OFFSET_CAPTURE, $at);
            if ($r === false) { throw new \RuntimeException('a pattern gave up (error ' . preg_last_error() . ')'); }
            if ($r === 0) { break; }
            $len = strlen($x[0][0]);
            $at  = $x[0][1] + max(1, $len);
            if (!($one & PREG_OFFSET_CAPTURE)) { $x = array_map(function (array $g) { return $g[0]; }, $x); }
            $sets[] = $x;
        }
        if (count($sets) >= self::MAX_FOUND) { self::$cut = true; }
        $m = $sets;
        if (!($flags & PREG_SET_ORDER)) {
            $none = $one & PREG_OFFSET_CAPTURE ? ['', -1] : '';
            $groups = 1 + (int) max(0, preg_match_all('/(?<!\\\\)\((?!\?)/', $rx));
            foreach ($sets as $x) { $groups = max($groups, count($x)); }
            $m = [];
            for ($g = 0; $g < $groups; $g++) {
                $m[$g] = [];
                foreach ($sets as $x) { $m[$g][] = $x[$g] ?? $none; }
            }
        }
        return count($sets);
    }

    /** Statements read of one file; 1 MB of ";" would not fit in memory. */
    private const MAX_STARTS = 60000;

    private function readBlocks(): bool
    {
        $n = strlen($this->code); $paren = 0; $start = 0; $stack = [];
        for ($i = strcspn($this->code, '(){};'); $i < $n; $i += 1 + strcspn($this->code, '(){};', $i + 1)) {
            $c = $this->code[$i];
            if ($c === '(') { $paren++; continue; }
            if ($c === ')') { if ($paren > 0) { $paren--; } continue; }
            if ($c === ';') { if ($paren > 0) { continue; } $start = $i + 1; }
            elseif ($c === '{') {
                if (count($this->blocks) >= self::MAX_BLOCKS) { return false; }
                $stack[] = [count($this->blocks), $start, $paren];
                $this->blocks[] = [$i, $n, $start];
                $paren = 0; $start = $i + 1;
            } else {
                if (!$stack) { return false; }
                [$b, $was, $paren] = array_pop($stack);
                $this->blocks[$b][1] = $i;
                $start = $paren > 0 ? $was : $i + 1;
            }
            if (count($this->starts) >= self::MAX_STARTS) { return false; }
            $this->starts[] = [$i, $start];
        }
        return !$stack;
    }

    private function readFunctions(): bool
    {
        self::all('/\bfunction\b\s*(?:&\s*)?(?:(\w+)\s*)?\(/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        if (count($m) > self::MAX_FNS) { return false; }
        foreach ($m as $f) {
            $o = $f[0][1] + strlen($f[0][0]);
            $args = $this->args($o);
            $end  = $args ? $args[count($args) - 1][1] : $o;
            $body = null;
            foreach ($this->blocks as $b) { if ($b[0] > $end) { $body = $b; break; } }
            if ($body === null || strpos(substr($this->code, $end, $body[0] - $end), ';') !== false) { continue; }
            $name = $f[1][0] ?? '';
            if ($name === '' && preg_match('/\$(\w+)\s*=\s*(?:static\s+)?\z/i', substr($this->code, max(0, $f[0][1] - 80), min(80, $f[0][1])), $v)) {
                $name = '$' . $v[1];
            }
            $params = [];
            foreach ($args as [$a, $z]) {
                $params[] = preg_match('/\$(\w+)/', substr($this->code, $a, $z - $a), $v) ? $v[1] : '';
            }
            $class = false;
            foreach ($this->blocks as $b) {
                if ($b[0] < $body[0] && $b[1] > $body[0]
                    && preg_match('/\b(?:class|trait|interface|enum)\b/i', substr($this->code, $b[2], $b[0] - $b[2]))) { $class = true; }
            }
            $this->fns[] = ['name' => $name, 'params' => $params, 'open' => $body[0], 'close' => $body[1], 'class' => $class];
        }
        return true;
    }

    private function readDefs(): bool
    {
        $add = function (string $v, int $off, ?string $key, string $op, int $from, int $to, ?string $idx, bool $each): void {
            $this->defs[$v][] = ['off' => $off, 'fn' => $this->fnAt($off), 'key' => $key, 'op' => $op,
                                 'from' => $from, 'to' => $to, 'idx' => $idx, 'each' => $each];
        };
        $n = 0;
        self::all('/\$(\w+)(?:\s*\[([^\]]{0,64})\]|\s*->\s*(\w+))?\s*(\.|\?\?)?=(?![=>])/', $this->code, $m,
                       PREG_SET_ORDER | PREG_OFFSET_CAPTURE | PREG_UNMATCHED_AS_NULL);
        $n += count($m);
        if ($n > self::MAX_DEFS) { return false; }
        foreach ($m as $a) {
            $from = $a[0][1] + strlen($a[0][0]);
            $key  = null;
            if ($a[3][0] !== null) { $key = $a[3][0]; }
            elseif ($a[2][0] !== null) {
                // [] and [$i] write an element nobody can name: '*'.
                $key = preg_match('/\A([\'"]?)(\w+)\1\z/', trim($a[2][0]), $k) ? $k[2] : '*';
            }
            $add($a[1][0], $a[0][1], $key, (string) $a[4][0], $from, $this->operandEnd($from), null, false);
        }
        self::all('/(?:\blist\s*\(|(?<![\w\])$])\[)([^\[\]()=;]{1,200})[\])]\s*=(?![=>])/i', $this->code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        $n += count($m);
        if ($n > self::MAX_DEFS) { return false; }
        foreach ($m as $a) {
            $from = $a[0][1] + strlen($a[0][0]);
            foreach (explode(',', $a[1][0]) as $i => $v) {
                if (preg_match('/\A\s*\$(\w+)\s*\z/', $v, $w)) { $add($w[1], $a[0][1], null, '', $from, $this->operandEnd($from), (string) $i, false); }
            }
        }
        self::all('/\bforeach\s*\(/i', $this->code, $m, PREG_OFFSET_CAPTURE);
        $n += count($m[0]);
        if ($n > self::MAX_DEFS) { return false; }
        foreach ($m[0] as [$t, $off]) {
            $from = $off + strlen($t);
            $end  = $this->operandEnd($from);
            if (preg_match('/\A([\s\S]*)\bas\s+(?:&?\$\w+\s*=>\s*)?&?\$(\w+)\s*\z/i', substr($this->code, $from, $end - $from), $a)) {
                $add($a[2], $off, null, '', $from, $from + strlen($a[1]), null, true);
            }
        }
        foreach ($this->defs as &$d) { usort($d, function ($a, $b) { return $a['off'] <=> $b['off']; }); }
        return true;
    }

    /**
     * Could this offset run by opening the file? False inside a class and in a
     * function nothing here calls. Looser than ways(): what has to be true
     * first is not asked, so an else branch counts. Each function is looked at
     * once: five functions that call the next one 32 times each are 33 million
     * ways to get there.
     */
    public function live(int $o): bool
    {
        $now = [$this->fnAt($o)]; $been = [];
        for ($d = 0; $now; $d++) {
            $next = [];
            foreach ($now as $fn) {
                if ($fn < 0) { return true; }
                if (isset($been[$fn]) || $this->fns[$fn]['class'] || $d > 5) { continue; }
                $been[$fn] = true;
                foreach ($this->calls($fn) as $c) { $next[] = $this->fnAt($c); }
            }
            $now = array_unique($next);
        }
        return false;
    }

    /** Innermost function at an offset, -1 for the top level. */
    public function fnAt(int $o): int
    {
        $best = -1;
        foreach ($this->fns as $i => $f) {
            if ($f['open'] < $o && $o < $f['close'] && ($best < 0 || $f['open'] > $this->fns[$best]['open'])) { $best = $i; }
        }
        return $best;
    }

    /** Where the expression at $at ends: ; or a comma or bracket that is not its own. */
    public function operandEnd(int $at): int
    {
        $end = min(strlen($this->code), $at + self::MAX_EXPR); $depth = 0;
        for ($i = $at; $i < $end; $i++) {
            $i += strcspn($this->code, ';,()[]{}', $i, $end - $i);
            if ($i >= $end) { break; }
            $c = $this->code[$i];
            if ($c === '(' || $c === '[' || $c === '{') { $depth++; }
            elseif ($c === ';' || $c === ',') { if ($depth === 0) { return $i; } }
            elseif ($depth-- === 0) { return $i; }
        }
        return $end;
    }

    /** Arguments from just inside a bracket. @return array<int,array{0:int,1:int}> */
    public function args(int $at): array
    {
        return $this->seen['a' . $at] ?? ($this->seen['a' . $at] = $this->readArgs($at));
    }

    private function readArgs(int $at): array
    {
        $out = []; $n = strlen($this->code);
        while (count($out) < 64) {
            $e = $this->operandEnd($at);
            if ($out || trim(substr($this->code, $at, $e - $at)) !== '') { $out[] = [$at, $e]; }
            if ($e >= $n || $this->code[$e] !== ',') { break; }
            $at = $e + 1;
        }
        return $out;
    }

    private function text(int $from, int $to): string { return (string) substr($this->txt, $from, $to - $from); }

    /** The right-hand side of the last plain assignment to $v before an offset, or ''. */
    public function lastValue(string $v, int $fn, int $before): string
    {
        foreach (array_reverse($this->defs[$v] ?? []) as $d) {
            if ($d['fn'] === $fn && $d['off'] < $before && $d['key'] === null) { return $this->text($d['from'], $d['to']); }
        }
        return '';
    }

    // ── Where a value comes from ────────────────────────────────────────────

    /** Does this expression, used in function $fn before offset $before, hold what $leaf looks for? */
    public function holds(string $e, int $fn, int $before, bool $callers = true, int $d = 0): bool
    {
        if (!$this->ok || $d > 10 || ++$this->steps > self::MAX_STEPS) { return false; }
        if (($this->leaf)($e, $this, $fn, $before)) { return true; }
        preg_match_all('/(?<![\w\\\\$])(?<!->|::)(\$?\w+)\s*\(/', $e, $m);
        foreach (array_slice(array_unique($m[1]), 0, 16) as $name) {
            if ($this->returns($name, null, $d + 1)) { return true; }
        }
        preg_match_all('/\$(\w+)(?:\s*->\s*(\w+)\b(?!\s*\()|\s*\[\s*[\'"]?(\w+)[\'"]?\s*\])?/', $e, $m, PREG_SET_ORDER);
        $seen = [];
        foreach ($m as $v) {
            $k = ($v[2] ?? '') !== '' ? $v[2] : (($v[3] ?? '') !== '' ? $v[3] : null);
            $id = $v[1] . "\0" . ($k ?? "\1");
            if (isset($seen[$id]) || count($seen) >= 16) { continue; }
            $seen[$id] = true;
            if ($this->variable($v[1], $k, $fn, $before, $callers, $d + 1)) { return true; }
        }
        return false;
    }

    private function variable(string $v, ?string $k, int $fn, int $before, bool $callers, int $d): bool
    {
        if ($v === 'this' || $d > 10 || ++$this->steps > self::MAX_STEPS) { return false; }
        foreach (array_reverse($this->defs[$v] ?? []) as $x) {
            if ($x['fn'] !== $fn || $x['off'] >= $before) { continue; }
            if ($x['key'] === $k) {
                if ($x['idx'] !== null) { return $k === null && $this->element($x['from'], $x['to'], $x['idx'], $fn, $callers, $d + 1); }
                if ($this->holds($this->text($x['from'], $x['to']), $fn, $x['off'], $callers, $d + 1)) { return true; }
                if ($x['op'] === '.') { continue; }
                return false;
            }
            if ($k === null) { continue; }                        // another key of the same array
            if ($x['key'] === '*' || $x['each'] || $x['idx'] !== null) { return false; }
            if ($x['key'] === null) { return $this->element($x['from'], $x['to'], $k, $fn, $callers, $d + 1); }
        }
        if ($fn < 0) { return false; }
        $f = $this->fns[$fn];
        if (!isset($this->seen['g' . $fn])) {
            self::all('/\bglobal\b([^;]{0,400})/i', substr($this->code, $f['open'], $f['close'] - $f['open']), $m);
            preg_match_all('/\$(\w+)/', implode(' ', $m[1]), $m);
            $this->seen['g' . $fn] = array_fill_keys($m[1], true);
        }
        if (isset($this->seen['g' . $fn][$v])) {
            return $this->variable($v, $k, -1, strlen($this->code), $callers, $d + 1);
        }
        $i = array_search($v, $f['params'], true);
        if ($i === false || !$callers) { return false; }
        $calls = $this->calls($fn);
        foreach ($calls as $o) {
            $a = $this->args($o)[$i] ?? null;
            if ($a === null) { return false; }
            $in = $this->fnAt($o);
            if (!($k === null ? $this->holds($this->text($a[0], $a[1]), $in, $o, true, $d + 1)
                              : $this->element($a[0], $a[1], $k, $in, true, $d + 1))) { return false; }
        }
        return (bool) $calls;
    }

    /** Element $k of an array expression. */
    private function element(int $from, int $to, string $k, int $fn, bool $callers, int $d): bool
    {
        if ($d > 10) { return false; }
        $c = substr($this->code, $from, $to - $from);
        if (preg_match('/\A\s*(?:\[|array\s*\()/i', $c, $m)) {
            foreach ($this->args($from + strlen($m[0])) as $i => [$a, $z]) {
                $e = $this->text($a, $z);
                if (preg_match('/\A\s*([\'"]?)(\w+)\1\s*=>/', $e, $q)) {
                    if ($q[2] === $k) { return $this->holds(substr($e, strlen($q[0])), $fn, $from, $callers, $d + 1); }
                } elseif ((string) $i === $k) {
                    return $this->holds($e, $fn, $from, $callers, $d + 1);
                }
            }
            return false;
        }
        if (preg_match('/\A\s*(\$?\w+)\s*\([^;]*\)\s*\z/', $c, $m)) { return $this->returns($m[1], $k, $d + 1); }
        if (preg_match('/\A\s*\$(\w+)\s*\z/', $c, $m)) { return $this->variable($m[1], $k, $fn, $from, $callers, $d + 1); }
        return false;
    }

    /** Does every return of this function hold it, whatever it is called with? */
    private function returns(string $name, ?string $k, int $d): bool
    {
        foreach ($this->fns as $i => $f) {
            if ($f['name'] === '' || $f['class'] || strcasecmp($f['name'], $name) !== 0) { continue; }
            if (!isset($this->seen['r' . $i])) {
                self::all('/\breturn\b/i', substr($this->code, $f['open'], $f['close'] - $f['open']), $m, PREG_OFFSET_CAPTURE);
                $this->seen['r' . $i] = $m[0];
            }
            $n = 0;
            foreach ($this->seen['r' . $i] as [$t, $at]) {
                $from = $f['open'] + $at + strlen($t);
                if ($this->fnAt($from) !== $i) { continue; }
                $n++;
                $to = $this->operandEnd($from);
                if (!($k === null ? $this->holds($this->text($from, $to), $i, $from, false, $d + 1)
                                  : $this->element($from, $to, $k, $i, false, $d + 1))) { return false; }
            }
            return $n > 0;
        }
        return false;
    }

    /** Offsets just inside the bracket of every call to a function. @return int[] */
    private function calls(int $fn): array
    {
        return $this->seen['c' . $fn] ?? ($this->seen['c' . $fn] = $this->readCalls($fn));
    }

    private function readCalls(int $fn): array
    {
        $name = $this->fns[$fn]['name'];
        if ($name === '' || $this->fns[$fn]['class']) { return []; }
        self::all('/(?<![\w' . ($name[0] === '$' ? '' : '$') . '])(?<!->|::)' . preg_quote($name, '/') . '\s*\(/i', $this->code, $m, PREG_OFFSET_CAPTURE);
        $out = [];
        foreach (array_slice($m[0], 0, 32) as [$t, $o]) {
            if (!preg_match('/\bfunction\s*&?\s*\z/i', substr($this->code, max(0, $o - 16), min(16, $o)))) { $out[] = $o + strlen($t); }
        }
        return $out;
    }

    // ── What has to be true for it to run ───────────────────────────────────

    /**
     * Every way to reach this offset by opening the file. Each way is the list
     * of conditions on it: the ifs around it and the ifs before it that stop
     * the script. [] is "always". No way at all means it is only defined, sits
     * in a class, or is behind something this does not follow.
     *
     * @return array<int,array<int,array{0:string,1:int}>> [condition, offset]
     */
    public function ways(int $o, int $d = 0): array
    {
        if (!$this->ok || $d > 5 || ++$this->tries > self::MAX_WAYS) { return []; }
        $fn = $this->fnAt($o);
        if ($fn >= 0 && $this->fns[$fn]['class']) { return []; }
        $here = $this->conditions($o, $fn);
        if ($here === null) { return []; }
        if ($fn < 0) { return [$here]; }
        $out = [];
        foreach ($this->calls($fn) as $c) {
            if ($this->fnAt($c) === $fn) { continue; }
            foreach ($this->ways($c, $d + 1) as $w) { $out[] = array_merge($here, $w); if (count($out) >= 8) { return $out; } }
        }
        return $out;
    }

    private function conditions(int $o, int $fn): ?array
    {
        $lo = $fn < 0 ? -1 : $this->fns[$fn]['open'];
        $mine = [];
        $out = [];
        foreach ($this->blocks as $i => $b) {
            if ($b[0] <= $lo || $b[0] >= $o || $b[1] <= $o) { continue; }
            $mine[$i] = true;
            $h = $this->header($b[2], $b[0]);
            if ($h[0] !== '' || preg_match('/\b(?:class|match|function)\b/i', $h[2])) { return null; }
            $out = array_merge($out, $h[1]);
        }
        $h = $this->header($this->statement($o), $o);
        if ($h[0] !== '' || preg_match('/&&|\|\||\?(?!->|>)|\b(?:and|or|xor)\b/i', $h[2])) { return null; }
        $out = array_merge($out, $h[1]);

        // exit, die, return and throw earlier in the same function.
        self::all('/(?<![\w$])(?<!->|::)(?:exit|die|return|throw|__halt_compiler)\b/i', substr($this->code, max(0, $lo), $o - max(0, $lo)), $m, PREG_OFFSET_CAPTURE);
        if (count($m[0]) > 32) { return null; }
        foreach ($m[0] as [$t, $x]) {
            $x += max(0, $lo);
            if ($this->fnAt($x) !== $fn) { continue; }
            $h = $this->header($this->statement($x), $x);
            if (trim($h[2]) !== '') { continue; }                  // $db = f() or die()
            $kind = $h[0]; $c = $h[1];
            foreach ($this->blocks as $i => $b) {
                if ($b[0] <= $lo || $b[0] >= $x || $b[1] <= $x || isset($mine[$i])) { continue; }
                $h = $this->header($b[2], $b[0]);
                if ($h[0] !== '') { $kind = $h[0]; }
                $c = array_merge($c, $h[1]);
            }
            if ($kind === 'catch') { continue; }
            if ($kind !== '' || !$c) { return null; }              // stops always, or on something unread
            $out = array_merge($out, $c);
        }
        return $out;
    }

    private function statement(int $o): int
    {
        $lo = 0; $hi = count($this->starts) - 1;
        while ($lo < $hi) {
            $mid = ($lo + $hi + 1) >> 1;
            if ($this->starts[$mid][0] < $o) { $lo = $mid; } else { $hi = $mid - 1; }
        }
        return $this->starts[$lo][1];
    }

    /** The control words a statement opens with. @return array{0:string,1:array,2:string} what stopped it, ifs, rest */
    private function header(int $from, int $to): array
    {
        $conds = [];
        for ($i = 0; $i < 16; $i++) {
            $s = (string) substr($this->code, $from, $to - $from);
            if (preg_match('/\A(?:\s++|@|<\?(?:php|=)?)++/i', $s, $m)) { $from += strlen($m[0]); $s = (string) substr($s, strlen($m[0])); }
            if (preg_match('/\A(?:try|finally|do)\b/i', $s, $m)) { $from += strlen($m[0]); continue; }
            if (preg_match('/\A(catch|else\s*if|else|switch|case|default)\b/i', $s, $m)) { return [strtolower($m[1]), $conds, $s]; }
            if (!preg_match('/\A(if|for|foreach|while)\s*\(/i', $s, $m)) {
                return ['', $conds, (string) preg_replace('/\'[^\']*\'?|"[^"]*"?/', ' ', $s)];
            }
            $a = $from + strlen($m[0]);
            $depth = 1;
            for ($e = $a; $e < $to; $e++) {
                $e += strcspn($this->code, '()', $e, $to - $e);
                if ($e >= $to) { break; }
                $depth += $this->code[$e] === '(' ? 1 : -1;
                if ($depth === 0) { break; }
            }
            if ($e >= $to) {                                       // the offset is inside the condition itself
                return ['', $conds, (string) preg_replace('/\'[^\']*\'?|"[^"]*"?/', ' ', (string) substr($this->code, $a, $to - $a))];
            }
            if (strtolower($m[1]) === 'if') { $conds[] = [$this->text($a, $e), $a]; }
            $from = $e + 1;
        }
        return ['deep', $conds, ''];
    }
}
