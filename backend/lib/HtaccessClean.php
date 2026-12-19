<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/AccountRead.php';

/**
 * Remove the attacker's lock from a site's own .htaccess (SERV-81).
 *
 * The lock (a FilesMatch that denies every PHP file, an allow list of the
 * attacker's names, often wrapped in its own BEGIN/END section) was found in
 * sites' own .htaccess files beside the owner's rules. Moving the whole file
 * took the owner's rules with it; leaving it left the site blocked. Here only
 * the attacker's blocks are removed, every other byte kept, and the site is
 * asked before and after: worse after, the original is put back.
 *
 * Plan and edit exist once, here: scans, the ClamAV pass and the monitor
 * (through apply-policy and the queue) reach the same code.
 *
 * Bounds: files up to Heuristics::KIT_CONFIG_MAX; four addresses of the
 * site, 10 s and 1 MiB each, this server only, no redirects followed; one
 * queue of QUEUE_MAX files, RUN_SECS per scheduler run.
 */
class HtaccessClean
{
    public const QUEUE_MAX = 500;
    public const RUN_SECS = 300;
    /** Minutes before the next clean, by strikes so far (strike 3 stops). */
    public const WAIT_MIN = [0 => 0, 1 => 5, 2 => 30];
    public const STRIKE_DAYS = 30;

    /** Tests replace the site check: fn(string $host, string $path): array{0:int,1:string,2:string} status, body, location. */
    public static $fetch = null;

    private const ACCESS_DENY = '/^(?:Order\s+\S+|Deny\s+from\s+all|Require\s+all\s+denied|Satisfy\s+\w+)$/i';
    private const ACCESS_ALLOW = '/^(?:Order\s+\S+|Allow\s+from\s+all|Require\s+all\s+granted|Satisfy\s+\w+)$/i';
    private const GENUINE_MARK = '/^(?:WordPress|cPanel|LSCACHE|LiteSpeed|W3TC|WP Rocket|WpFastestCache|Wordfence|Really Simple|rlrssslReallySimpleSSL|WP-HUMMINGBIRD|Hummingbird|WP Super Cache|WPSuperCache|Jetpack|Yoast|iThemes|Sucuri|All In One WP Security|AIOWPS|BulletProof|Imagify|ShortPixel|EWWW|WebP Express|Converter for Media|Elementor|WP Optimize|Autoptimize|Comet Cache|Breeze|SG Optimizer|SiteGround)/i';
    private const WP_REWRITE = '/^(?:RewriteEngine\s+On|RewriteBase\s+\S+|RewriteRule\s+\^index\\\\\.php\$\s+-\s+\[L\]|RewriteCond\s+%\{REQUEST_FILENAME\}\s+!-[fd]|RewriteRule\s+\.\s+\S*index\.php\s+\[L\]|RewriteRule\s+\.\*\s+-\s+\[E=HTTP_AUTHORIZATION:%\{HTTP:Authorization\}\])$/i';

    // ── The plan ─────────────────────────────────────────────────────────────

    /**
     * What to remove, and the result. Pure: no file is touched.
     * @return array{ok:bool,out:string,removed:string[],added:string,why:string}
     */
    public static function plan(string $c): array
    {
        $no = function (string $why): array { return ['ok' => false, 'out' => '', 'removed' => [], 'added' => '', 'why' => $why]; };
        if (strpos($c, "\0") !== false) { return $no('it holds a NUL byte'); }
        preg_match_all('/[^\n]*\n|[^\n]+$/', $c, $m);
        $L = $m[0];
        $t = array_map(function ($l) { return trim($l); }, $L);
        foreach ($t as $x) { if ($x !== '' && $x[0] !== '#' && substr($x, -1) === '\\') { return $no('a line continues onto the next, so blocks cannot be told apart'); } }

        // Containers, checked for balance; FilesMatch/Files blocks collected.
        $stack = []; $blocks = []; $sections = []; $mark = null;
        foreach ($t as $i => $x) {
            if (preg_match('/^#\s*BEGIN\s+(.+)$/i', $x, $mm)) {
                if ($mark !== null) { return $no('a BEGIN section opens inside another'); }
                $mark = ['name' => trim($mm[1]), 'from' => $i];
                continue;
            }
            if (preg_match('/^#\s*END\s+(.+)$/i', $x, $mm)) {
                if ($mark === null || strcasecmp(trim($mm[1]), $mark['name']) !== 0) { return $no('an END line does not match its BEGIN'); }
                $sections[] = $mark + ['to' => $i];
                $mark = null;
                continue;
            }
            if (preg_match('/^<(\/?)(\w+)\b([^>]*)>$/', $x, $mm)) {
                if ($mm[1] === '') { $stack[] = ['tag' => strtolower($mm[2]), 'from' => $i, 'arg' => trim($mm[3])]; continue; }
                $top = array_pop($stack);
                if ($top === null || $top['tag'] !== strtolower($mm[2])) { return $no('its sections are not balanced'); }
                if (in_array($top['tag'], ['filesmatch', 'files'], true)) {
                    foreach ($stack as $s) { if (in_array($s['tag'], ['filesmatch', 'files'], true)) { return $no('a Files section is nested in another'); } }
                    $blocks[] = $top + ['to' => $i];
                }
                continue;
            }
        }
        if ($stack || $mark !== null) { return $no('a section is never closed'); }

        // (a) the PHP deny and (b) the allow list.
        $kind = [];
        foreach ($blocks as $k => $b) {
            $body = array_values(array_filter(array_slice($t, $b['from'] + 1, $b['to'] - $b['from'] - 1), function ($x) { return $x !== '' && $x[0] !== '#'; }));
            $deny = $body && !array_filter($body, function ($x) { return !preg_match(self::ACCESS_DENY, $x); });
            $allow = $body && !array_filter($body, function ($x) { return !preg_match(self::ACCESS_ALLOW, $x); });
            $phpAlt = $b['tag'] === 'filesmatch' && preg_match('/\(([^)]*\|)?[^)]*\bphp\b[^)]*\)/i', $b['arg']) && preg_match('/\|/', $b['arg']);
            if ($deny && $phpAlt) { $kind[$k] = 'a'; continue; }
            if ($allow && $b['tag'] === 'filesmatch' && (preg_match('/^"?\.\*"?$/', $b['arg']) || stripos($b['arg'], 'php') !== false)) { $kind[$k] = 'b'; continue; }
            if ($phpAlt) { return $no('a block that matches PHP files also holds other rules or conditions'); }
        }
        if (!in_array('a', $kind, true)) { return $no('no attacker block was recognised'); }

        $drop = [];
        $hadWp = false; $base = '/';
        foreach ($kind as $k => $v) { for ($i = $blocks[$k]['from']; $i <= $blocks[$k]['to']; $i++) { $drop[$i] = true; } }
        foreach ($sections as $s) {
            $holdsA = false;
            foreach ($kind as $k => $v) { if ($v === 'a' && $blocks[$k]['from'] > $s['from'] && $blocks[$k]['to'] < $s['to']) { $holdsA = true; } }
            if (!$holdsA || preg_match(self::GENUINE_MARK, $s['name'])) { continue; }
            $only = true; $wp = false;
            for ($i = $s['from'] + 1; $i < $s['to']; $i++) {
                $x = $t[$i];
                if (isset($drop[$i]) || $x === '' || $x[0] === '#' || preg_match('/^<\/?IfModule\b[^>]*>$/i', $x)) { continue; }
                if (preg_match(self::WP_REWRITE, $x)) {
                    $wp = $wp || preg_match('/^RewriteRule\s+\.\s/i', $x);
                    if (preg_match('/^RewriteBase\s+(\S+)/i', $x, $bm)) { $base = $bm[1]; }
                    continue;
                }
                if (preg_match('/^Options\s+[-+]?Indexes$/i', $x)) { continue; }
                $only = false; break;
            }
            if (!$only) { continue; }
            for ($i = $s['from']; $i <= $s['to']; $i++) { $drop[$i] = true; }
            $hadWp = $hadWp || $wp;
        }
        // (d) IfModule wrappers left holding nothing.
        do {
            $more = false; $open = [];
            foreach ($t as $i => $x) {
                if (isset($drop[$i])) { continue; }
                if (preg_match('/^<IfModule\b/i', $x)) { $open[] = [$i, true]; continue; }
                if (preg_match('/^<\/IfModule>$/i', $x)) {
                    [$from, $empty] = array_pop($open) ?? [null, false];
                    if ($from !== null && $empty) { for ($j = $from; $j <= $i; $j++) { if (!isset($drop[$j])) { $drop[$j] = true; $more = true; } } }
                    if ($open) { $open[count($open) - 1][1] = false; }
                    continue;
                }
                if ($x !== '' && $x[0] !== '#' && $open) { $open[count($open) - 1][1] = false; }
            }
        } while ($more);

        $out = ''; $removed = [];
        foreach ($L as $i => $l) { if (isset($drop[$i])) { $removed[] = rtrim($l, "\r\n"); } else { $out .= $l; } }
        $added = '';
        if ($hadWp && !preg_match('/^\s*RewriteRule\s+\.\s+\S*index\.php/mi', $out)) {
            $nl = strpos($c, "\r\n") !== false ? "\r\n" : "\n";
            $added = "# BEGIN WordPress$nl<IfModule mod_rewrite.c>{$nl}RewriteEngine On{$nl}RewriteBase $base{$nl}RewriteRule ^index\\.php$ - [L]$nl"
                   . "RewriteCond %{REQUEST_FILENAME} !-f{$nl}RewriteCond %{REQUEST_FILENAME} !-d{$nl}RewriteRule . " . rtrim($base, '/') . "/index.php [L]$nl</IfModule>$nl# END WordPress$nl";
            $out .= ($out !== '' && substr($out, -1) !== "\n" ? $nl : '') . $added;
        }
        $left = array_filter(preg_split('/\R/', $out) ?: [], function ($x) { $x = trim($x); return $x !== '' && $x[0] !== '#'; });
        if (!$left) { return $no('nothing but the attacker\'s lines would be left: it is quarantined as before'); }
        if (Heuristics::kitHtaccess($out, '') !== null) { return $no('the result would still be judged an attacker\'s file'); }
        foreach ($left as $x) {
            if (preg_match('/^<FilesMatch\b[^>]*php/i', trim($x)) || preg_match('/^<Files\s+"?\*\.php"?>/i', trim($x))) {
                return $no('another rule for all PHP files would remain, and removing the allow list would change what it does');
            }
        }
        return ['ok' => true, 'out' => $out, 'removed' => $removed, 'added' => $added, 'why' => ''];
    }

    // ── Doing it ─────────────────────────────────────────────────────────────

    /** Is cleaning on? Null when the setting cannot be read: then nothing changes. */
    public static function enabled(): ?bool
    {
        try {
            $p = Prevent::enabled();
            $s = Database::setting('htaccess_clean', '1');
        } catch (\Throwable $e) { return null; }
        if ($p === null || $s === null) { return null; }
        return $p && $s === '1';
    }

    /**
     * From applyThreatPolicy() for a lock_htaccess finding that is not the
     * whole file. Null: not this feature's (flag as before). Otherwise the
     * policy's answer. The monitor (no scan job) only queues: it is never
     * kept waiting for the site check.
     */
    public static function handle(string $path, int $threatId, int $jobId, bool $now = false): ?array
    {
        if (basename($path) !== '.htaccess') { return null; }
        if (!$now && self::enabled() !== true) { return null; }
        if (!$now && $jobId <= 0) {
            self::enqueue($path, $threatId);
            return self::flagged($threatId, 'Waiting to clean: the attacker\'s lines will be removed by the next scheduler run');
        }
        $r = self::clean($path, $threatId, $now);
        return $r['state'] === 'cleaned'
            ? ['action' => 'cleaned', 'reason' => $r['why']]
            : self::flagged($threatId, ucfirst($r['state']) . ': ' . $r['why']);
    }

    /** Not cleaned (yet): the caller leaves and flags it as before, with this reason added. */
    private static function flagged(int $threatId, string $why): array
    {
        return ['action' => 'flagged', 'report_only' => true, 'reason' => $why];
    }

    public static function enqueue(string $path, int $threatId): void
    {
        if (Database::fetchOne("SELECT id FROM prevent_actions WHERE kind='htaccess_clean' AND status='queued' AND path=?", [$path])) { return; }
        $n = (int) (Database::fetchOne("SELECT COUNT(*) c FROM prevent_actions WHERE kind='htaccess_clean' AND status='queued'")['c'] ?? 0);
        if ($n >= self::QUEUE_MAX) { return; }
        Prevent::record(['kind' => 'htaccess_clean', 'path' => $path, 'rule' => 'lock_htaccess', 'action' => 'clean',
                         'status' => 'queued', 'detail' => 'waiting for the next scheduler run', 'threat_id' => $threatId]);
    }

    /** The scheduler's part: the queue, oldest first, within RUN_SECS. */
    public static function runQueue(?int $budget = null): array
    {
        $end = time() + ($budget ?? self::RUN_SECS);
        $done = ['cleaned' => 0, 'other' => 0];
        foreach (Database::fetchAll("SELECT * FROM prevent_actions WHERE kind='htaccess_clean' AND status='queued' ORDER BY id LIMIT " . self::QUEUE_MAX) as $q) {
            if (time() > $end) { break; }
            Database::query("UPDATE prevent_actions SET status='taken' WHERE id=?", [(int) $q['id']]);
            $r = self::clean((string) $q['path'], (int) $q['threat_id'], false);
            $done[$r['state'] === 'cleaned' ? 'cleaned' : 'other']++;
            if ($r['state'] !== 'cleaned' && (int) $q['threat_id'] > 0) {
                Database::query('UPDATE threats SET action_taken=?, detail=? WHERE id=?', [Scanner::FLAGGED_ONLY, ucfirst($r['state']) . ': ' . $r['why'], (int) $q['threat_id']]);
            }
        }
        return $done;
    }

    /**
     * One file. state: cleaned | held | waiting | stopped | kept | refused.
     * @return array{state:string,why:string}
     */
    public static function clean(string $path, int $threatId, bool $now = false): array
    {
        $out = function (string $state, string $why) use ($path, $threatId): array {
            if ($state !== 'cleaned') {
                Prevent::record(['kind' => 'htaccess_clean', 'path' => $path, 'rule' => 'lock_htaccess', 'action' => 'left in place',
                                 'status' => $state === 'held' || $state === 'refused' ? 'failed' : 'report', 'detail' => $why, 'threat_id' => $threatId]);
            }
            return ['state' => $state, 'why' => $why];
        };
        // Requirement 1: which files.
        if (is_link($path) || !is_file($path)) { return $out('refused', 'it is not a regular file'); }
        [$home, $acct] = Prevent::homeOf($path);
        if ($home === '') { return $out('refused', 'it is not inside a hosting account'); }
        $dir = dirname($path);
        if (!Prevent::isDocroot($dir) && !is_file("$dir/index.php")) { return $out('refused', 'it is not in a site\'s or an application\'s root'); }
        $st = @stat($path); $hs = @stat($home);
        if ($st === false || $hs === false || $st['uid'] !== $hs['uid']) {
            return $out('refused', 'it is not owned by the account');
        }
        if ((int) $st['size'] > Heuristics::KIT_CONFIG_MAX) { return $out('refused', 'it is too large to clean'); }
        $c = AccountRead::contents($path);
        if (!is_string($c)) { return $out('refused', 'it could not be read'); }
        $hash = hash('sha256', $c);
        // Requirement 24: bytes the administrator put back are theirs.
        if (self::keptByAdmin($path, $hash)) { return $out('kept', 'Infected, kept by the administrator (an earlier cleaning was undone)'); }
        // Requirement 5: a billing system's folder is never cleaned automatically.
        if (!$now && (is_file("$dir/configuration.php") && is_dir("$dir/modules/gateways") || is_file("$dir/whmcs.php"))) {
            return $out('held', 'a billing system\'s folder: nothing is automatic here; use "Clean now" after reading what would be removed');
        }
        $plan = self::plan($c);
        if (!$plan['ok']) { return $out('refused', 'not cleaned: ' . $plan['why']); }

        // Strikes (26-29): each clean after the first that found the lock back.
        $hist = Database::fetchAll("SELECT at FROM prevent_actions WHERE kind='htaccess_clean' AND status='done' AND reverted_at IS NULL
                                     AND path=? AND at>? ORDER BY at", [$path, time() - self::STRIKE_DAYS * 86400]);
        $strikes = count($hist);
        if (!$now && Database::fetchOne("SELECT id FROM prevent_actions WHERE kind='htaccess_clean_stop' AND path=? AND reverted_at IS NULL", [$path])) {
            return $out('stopped', 'cleaned 3 times and infected again each time: no more automatic cleaning until "Start again"');
        }
        if (!$now && $strikes > 0 && $strikes < 3) {
            $next = (int) end($hist)['at'] + self::WAIT_MIN[$strikes] * 60;
            if (time() < $next) { self::enqueue($path, $threatId); return $out('waiting', 'infected again (strike ' . $strikes . ' of 3); cleaned again after ' . date('H:i', $next)); }
        }
        // 11-15: removing the lock must not open a back door it was blocking.
        $exp = self::exposure($dir, $plan['removed'], $threatId);
        if (!$now && $exp['hold'] !== '') { return $out('held', $exp['hold'] . '; or use "Clean anyway"'); }

        // 18-21: ask the site before.
        $host = self::host($dir);
        if ($host === null) { return $out('held', 'no address of this site could be asked before cleaning'); }
        $before = self::ask($host);

        // 16-17: back up, unchanged since read, atomic write keeping owner and mode, read back.
        $b = Prevent::backup($path, 'htaccess', 'the attacker\'s lock removed from this .htaccess');
        if (!$b['ok']) { return $out('held', 'not cleaned: ' . $b['error']); }
        clearstatcache(true, $path);
        if ((string) AccountRead::sha256($path) !== $hash) { self::enqueue($path, $threatId); return $out('waiting', 'the file changed while it was read; judged again'); }
        // Recorded before the write: an edit nobody can see or undo is not made.
        $act = Prevent::record(['kind' => 'htaccess_clean', 'path' => $path, 'rule' => 'lock_htaccess', 'action' => 'cleaned',
                                'status' => 'writing', 'threat_id' => (int) $b['threat_id'], 'new_hash' => hash('sha256', $plan['out']),
                                'detail' => 'Removed: ' . implode(' | ', array_slice($plan['removed'], 0, 200))
                                          . ($plan['added'] !== '' ? '. Added the standard WordPress block' : '')]);
        if ($act <= 0) { return $out('held', 'not cleaned: the database could not record it'); }
        if (!Prevent::atomicWrite($path, $plan['out'], ((int) $st['mode']) & 07777)) {
            Database::query("UPDATE prevent_actions SET status='failed' WHERE id=?", [$act]);
            return $out('held', 'not cleaned: the file could not be written (read-only, immutable or over quota)');
        }
        clearstatcache(true, $path);
        if ((string) AccountRead::sha256($path) !== hash('sha256', $plan['out'])) {
            Database::query("UPDATE prevent_actions SET status='failed' WHERE id=?", [$act]);
            return $out('held', 'the cleaned file did not read back as written');
        }
        Database::query("UPDATE prevent_actions SET status='done' WHERE id=?", [$act]);

        // 19-20: worse after? Put it back, only over our own bytes.
        $after = self::ask($host);
        $worse = self::worse($before, $after, $host);
        if ($worse !== null) {
            if (!is_callable(self::$fetch)) { sleep(5); }
            $worse = self::worse($before, self::ask($host), $host);
        }
        if ($worse !== null) {
            $u = Prevent::undo($act, 'site check');
            Database::query("UPDATE prevent_actions SET detail=detail || ? WHERE id=?", ['. Cleaning undone: the site answered worse (' . $worse . ')', $act]);
            self::rollbacks();
            return $out('undone', 'Cleaning undone: the site answered worse (' . $worse . ')' . (empty($u['success']) ? '; putting it back failed: ' . ($u['error'] ?? '') : ''));
        }
        Database::query("UPDATE threats SET status='resolved', resolved_at=?, action_taken='cleaned', detail=? WHERE id=?",
                        [time(), 'Cleaned (strikes ' . min(3, $strikes) . ' of 3): the attacker\'s lines were removed and the owner\'s rules kept. '
                                 . 'This file is clean; the site may not be', $threatId]);
        if ($strikes >= 2) {
            Prevent::record(['kind' => 'htaccess_clean_stop', 'path' => $path, 'rule' => 'lock_htaccess', 'action' => 'stopped', 'status' => 'done',
                             'detail' => 'infected again after 3 cleanings: something on the site is still writing it (see SERV-63)']);
            Logger::event('htaccess_reinfected', 'critical', '', $path, $path . ' was cleaned 3 times and infected again each time: '
                          . 'something on the site still writes it. Automatic cleaning of this file has stopped');
        } elseif ($strikes === 1) {
            Logger::event('htaccess_reinfected', 'high', '', $path, $path . ' was infected again after cleaning (strike 2 of 3): something on the site still writes it');
        }
        return ['state' => 'cleaned', 'why' => 'the attacker\'s lines were removed (' . count($plan['removed']) . ' line(s))'];
    }

    public const CHECK_FILES = 100000;
    public const CHECK_SECS = 600;

    /**
     * Requirements 11-15, bounded (100,000 files, 10 minutes, this folder
     * only, no links followed): every PHP-runnable file under the folder is
     * judged by the rules, except those unchanged (ctime) since the last
     * finished full scan began. Confirmed findings are contained first by the
     * ordinary policy; a failed containment, an unfinished check, or an open
     * high/critical finding the lock was blocking holds the cleaning. A file
     * the attacker's own allow list names is only reported: cleaning does not
     * change its exposure.
     * @return array{hold:string,reported:string[],contained:int}
     */
    public static function exposure(string $dir, array $removed, int $selfId): array
    {
        $named = [];
        foreach ($removed as $l) { if (preg_match('/^\s*<FilesMatch\s+"\^\(([^)]*)\)/i', $l, $m)) { foreach (explode('|', $m[1]) as $n) { $named[strtolower(stripslashes($n))] = true; } } }
        $since = (int) (Database::fetchOne("SELECT MAX(started_at) t FROM scan_jobs WHERE scan_type='full' AND status='done'")['t'] ?? 0);
        $end = microtime(true) + self::CHECK_SECS;
        $out = ['hold' => '', 'reported' => [], 'contained' => 0];
        $n = 0; $sc = null;
        try {
            $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::LEAVES_ONLY);
            foreach ($it as $f) {
                if (++$n > self::CHECK_FILES || microtime(true) > $end) { $out['hold'] = 'the check of this site\'s files did not finish (limit reached)'; return $out; }
                $p = str_replace('\\', '/', $f->getPathname());
                if ($f->isLink() || !$f->isFile() || !Heuristics::isPhpName($p)) { continue; }
                if ($since > 0 && (int) @filectime($p) < $since) { continue; }
                if ((int) $f->getSize() > SCAN_MAX_SIZE) { continue; }
                $c = AccountRead::contents($p);
                if (!is_string($c)) { continue; }
                $h = Heuristics::evaluate($p, $c);
                if ($h === null || !in_array($h['severity'] ?? '', ['high', 'critical'], true)) { continue; }
                if (isset($named[strtolower(basename($p))])) { $out['reported'][] = $p . ': named by the attacker, not confirmed'; continue; }
                $tid = ThreatStore::record(['file_path' => $p, 'threat_name' => 'SG.WP.' . $h['name'], 'threat_type' => 'backdoor',
                    'severity' => $h['severity'], 'hash' => hash('sha256', $c), 'size' => strlen($c), 'status' => 'active',
                    'cpanel_user' => Prevent::account($p), 'detail' => $h['why'] ?? '']);
                if ($tid === null) { continue; }
                if (!empty($h['report_only'])) { $out['hold'] = 'an unresolved ' . $h['severity'] . ' finding (' . $p . ') would become reachable'; return $out; }
                $sc = $sc ?? new Scanner();
                $r = $sc->applyThreatPolicy($p, (int) $tid, (string) $h['severity'], 'SG.WP.' . $h['name']);
                clearstatcache(true, $p);
                if (is_file($p)) { $out['hold'] = 'a back door the lock was blocking (' . $p . ') could not be contained: ' . ($r['error'] ?? $r['reason'] ?? 'left in place'); return $out; }
                $out['contained']++;
            }
        } catch (\UnexpectedValueException $e) {
            $out['hold'] = 'the check of this site\'s files did not finish: ' . $e->getMessage();
        }
        return $out;
    }

    private static function keptByAdmin(string $path, string $hash): bool
    {
        foreach (Database::fetchAll("SELECT a.threat_id FROM prevent_actions a WHERE a.kind='htaccess_clean' AND a.reverted_at IS NOT NULL AND a.path=?", [$path]) as $r) {
            $t = Database::fetchOne('SELECT hash FROM threats WHERE id=?', [(int) $r['threat_id']]);
            if ($t && hash_equals((string) $t['hash'], $hash)) { return true; }
        }
        return false;
    }

    /** Three rollbacks on the server within an hour stop automatic cleaning everywhere (22). */
    private static function rollbacks(): void
    {
        $n = (int) (Database::fetchOne("SELECT COUNT(*) c FROM prevent_actions WHERE kind='htaccess_clean' AND reverted_at>?", [time() - 3600])['c'] ?? 0);
        if ($n >= 3 && Database::setting('htaccess_clean', '1') === '1') {
            Database::setSetting('htaccess_clean', '0');
            Logger::event('htaccess_clean_paused', 'critical', '', '', 'Three .htaccess cleanings were undone within an hour because the sites answered worse. '
                          . 'Automatic cleaning is off until an administrator turns it on again');
        }
    }

    // ── The site check ───────────────────────────────────────────────────────

    public const ASK = ['/', '/wp-login.php', '/wp-admin/admin-ajax.php', '/wp-json/'];

    /** The site's host name: CMS discovery's domain for this folder. */
    private static function host(string $dir): ?string
    {
        $r = Database::fetchOne('SELECT domain FROM cms_installs WHERE install_path=? AND domain IS NOT NULL AND domain<>\'\'', [rtrim($dir, '/')]);
        return $r ? (string) $r['domain'] : null;
    }

    /** @return array<string,array{0:int,1:string,2:string}> */
    private static function ask(string $host): array
    {
        $o = [];
        foreach (self::ASK as $p) { $o[$p] = self::fetch($host, $p); }
        return $o;
    }

    private static function fetch(string $host, string $path): array
    {
        if (is_callable(self::$fetch)) { return (self::$fetch)($host, $path); }
        $ctx = stream_context_create(['http' => ['method' => 'GET', 'timeout' => 10, 'follow_location' => 0, 'ignore_errors' => true,
                                                 'header' => "Host: $host\r\nCache-Control: no-cache\r\nUser-Agent: ServerScrub-site-check\r\n"]]);
        $h = @fopen('http://127.0.0.1' . $path, 'r', false, $ctx);
        if ($h === false) { return [0, '', '']; }
        $body = (string) stream_get_contents($h, 1048576);
        $meta = stream_get_meta_data($h);
        fclose($h);
        $status = 0; $loc = '';
        foreach ((array) ($meta['wrapper_data'] ?? []) as $l) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string) $l, $m)) { $status = (int) $m[1]; }
            if (preg_match('/^Location:\s*(\S+)/i', (string) $l, $m)) { $loc = $m[1]; }
        }
        return [$status, $body, $loc];
    }

    /** What got worse, or null (requirement 19). */
    public static function worse(array $before, array $after, string $host = ''): ?string
    {
        $bad = function (int $s): bool { return $s === 0 || $s >= 500 || $s === 403 || $s === 404; };
        $bare = function (string $h): string { return strtolower((string) preg_replace('/^www\./i', '', $h)); };
        foreach ($before as $p => [$s0, $b0, $l0]) {
            [$s1, $b1, $l1] = $after[$p] ?? [0, '', ''];
            if ($bad($s1) && !$bad($s0)) { return "$p answered " . ($s1 ?: 'nothing') . " (was $s0)"; }
            if ($s0 === 401 && $s1 !== 401) { return "$p is no longer protected ($s1, was 401)"; }
            if ($s1 >= 200 && $s1 < 300 && trim($b1) === '' && trim($b0) !== '') { return "$p became empty"; }
            if (stripos($b1, 'Fatal error') !== false && stripos($b0, 'Fatal error') === false) { return "$p shows a PHP fatal error"; }
            if ($l1 !== '' && $l1 !== $l0 && preg_match('#^https?://([^/:]+)#i', $l1, $m) && $host !== '' && $bare($m[1]) !== $bare($host)) {
                return "$p now redirects to another host ($m[1])";
            }
        }
        return null;
    }
}
