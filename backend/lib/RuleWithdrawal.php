<?php
/**
 * Undo what a rule learned and flagged before it was fixed.
 *
 * WHY THIS EXISTS
 * ---------------
 * v4.39.2's self_healing_dropper rule fired on 13 ordinary Elementor,
 * WooCommerce and Wordfence files. Narrowing the rule was not enough on a
 * server that had already run v4.39.2, for two reasons:
 *
 *   1. Every critical finding is fingerprinted (LearnedSignatures::learn())
 *      before the threat policy runs, even with auto-quarantine off. A test
 *      server that scanned those plugins once on v4.39.2 held 7 exact and 7
 *      variant fingerprints taken from them. After upgrading, the fixed rule
 *      said "clean" and the learned store still flagged the same 7 files as
 *      SG.Learned.exact.SG.WP.self_healing_dropper, quarantined at medium,
 *      Elementor's uploads-manager.php among them.
 *   2. The findings themselves stay Active, and install.sh applies the
 *      containment policy to Active findings on every upgrade.
 *
 * So the release that fixes a false positive also forgets it -- but ONLY for
 * files on the shipped list, backend/data/withdrawn-false-positives.json:
 * wordpress.org plugin files, identified by sha256, that the old rule matched.
 *
 *   - learned rows (from any rule) taken from a file on that list are
 *     forgotten;
 *   - Active findings of the rule (or learned matches derived from it) whose
 *     file, as it is now, is on that list and is flagged by neither the rule
 *     nor what is still learned are closed as not malware, with the reason.
 *
 * WHY ONLY THE LIST. The first build also forgot and closed anything "the
 * corrected rule no longer flags". Shakaal showed four loader shapes v4.39.2
 * caught that the corrected rule then missed (the wp-config re-injection
 * among them); on a server with auto-quarantine off, the upgrade closed all
 * three planted ones as not_malware and forgot their fingerprints. "The new
 * rule passes it" is only as safe as the new rule. A sha256 of a known
 * wordpress.org file is not a judgement at all.
 *
 * What it never touches: anything not on the list; any listed file an
 * operator taught by hand (`serverscrub learn`), even when the scanner had
 * learned it first -- no row of that source is removed and no tombstone is
 * written for it. An operator teaching a DIFFERENT file that shares a
 * fingerprint with a listed one (an IOC host, say) takes that row over and
 * re-points it at the taught file (LearnedSignatures::learn()), so the
 * listed file's other rows are still forgotten.
 *
 * ONCE per list. run() goes through Database::runOnce() with a marker made
 * from the rule and a hash of its list, so it runs at the first install or
 * upgrade that ships a given list and never again; a later change to the rule
 * cannot reach findings through this path, and the forget/re-learn churn of
 * other rules' rows (they still fire on some of these files) happens once,
 * not at every upgrade. A new list (a new hash) runs once more.
 *
 * THE WRITE LOCK. plan() reads the files and re-runs the rule outside any
 * transaction; only the UPDATEs, the forgetting and the marker run inside
 * runOnce()'s BEGIN IMMEDIATE. Done the other way, 2,000 findings held the
 * lock for 11 s, past the 10 s busy timeout, and a concurrent scanner insert
 * failed with "database is locked".
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/OfficialChecksums.php';
require_once __DIR__ . '/CoreReleaseData.php';

class RuleWithdrawal
{
    /** Active findings re-checked per run. */
    const MAX_FINDINGS = 2000;

    public static function dataFile(): string
    {
        return defined('SG_WITHDRAWN_FP_FILE') ? SG_WITHDRAWN_FP_FILE
             : dirname(__DIR__) . '/data/withdrawn-false-positives.json';
    }

    /** @return array<string,true> sha256 of files known to be false positives of $rule */
    public static function knownFalsePositives(string $rule): array
    {
        $d = json_decode((string) @file_get_contents(self::dataFile()), true);
        $out = [];
        foreach ((array) ($d[$rule]['files'] ?? []) as $f) {
            $sha = strtolower((string) ($f['sha256'] ?? ''));
            if (preg_match('/^[a-f0-9]{64}$/', $sha)) { $out[$sha] = true; }
        }
        return $out;
    }

    /** The once-marker for this rule's current list: changes when the list does. */
    public static function marker(string $rule): string
    {
        $k = array_keys(self::knownFalsePositives($rule));
        sort($k);
        return 'withdrawn_fp:' . $rule . ':' . substr(hash('sha256', implode(',', $k)), 0, 16);
    }

    // ── Fingerprints of official files (SERV-77) ────────────────────────────

    /** Seconds one run may take; sources it did not reach wait for the next update. */
    const OFFICIAL_SECS = 200;

    /**
     * Forget everything this server learned by itself from a file wordpress.org
     * publishes, whatever rule taught it. 4.39.2 learned WordPress 7.2's own
     * wp-includes/user.php, and the fingerprint outlived the corrected rule.
     * Rows an operator taught stay. Run at every update, since it needs the
     * lists and the sites as they are then; with nothing to forget it writes
     * nothing.
     *
     * @return array{dry_run:bool,sources:int,rows:int,operator_kept:int,unchecked:int}
     */
    public static function official(bool $dry = false): array
    {
        $out = ['dry_run' => $dry, 'sources' => 0, 'rows' => 0, 'operator_kept' => 0, 'unchecked' => 0];
        $n = $paths = $operator = [];
        foreach (LearnedSignatures::all() as $r) {
            $src = strtolower((string) ($r['source_sha256'] ?? ''));
            if (!empty($r['seed']) || !preg_match('/^[0-9a-f]{64}$/D', $src)) { continue; }
            $n[$src] = ($n[$src] ?? 0) + 1;
            if (self::operatorTaught($r)) { $operator[$src] = true; }
            if (($r['example'] ?? '') !== '') { $paths[$src][(string) $r['example']] = true; }
        }
        foreach (array_keys($operator) as $src) { $out['operator_kept'] += $n[$src]; unset($n[$src]); }
        foreach (array_chunk(array_keys($n), 400) as $some) {
            foreach (Database::fetchAll('SELECT DISTINCT hash, file_path FROM threats WHERE hash IN (' . implode(',', array_fill(0, count($some), '?')) . ') LIMIT 20000',
                                        array_map('strval', $some)) as $t) {
                if (count($paths[$t['hash']] ?? []) < 20) { $paths[$t['hash']][(string) $t['file_path']] = true; }
            }
        }
        $listed = [];
        foreach (array_keys((array) json_decode((string) @file_get_contents(self::dataFile()), true)) as $rule) { $listed += self::knownFalsePositives((string) $rule); }
        $start = microtime(true); $forget = [];
        foreach (array_keys($n) as $src) {
            $src = (string) $src;
            $yes = isset($listed[$src]);
            if (!$yes && microtime(true) - $start > self::OFFICIAL_SECS) { $out['unchecked']++; continue; }
            if ($yes || self::officialSource($src, array_map('strval', array_keys($paths[$src] ?? [])))) { $forget[] = $src; $out['rows'] += $n[$src]; }
        }
        $out['sources'] = count($forget);
        if ($dry || !$forget) { return $out; }
        LearnedSignatures::forgetSources($forget);
        Logger::event('official_unlearned', 'medium', '', '', 'Forgot ' . $out['rows'] . ' fingerprint(s) this server had learned from '
            . count($forget) . ' genuine WordPress or plugin file(s). Files already removed because of them: serverscrub quarantine missing');
        return $out;
    }

    /** Is the file with this sha256, last seen at one of these places, one that wordpress.org publishes? */
    private static function officialSource(string $sha, array $paths): bool
    {
        if (OfficialChecksums::listed((string) hex2bin($sha))) { return true; }
        foreach ($paths as $p) {
            $p = str_replace('\\', '/', $p);
            if (is_file($p) && !is_link($p) && (int) @filesize($p) <= SCAN_MAX_SIZE) {
                $c = (string) @file_get_contents($p);
                if (hash('sha256', $c) === $sha && OfficialChecksums::anywhere($p, $c) !== null) { return true; }
            }
            // Gone from there. The same plugin, in its folder or a renamed one.
            if (preg_match('#^(.*/wp-content/(?:upgrade/)?[^/]+/([A-Za-z0-9._-]+))/(.+)$#Ds', $p, $m)
                && OfficialChecksums::versionsOfHash($m[2], $m[3], $sha, is_dir($m[1]) ? OfficialChecksums::pluginVersion($m[1], $m[2]) : null, true)) { return true; }
            // The same file of WordPress, as another site here still has it.
            for ($at = 0; ($i = strpos($p, '/', $at)) !== false; $at = $i + 1) {
                $rel = substr($p, $i + 1);
                if (CoreReleaseData::ships($rel)) { if (isset(self::coreHashes($rel)[$sha])) { return true; } break; }
            }
        }
        return false;
    }

    /** sha256 of every official content one core path has in the installs of this server. @return array<string,true> */
    private static function coreHashes(string $rel): array
    {
        static $have = [];
        if (isset($have[$rel])) { return $have[$rel]; }
        $out = [];
        try { $sites = Database::fetchAll("SELECT install_path FROM cms_installs WHERE cms_type='wordpress' LIMIT 2000"); }
        catch (\Throwable $e) { $sites = []; }       // no discovery has run yet
        foreach ($sites as $s) {
            $f = rtrim((string) $s['install_path'], '/') . '/' . $rel;
            if (!is_file($f) || is_link($f) || (int) @filesize($f) > SCAN_MAX_SIZE) { continue; }
            $c = (string) @file_get_contents($f);
            if (CoreReleaseData::ofContent($rel, $c)) { $out[hash('sha256', $c)] = true; }
        }
        return $have[$rel] = $out;
    }

    /** Is this learned row one an operator taught by hand? Never removed. */
    public static function operatorTaught(array $r): bool
    {
        return strpos((string) ($r['from'] ?? ''), 'operator:') === 0
            || (string) ($r['why'] ?? '') === 'taught by an operator';
    }

    /** Does $rule still fire on this content at this path? */
    public static function ruleFlags(string $rule, string $path, string $content): bool
    {
        $h = Heuristics::evaluate($path, $content);
        return $h !== null && ($h['name'] === $rule || in_array($rule, $h['also'], true));
    }

    /**
     * What a run would do, computed WITHOUT writing and outside any
     * transaction: the learned sources to forget and the Active findings to
     * close. Reading the files and re-running the rule is the slow part (11 s
     * for 2,000 findings), so it must not sit inside the write lock.
     * @return array{learned:array, findings:array, forget:string[], close:array}
     */
    public static function plan(string $rule): array
    {
        $known = self::knownFalsePositives($rule);
        $learned = ['forgotten_sources' => 0, 'forgotten_rows' => 0, 'operator_kept' => 0];
        $findings = ['closed' => 0, 'still_flagged' => 0, 'not_on_list' => 0, 'file_gone' => 0];
        $out = ['learned' => $learned, 'findings' => $findings, 'forget' => [], 'close' => []];
        if (!$known) { return $out; }

        // This server's own rows (not the shipped seed), by source file. A
        // source with a row an operator taught by hand is the operator's:
        // kept whole. Since learn() re-points a taken-over row at the taught
        // file, that only happens when they taught this very file.
        $groups = $operator = [];
        foreach (LearnedSignatures::all() as $r) {
            if (!empty($r['seed'])) { continue; }
            $src = strtolower((string) ($r['source_sha256'] ?? ''));
            if (!isset($known[$src])) { continue; }
            if (self::operatorTaught($r)) { $operator[$src] = true; }
            $groups[$src] = ($groups[$src] ?? 0) + 1;
        }
        foreach (array_keys($operator) as $src) {
            $learned['operator_kept'] += $groups[$src];
            unset($groups[$src]);
        }
        $learned['forgotten_sources'] = count($groups);
        $learned['forgotten_rows'] = array_sum($groups);
        $out['forget'] = array_keys($groups);
        $without = $groups ? array_fill_keys($out['forget'], true) : [];

        $rows = Database::fetchAll(
            "SELECT id, file_path FROM threats
              WHERE status = 'active' AND (threat_name = ? OR threat_name LIKE ?)
              ORDER BY id LIMIT " . self::MAX_FINDINGS,
            ['SG.WP.' . $rule, 'SG.Learned.%.SG.WP.' . $rule]
        );
        foreach ($rows as $t) {
            $path = (string) $t['file_path'];
            $data = ($path !== '' && is_file($path) && !is_link($path) && (int) @filesize($path) <= SCAN_MAX_SIZE)
                  ? @file_get_contents($path) : false;
            if (!is_string($data)) { $findings['file_gone']++; continue; }
            $sha = hash('sha256', $data);
            if (!isset($known[$sha])) { $findings['not_on_list']++; continue; }   // never judged here
            // Checked against the learned store AS IT WILL BE after the
            // forgetting: a dry run used to see the rows the run removes and
            // report "would close 0" where the run then closed 7.
            if (self::ruleFlags($rule, $path, $data) || LearnedSignatures::match($data, $without) !== null) {
                $findings['still_flagged']++;
                continue;
            }
            $out['close'][] = [(int) $t['id'], $path, $sha];
        }
        $findings['closed'] = count($out['close']);
        $out['learned'] = $learned;
        $out['findings'] = $findings;
        return $out;
    }

    /**
     * Run once per list, logged once. The plan is made outside the write
     * lock; only the UPDATEs, the forgetting and the marker run inside it
     * (Database::runOnce()). A dry run returns the same plan and writes
     * nothing -- after the real run it reports already_done and no counts,
     * because the real run would do nothing.
     */
    public static function run(string $rule, bool $dry = false): array
    {
        $marker = self::marker($rule);
        $out = ['rule' => $rule, 'dry_run' => $dry, 'marker' => $marker, 'already_done' => false,
                'learned' => ['forgotten_sources' => 0, 'forgotten_rows' => 0, 'operator_kept' => 0],
                'findings' => ['closed' => 0, 'still_flagged' => 0, 'not_on_list' => 0, 'file_gone' => 0]];
        if (Database::onceDone($marker)) { $out['already_done'] = true; return $out; }
        $plan = self::plan($rule);
        $out['learned'] = $plan['learned'];
        $out['findings'] = $plan['findings'];
        if ($dry) { return $out; }

        $closed = 0;
        $ran = Database::runOnce($marker, function () use ($rule, $plan, &$closed) {
            $why = 'withdrawn: a known ' . $rule . ' false positive (a product\'s own file, listed by sha256); the rule was corrected';
            foreach ($plan['close'] as [$id, $path, $sha]) {
                // Still Active and still the same file: anything that changed
                // since the plan was made is left as it is.
                $closed += Database::query(
                    "UPDATE threats SET status = 'not_malware', resolved_at = strftime('%s','now'),"
                  . " action_taken = ?, hash = ? WHERE id = ? AND file_path = ? AND status = 'active'",
                    [$why, $sha, $id, $path]
                )->rowCount();
            }
            // Last: the learned store is a file outside the transaction. If
            // anything above throws, the closures roll back and nothing has
            // been forgotten; if this throws, they roll back too.
            if ($plan['forget']) { LearnedSignatures::forgetSources($plan['forget']); }
        });
        if (!$ran) {
            $out['already_done'] = Database::onceDone($marker);
            $out['learned'] = ['forgotten_sources' => 0, 'forgotten_rows' => 0, 'operator_kept' => 0];
            $out['findings'] = ['closed' => 0, 'still_flagged' => 0, 'not_on_list' => 0, 'file_gone' => 0];
            return $out;
        }
        $out['findings']['closed'] = $closed;
        $l = $out['learned']; $f = $out['findings'];
        Logger::event('rule_withdrawn', 'low', '', $rule,
            'Corrected rule ' . $rule . ' (list ' . $marker . '): forgot ' . $l['forgotten_rows']
            . ' learned fingerprint(s) from ' . $l['forgotten_sources'] . ' known false-positive file(s), closed '
            . $f['closed'] . ' finding(s) on known false-positive files; ' . $l['operator_kept']
            . ' operator-taught row(s) kept, ' . $f['not_on_list'] . ' finding(s) not on the list left as they are');
        return $out;
    }
}
