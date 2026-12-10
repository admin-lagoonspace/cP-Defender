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
 * What it never touches: anything not on the list; any source file with a
 * fingerprint an operator taught by hand (`serverscrub learn`), even when the
 * scanner had learned the same file first -- no row of that source is
 * removed and no tombstone is written for it.
 *
 * ONCE per list. run() goes through Database::runOnce() with a marker made
 * from the rule and a hash of its list, so it runs at the first install or
 * upgrade that ships a given list and never again; a later change to the rule
 * cannot reach findings through this path, and the forget/re-learn churn of
 * other rules' rows (they still fire on some of these files) happens once,
 * not at every upgrade. A new list (a new hash) runs once more.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/LearnedSignatures.php';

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
     * Forget learned rows taken from files on the list.
     * @return array{forgotten_sources:int, forgotten_rows:int, operator_kept:int}
     */
    public static function learned(string $rule, bool $dry = false): array
    {
        $known = self::knownFalsePositives($rule);
        $res = ['forgotten_sources' => 0, 'forgotten_rows' => 0, 'operator_kept' => 0];
        if (!$known) { return $res; }

        // This server's own rows (not the shipped seed), by source file.
        $groups = $operator = [];
        foreach (LearnedSignatures::all() as $r) {
            if (!empty($r['seed'])) { continue; }
            $src = strtolower((string) ($r['source_sha256'] ?? ''));
            if (!isset($known[$src])) { continue; }
            if (self::operatorTaught($r)) { $operator[$src] = true; }
            $groups[$src] = ($groups[$src] ?? 0) + 1;
        }
        // An operator taught this file: the whole source stays, untombstoned.
        foreach (array_keys($operator) as $src) {
            $res['operator_kept'] += $groups[$src];
            unset($groups[$src]);
        }

        $res['forgotten_sources'] = count($groups);
        $res['forgotten_rows'] = array_sum($groups);
        if (!$dry && $groups) {
            LearnedSignatures::forgetSources(array_keys($groups));
        }
        return $res;
    }

    /**
     * Close Active findings of $rule on files that are on the list and that
     * nothing flags any more.
     * @return array{closed:int, still_flagged:int, not_on_list:int, file_gone:int}
     */
    public static function findings(string $rule, bool $dry = false): array
    {
        $known = self::knownFalsePositives($rule);
        $res = ['closed' => 0, 'still_flagged' => 0, 'not_on_list' => 0, 'file_gone' => 0];
        $rows = Database::fetchAll(
            "SELECT id, file_path, threat_name FROM threats
              WHERE status = 'active' AND (threat_name = ? OR threat_name LIKE ?)
              ORDER BY id LIMIT " . self::MAX_FINDINGS,
            ['SG.WP.' . $rule, 'SG.Learned.%.SG.WP.' . $rule]
        );
        foreach ($rows as $t) {
            $path = (string) $t['file_path'];
            $data = ($path !== '' && is_file($path) && !is_link($path) && (int) @filesize($path) <= SCAN_MAX_SIZE)
                  ? @file_get_contents($path) : false;
            if (!is_string($data)) { $res['file_gone']++; continue; }
            $sha = hash('sha256', $data);
            if (!isset($known[$sha])) { $res['not_on_list']++; continue; }   // never judged here
            if (self::ruleFlags($rule, $path, $data) || LearnedSignatures::match($data) !== null) {
                $res['still_flagged']++;
                continue;
            }
            $res['closed']++;
            if ($dry) { continue; }
            Database::query(
                "UPDATE threats SET status = 'not_malware', resolved_at = strftime('%s','now'),"
              . " action_taken = ?, hash = ? WHERE id = ? AND status = 'active'",
                ['withdrawn: a known ' . $rule . ' false positive (wordpress.org file, listed by sha256); the rule was corrected',
                 $sha, (int) $t['id']]
            );
        }
        return $res;
    }

    /**
     * Both, once per list, logged once. A dry run ignores and does not write
     * the marker. already_done is true when this list was handled before.
     */
    public static function run(string $rule, bool $dry = false): array
    {
        $marker = self::marker($rule);
        $out = ['rule' => $rule, 'dry_run' => $dry, 'marker' => $marker, 'already_done' => false,
                'learned' => ['forgotten_sources' => 0, 'forgotten_rows' => 0, 'operator_kept' => 0],
                'findings' => ['closed' => 0, 'still_flagged' => 0, 'not_on_list' => 0, 'file_gone' => 0]];
        if ($dry) {
            $out['already_done'] = Database::onceDone($marker);
            $out['learned'] = self::learned($rule, true);
            $out['findings'] = self::findings($rule, true);
            return $out;
        }
        if (Database::onceDone($marker)) { $out['already_done'] = true; return $out; }
        $ran = Database::runOnce($marker, function () use ($rule, &$out) {
            $out['learned'] = self::learned($rule);
            $out['findings'] = self::findings($rule);
        });
        if (!$ran) { $out['already_done'] = Database::onceDone($marker); return $out; }
        $l = $out['learned']; $f = $out['findings'];
        Logger::event('rule_withdrawn', 'low', '', $rule,
            'Corrected rule ' . $rule . ' (list ' . $marker . '): forgot ' . $l['forgotten_rows']
            . ' learned fingerprint(s) from ' . $l['forgotten_sources'] . ' known false-positive file(s), closed '
            . $f['closed'] . ' finding(s) on known false-positive files; ' . $l['operator_kept']
            . ' operator-taught row(s) kept, ' . $f['not_on_list'] . ' finding(s) not on the list left as they are');
        return $out;
    }
}
