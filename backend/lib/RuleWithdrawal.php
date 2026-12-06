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
 * So the release that fixes a false positive also forgets it. For one rule:
 *
 *   - learned rows taken from that rule's findings are forgotten when the
 *     file they were taken from is a known false positive (its sha256 is in
 *     backend/data/withdrawn-false-positives.json), or when that file is
 *     still on disk, unchanged, and the current rule no longer flags it;
 *   - any learned row, from any rule, taken from a known false-positive file
 *     is forgotten too;
 *   - Active findings of that rule (or learned matches derived from it) whose
 *     file is still there and is flagged by neither the rule nor what is still
 *     learned are closed as not malware, with the reason recorded.
 *
 * What it never touches: fingerprints an operator taught by hand
 * (`serverscrub learn`, "taught by an operator"), and anything it cannot
 * re-check. A row whose source file is gone or has changed is KEPT and
 * counted, because a real loader is usually deleted after it is caught and
 * its fingerprint is exactly what should survive.
 *
 * Idempotent: a second run finds nothing to do. Bounded: at most
 * MAX_SOURCES source files are re-read per run, each under SCAN_MAX_SIZE.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/LearnedSignatures.php';

class RuleWithdrawal
{
    /** Source files re-read per run. The real count is a handful. */
    const MAX_SOURCES = 500;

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

    private static function fromRule(array $r, string $rule): bool
    {
        return (bool) preg_match('/(?:^|\.)' . preg_quote($rule, '/') . '$/', (string) ($r['from'] ?? ''));
    }

    /**
     * Forget learned rows as described above.
     * @return array{forgotten_sources:int, forgotten_rows:int, kept_unverifiable:int, kept_still_flagged:int, operator_kept:int}
     */
    public static function learned(string $rule, bool $dry = false): array
    {
        $known = self::knownFalsePositives($rule);
        $res = ['forgotten_sources' => 0, 'forgotten_rows' => 0, 'kept_unverifiable' => 0,
                'kept_still_flagged' => 0, 'operator_kept' => 0];

        // Group this server's own rows (not the shipped seed) by source file.
        $groups = [];
        foreach (LearnedSignatures::all() as $r) {
            if (!empty($r['seed'])) { continue; }
            $src = strtolower((string) ($r['source_sha256'] ?? ''));
            if ($src === '') { continue; }
            if (self::operatorTaught($r)) {
                if (isset($known[$src]) || self::fromRule($r, $rule)) { $res['operator_kept']++; }
                continue;
            }
            if (!isset($known[$src]) && !self::fromRule($r, $rule)) { continue; }
            $groups[$src][] = $r;
        }

        $forget = [];
        $checked = 0;
        foreach ($groups as $src => $rows) {
            if (isset($known[$src])) { $forget[$src] = count($rows); continue; }
            if (++$checked > self::MAX_SOURCES) { $res['kept_unverifiable'] += count($rows); continue; }
            $ex = (string) ($rows[0]['example'] ?? '');
            $data = ($ex !== '' && is_file($ex) && !is_link($ex) && (int) @filesize($ex) <= SCAN_MAX_SIZE)
                  ? @file_get_contents($ex) : false;
            if (!is_string($data) || hash('sha256', $data) !== $src) {
                $res['kept_unverifiable'] += count($rows);     // gone or changed: cannot re-check
            } elseif (self::ruleFlags($rule, $ex, $data)) {
                $res['kept_still_flagged'] += count($rows);    // the fixed rule still says so
            } else {
                $forget[$src] = count($rows);
            }
        }

        $res['forgotten_sources'] = count($forget);
        $res['forgotten_rows'] = array_sum($forget);
        if (!$dry && $forget) {
            LearnedSignatures::forgetSources(array_keys($forget));
        }
        return $res;
    }

    /**
     * Close Active findings of $rule that the current code no longer makes.
     * @return array{closed:int, still_flagged:int, file_gone:int}
     */
    public static function findings(string $rule, bool $dry = false): array
    {
        $res = ['closed' => 0, 'still_flagged' => 0, 'file_gone' => 0];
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
            if (self::ruleFlags($rule, $path, $data) || LearnedSignatures::match($data) !== null) {
                $res['still_flagged']++;
                continue;
            }
            $res['closed']++;
            if ($dry) { continue; }
            Database::query(
                "UPDATE threats SET status = 'not_malware', resolved_at = strftime('%s','now'),"
              . " action_taken = ?, hash = ? WHERE id = ? AND status = 'active'",
                ['withdrawn: ' . $rule . ' no longer matches this file; the rule was corrected',
                 hash('sha256', $data), (int) $t['id']]
            );
        }
        return $res;
    }

    /** Both, logged once. */
    public static function run(string $rule, bool $dry = false): array
    {
        $l = self::learned($rule, $dry);
        $f = self::findings($rule, $dry);
        $out = ['rule' => $rule, 'dry_run' => $dry, 'learned' => $l, 'findings' => $f];
        if (!$dry && ($l['forgotten_rows'] || $f['closed'])) {
            Logger::event('rule_withdrawn', 'low', '', $rule,
                'Corrected rule ' . $rule . ': forgot ' . $l['forgotten_rows'] . ' learned fingerprint(s) from '
                . $l['forgotten_sources'] . ' false-positive file(s), closed ' . $f['closed']
                . ' finding(s) the rule no longer makes');
        }
        return $out;
    }
}
