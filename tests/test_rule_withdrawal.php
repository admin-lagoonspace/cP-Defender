<?php
/**
 * Upgrading past a corrected rule forgets what the rule learned when it was wrong.
 *
 * v4.39.2's self_healing_dropper matched 13 ordinary files in Elementor,
 * WooCommerce and Wordfence. Every critical finding is fingerprinted
 * (LearnedSignatures::learn()) before the threat policy runs, even with
 * auto-quarantine off. Shakaal ran v4.39.2 against those plugins once and
 * then upgraded to the corrected rule. The server held 7 exact and 7 variant
 * fingerprints taken from them. The corrected rule said "clean", but the
 * learned store still flagged the same 7 files as
 * SG.Learned.exact.SG.WP.self_healing_dropper and quarantined them,
 * Elementor's core/files/uploads-manager.php among them. The findings also
 * stayed Active, and install.sh runs contain-active on Active findings at
 * every upgrade.
 *
 * RuleWithdrawal runs from install.sh (the NEW copy; update.sh is the old
 * one) above contain-active. It forgets a rule's rows when the source file is
 * a known false positive, or when the file is still there, unchanged, and the
 * corrected rule passes it. It closes findings the corrected code no longer
 * makes. It must never remove:
 *
 *   - a fingerprint an operator taught by hand;
 *   - a fingerprint of a file the rule still flags (a real loader);
 *   - a fingerprint whose file is gone. A real loader is usually deleted
 *     after it is caught, and its fingerprint is what should survive.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
define('SG_LEARNED_FILE', $ctx['sandbox'] . '/learned/learned-signatures.json');
define('SG_LEARNED_SEED', $ctx['sandbox'] . '/learned/no-seed.json');
require_once $ctx['repo'] . '/backend/lib/RuleWithdrawal.php';

const RULE = 'self_healing_dropper';
@mkdir(dirname(SG_LEARNED_FILE), 0777, true);

$web = $ctx['sandbox'] . '/home/acct/public_html';
function put_file(string $rel, string $data): string {
    global $web;
    $p = $web . '/' . $rel;
    @mkdir(dirname($p), 0777, true);
    file_put_contents($p, $data);
    return $p;
}
/** Write the store the way another process would: all() caches by mtime. */
function write_learned(array $rows): void {
    static $t = 0;
    file_put_contents(SG_LEARNED_FILE, json_encode($rows));
    touch(SG_LEARNED_FILE, time() + 10 + ++$t);
    clearstatcache(true, SG_LEARNED_FILE);
}
function rows_for(string $data, string $from, string $example, string $why = ''): array {
    $sha = hash('sha256', $data);
    $shape = LearnedSignatures::shape($data);
    $base = ['from' => $from, 'example' => $example, 'why' => $why, 'source_sha256' => $sha,
             'source_shape' => hash('sha256', $shape), 'learned_at' => gmdate('c')];
    return [['kind' => 'exact', 'value' => $sha] + $base,
            ['kind' => 'variant', 'value' => hash('sha256', $shape)] + $base];
}

$elementor = gzdecode(file_get_contents($ctx['repo'] . '/tests/fixtures/plugin-fp/elementor-4.4.2/core/files/uploads-manager.php.gz'));
$woo_rel   = 'tests/fixtures/plugin-fp/MANIFEST.tsv';
$known = RuleWithdrawal::knownFalsePositives(RULE);
t_ok(isset($known[hash('sha256', $elementor)]),
     "Elementor 4.4.2's uploads-manager.php is a known false positive of the rule, so its "
   . 'fingerprints are forgotten even on a server where the file has since been updated');

// A: the known false positive, learned on v4.39.2. The file the row points at
//    has since been replaced by a newer Elementor, so it cannot be re-read.
$elPath = put_file('wp-content/plugins/elementor/core/files/uploads-manager.php', $elementor);
$elGone = $web . '/wp-content/plugins/elementor-old/core/files/uploads-manager.php';
// B: a plugin file the old rule flagged and the corrected one does not, still on disk.
$cfg     = file_get_contents($ctx['repo'] . '/tests/fixtures/self-healing-dropper-clean/fp02-config-writer.txt');
$cfgPath = put_file('wp-content/plugins/cfg/cfg.php', $cfg);
// C: the real loader, still on disk. The corrected rule still flags it.
$loader  = file_get_contents($ctx['repo'] . '/tests/fixtures/self-healing-dropper/a-db-dropin.txt');
$ldPath  = put_file('wp-content/db.php', $loader);
// D: a loader learned from, then deleted. Nothing to re-check.
$goneData = $loader . "\n// a different copy\n";
$gonePath = $web . '/wp-content/mu-plugins/deleted.php';
// E: an operator taught the Elementor file by hand. Their call, not ours.
// F: another rule learned from the same known false positive.
// G: another rule, another file: none of this rule's business.
$other = "<?php\n" . str_repeat("echo 'unrelated';\n", 40);

t_eq(null, Heuristics::evaluate($cfgPath, $cfg),
     'the re-check case is a file the corrected rule passes; otherwise this test proves nothing');
$h = Heuristics::evaluate($ldPath, $loader);
t_eq(RULE, $h['name'] ?? null, 'the loader fixture is still flagged by the corrected rule');

$rows = array_merge(
    rows_for($elementor, 'SG.WP.' . RULE, $elGone),
    rows_for($cfg, 'SG.WP.' . RULE, $cfgPath),
    rows_for($loader, 'SG.WP.' . RULE, $ldPath),
    rows_for($goneData, 'SG.WP.' . RULE, $gonePath),
    rows_for($elementor, 'operator:root', $elPath, 'taught by an operator'),
    rows_for($elementor, 'SG.WP.some_other_rule', $elPath),
    rows_for($other, 'SG.WP.some_other_rule', '/nonexistent/other.php')
);
write_learned($rows);
t_eq(14, count(LearnedSignatures::all()), 'the fixture learned store holds every row it was given');
t_ok(LearnedSignatures::match($elementor) !== null,
     'before the withdrawal the learned store flags Elementor -- the reported defect');

// Findings v4.39.2 left Active.
$ins = function (string $path, string $name) {
    Database::query("INSERT INTO threats (file_path, threat_name, threat_type, severity, status, cpanel_user, detected_at)"
                  . " VALUES (?, ?, 'malware', 'critical', 'active', 'acct', ?)", [$path, $name, time()]);
    return (int) Database::fetchOne('SELECT MAX(id) AS id FROM threats')['id'];
};
$tCfg    = $ins($cfgPath, 'SG.WP.' . RULE);
$tLoader = $ins($ldPath, 'SG.WP.' . RULE);
$tGone   = $ins($gonePath, 'SG.WP.' . RULE);
$tOther  = $ins($cfgPath, 'SG.WP.some_other_rule');
$tEl     = $ins($elPath, 'SG.Learned.exact.SG.WP.' . RULE);

// ── Dry run changes nothing ─────────────────────────────────────────────────
$before = file_get_contents(SG_LEARNED_FILE);
$dry = RuleWithdrawal::run(RULE, true);
t_eq($before, file_get_contents(SG_LEARNED_FILE), '--dry-run does not write the learned store');
t_eq('active', Database::fetchOne('SELECT status FROM threats WHERE id = ?', [$tCfg])['status'],
     '--dry-run does not close findings');

// ── The run ─────────────────────────────────────────────────────────────────
$r = RuleWithdrawal::run(RULE);
$l = $r['learned']; $f = $r['findings'];

t_eq(2, $l['forgotten_sources'],
     'two source files forgotten: Elementor by its known sha256 (this rule\'s and another '
   . 'rule\'s rows) and the config writer by re-check');
t_eq(6, $l['forgotten_rows'], 'two rows each from the Elementor rule rows, the other rule\'s Elementor rows and the config writer');
t_eq(2, $l['kept_still_flagged'], 'the real loader\'s fingerprints are kept: the corrected rule still flags it');
t_eq(2, $l['kept_unverifiable'], 'a deleted loader\'s fingerprints are kept: there is nothing to re-check');
t_eq(2, $l['operator_kept'], 'rows an operator taught are counted and kept');

$left = LearnedSignatures::all();
$fromOf = function (string $sha) use ($left) {
    return array_values(array_map(fn($r) => $r['from'], array_filter($left, fn($r) => ($r['source_sha256'] ?? '') === $sha)));
};
t_eq(['operator:root', 'operator:root'], $fromOf(hash('sha256', $elementor)),
     'only the operator-taught rows for Elementor survive -- a corrected rule never overrides an operator');
t_eq(2, count($fromOf(hash('sha256', $loader))), 'the loader is still learned');
t_eq(2, count($fromOf(hash('sha256', $goneData))), 'the deleted loader is still learned');
t_eq(2, count($fromOf(hash('sha256', $other))), 'another rule\'s fingerprints of another file are untouched');
t_eq([], $fromOf(hash('sha256', $cfg)), 'the re-checked plugin file is forgotten');
t_eq(null, LearnedSignatures::match($cfg), 'the re-checked plugin file no longer matches anything learned');

// Findings.
$st = fn(int $id) => Database::fetchOne('SELECT status, action_taken FROM threats WHERE id = ?', [$id]);
t_eq('not_malware', $st($tCfg)['status'], 'the finding on the file the rule no longer flags is closed');
t_contains((string) $st($tCfg)['action_taken'], 'withdrawn: self_healing_dropper',
           'the closed finding says why, so an operator reading it later is not left guessing');
t_eq('active', $st($tLoader)['status'], 'the real loader stays Active for containment');
t_eq('active', $st($tGone)['status'], 'a finding whose file is gone is left alone');
t_eq('active', $st($tOther)['status'], 'another rule\'s finding is not this withdrawal\'s business');
// The Elementor exact match: an operator still has it learned, so it still matches and stays.
t_eq('active', $st($tEl)['status'],
     'a finding the learned store still makes (here, from an operator-taught row) is not closed');
t_ok($f['closed'] === 1 && $f['still_flagged'] === 2 && $f['file_gone'] === 1,
     'findings: one closed, the loader and the operator-backed Elementor match still flagged, one file gone (got '
   . json_encode($f) . ')');

$ev = Database::fetchAll("SELECT description FROM security_events WHERE type = 'rule_withdrawn'");
t_eq(1, count($ev), 'the withdrawal is logged once');
t_contains((string) ($ev[0]['description'] ?? ''), 'forgot 6 learned fingerprint(s)', 'the log says how many were forgotten');

// ── Idempotent ──────────────────────────────────────────────────────────────
$r2 = RuleWithdrawal::run(RULE);
t_eq(0, $r2['learned']['forgotten_rows'], 'a second run (the next upgrade) forgets nothing more');
t_eq(0, $r2['findings']['closed'], 'a second run closes nothing more');
t_eq(1, count(Database::fetchAll("SELECT id FROM security_events WHERE type = 'rule_withdrawn'")),
     'a run with nothing to do does not log, so every upgrade does not add a line');

// Without the operator row the Elementor match goes on the next run.
$keep = array_values(array_filter(json_decode(file_get_contents(SG_LEARNED_FILE), true),
                                  fn($r) => ($r['from'] ?? '') !== 'operator:root'));
write_learned($keep);
t_eq(null, LearnedSignatures::match($elementor), 'with no operator row, nothing learned matches Elementor');
$r3 = RuleWithdrawal::run(RULE);
t_eq('not_malware', $st($tEl)['status'],
     'and the SG.Learned.exact.SG.WP.self_healing_dropper finding on Elementor is closed, '
   . 'so contain-active does not quarantine it at upgrade');

// A row learned again later from the same false positive (a v4.39.2 scanner
// still running mid-upgrade) is forgotten by the next run, not left behind by a marker.
write_learned(array_merge($keep, rows_for($elementor, 'SG.WP.' . RULE, $elGone)));
$r4 = RuleWithdrawal::learned(RULE);
t_eq(2, $r4['forgotten_rows'], 'fingerprints re-learned from a known false positive are forgotten again');

// ── Wiring ──────────────────────────────────────────────────────────────────
$sh = file_get_contents($ctx['repo'] . '/install.sh');
// The first build put the step above the INSTALL-ONLY span. On a full install
// the CLI is not there yet at that point, the guard was false, and Shakaal's
// upgrade harness still found all 7 SG.Learned.exact.SG.WP.self_healing_dropper
// rows afterwards. It is now called twice: before contain-active (register-only)
// and just past the span (full install); the function runs at most once.
t_ok(strpos($sh, 'learned withdraw self_healing_dropper 2>&1') !== false, 'install.sh runs the withdrawal');
preg_match_all('/^_sg_withdraw_learned$/m', $sh, $calls, PREG_OFFSET_CAPTURE);
$calls = array_column($calls[0], 1);
$ca  = strpos($sh, 'contain-active --limit');
$io  = strpos($sh, '# ═══ INSTALL-ONLY SECTIONS');
$end = strpos($sh, 'fi  # ═══ end INSTALL-ONLY SECTIONS');
t_eq(2, count($calls), 'the withdrawal is called on both install paths');
t_ok(isset($calls[0]) && $ca !== false && $io !== false && $calls[0] < $ca && $calls[0] < $io,
     'on install.sh --register-only (what an upgrade runs; update.sh is the old copy) it runs BEFORE '
   . 'contain-active, or the upgrade quarantines Elementor from the learned store before it is cleaned');
t_ok(isset($calls[1]) && $end !== false && $calls[1] > $end,
     'on a full install it runs after the span that copies the CLI in, not before it in silence');
t_contains(t_fn_body($sh, '_sg_withdraw_learned', 'php') ?: (string) substr($sh, (int) strpos($sh, '_sg_withdraw_learned() {'), 400),
           '$_SG_WD_RAN && return 0', 'and the second call is a no-op when the first one ran');
$upd = (string) @file_get_contents($ctx['repo'] . '/update.sh');
t_ok(strpos($upd, 'learned withdraw') === false,
     'update.sh does not carry the step: it runs as the OLD copy and would first act one release late');
$cli = t_code($ctx['repo'] . '/backend/cli/serverscrub.php');
t_ok((bool) preg_match('/^require_once[^\n]*RuleWithdrawal\.php/m', $cli),
     'the CLI requires RuleWithdrawal at the top of the file, as every cron-reachable class must be');
