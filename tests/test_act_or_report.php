<?php
/**
 * What is moved and what is only reported, end to end in both engines.
 *
 * SERV-61's first version made genuine code critical: Tutor LMS's
 * Instructor.php whenever wordpress.org's checksums could not be read, 16 of 26
 * ordinary login idioms, and 4 of 9 plugins that write a stylesheet. With
 * auto-quarantine on, each of those is a customer's working file gone. The
 * shapes only the newer checks see are therefore findings for a person, and
 * "report only" is a promise about the whole path -- rule, stored finding,
 * policy, monitor, contain-active -- not a flag on a rule. So this runs a real
 * scan and the real monitor's handle(), with every switch that moves files
 * turned on, and then looks at the disk.
 *
 * Runs in docker only: it needs the monitor to call the PHP policy, and the
 * fixtures are shaped like malware, which a workstation's antivirus removes.
 * INERT: nothing is executed, nothing is reachable, no credential is real.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (runs in docker: fixtures and the monitor's policy call need Linux)\n";
    return;
}

/**
 * [what it is, where, content, 'moved' | 'left' | 'one' | 'clean', rule]
 *
 * 'one': a rule that acts elsewhere, left in a plugin because nothing else
 * speaks against the file (round 8, 14 Dec: genuine login and cache plugins do
 * the same). Outside plugins and themes the same file is moved.
 */
$CASES = [];
$login = function (string $extra): string {
    return "<?php\n// INERT\nadd_action('init', function () {\n  if (empty(\$_GET['zq'])) return;\n"
         . "  if (\$_GET['zq'] !== get_user_meta(1, '_zq_token', true)) return;\n  $extra\n  wp_set_auth_cookie(1, true);\n});\n";
};
$write = function (string $to, string $then): string {
    return "<?php\n// INERT\nadd_action('init', function () {\n  \$raw = get_post_meta(1, '_zq', true);\n"
         . "  file_put_contents(WP_CONTENT_DIR . '/cache/$to', base64_decode(\$raw));\n  $then\n}, 1);\n";
};
$PL = 'wp-content/plugins/zq/';
$OUT = 'zq/';      // a folder of the site that is no plugin
$CASES[] = ['a login by a stored token', $OUT . 'a.php', $login(''), 'moved', 'auth_cookie_from_request'];
$CASES[] = ['a login by a stored token in a plugin', $PL . 'a.php', $login(''), 'one', 'auth_cookie_from_request'];
$CASES[] = ['the same beside an unrelated delete', $PL . 'b.php', $login("delete_user_meta(1, '_zq_x');"), 'left', 'auth_cookie_from_request_review'];
$CASES[] = ['an LMS registration with an unrelated delete', $PL . 'c.php',
    "<?php\nclass Zq {\n  function reg() { \$id = wp_insert_user(array('user_login' => \$_POST['l'], 'user_pass' => \$_POST['p']));\n"
  . "    update_user_meta(\$id, 'bio', \$_POST['b']); wp_set_auth_cookie(\$id); }\n"
  . "  function dismiss() { delete_user_meta(get_current_user_id(), 'notice'); }\n}\n", 'left', 'auth_cookie_from_request_review'];
$CASES[] = ['a magic link that uses its key up', $PL . 'd.php', $login("delete_user_meta(1, '_zq_token');"), 'clean', ''];
$CASES[] = ['a stored payload written as PHP', 'wp-content/mu-plugins/e.php', $write('zq.php', ''), 'moved', 'self_healing_dropper'];
$CASES[] = ['a stored payload written as PHP by a plugin', $PL . 'e.php', $write('zq.php', ''), 'one', 'self_healing_dropper'];
$CASES[] = ['a stored payload written as .css and included', $PL . 'f.php',
            $write('zq.css', "include WP_CONTENT_DIR . '/cache/zq.css';"), 'left', 'self_healing_dropper_review'];
$CASES[] = ['a stored stylesheet written out', $PL . 'g.php', $write('zq.css', ''), 'clean', ''];
foreach (glob(__DIR__ . '/act_or_report/*.php') as $more) { $CASES = array_merge($CASES, require $more); }

$SET = ['auto_quarantine' => '1', 'auto_prevent' => '1', 'policy_high_action' => 'delete'];
$repo = $ctx['repo'];
$plant = function (string $home) use ($CASES): array {
    $out = [];
    foreach ($CASES as $i => $c) {
        // One account per case, so no case can lend another its context.
        $p = "$home/acct$i/public_html/{$c[1]}";
        @mkdir(dirname($p), 0755, true);
        file_put_contents($p, $c[2]);
        $out[$i] = $p;
    }
    return $out;
};
$judge = function (string $engine, array $paths, callable $row) use ($CASES): void {
    foreach ($CASES as $i => [$what, , $bytes, $want, $rule]) {
        $r = $row($paths[$i]);
        $there = is_file($paths[$i]) && file_get_contents($paths[$i]) === $bytes;
        t_eq($want === 'clean' ? null : "SG.WP.$rule", $r['threat_name'] ?? null, "$engine finding on $what");
        t_eq($want !== 'moved', $there, $want === 'moved'
            ? "$engine takes it out of the site: $what" : "$engine leaves the file exactly where it was: $what");
        if ($want === 'left' || $want === 'one') { t_eq('active', $r['status'] ?? null, "$engine keeps it open for a person: $what"); }
        if ($want === 'moved') { t_eq('quarantined', $r['status'] === 'deleted' && strpos($rule, 'sql_') !== 0 && strpos($rule, 'packed_') !== 0
            ? 'quarantined' : $r['status'], "$engine records it: $what"); }
    }
};

// ── The scan ────────────────────────────────────────────────────────────────
foreach ($SET as $k => $v) { Database::setSetting($k, $v); }
$home  = $ctx['sandbox'] . '/home';
$paths = $plant($home);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home]);
$sc = new Scanner();
$sc->runPatternScan($home, $job);
$row = function (string $p): ?array {
    return Database::fetchOne("SELECT * FROM threats WHERE file_path=? AND threat_name LIKE 'SG.WP.%' ORDER BY id LIMIT 1", [$p]) ?: null;
};
$judge('the scan:', $paths, $row);

// ── The ClamAV walk ─────────────────────────────────────────────────────────
// With clamscan or clamd installed the scan is a different function that runs
// the kit rules and nothing else. The packed shell of SERV-69 was left live by
// a server where that was the scan; a rule tested only above would be too.
$cw = $plant($ctx['sandbox'] . '/cw');
$kit = new ReflectionMethod('Scanner', 'kitCheck');
$kit->setAccessible(true);
foreach ($CASES as $i => [$what, , , $want, $rule]) {
    if (!preg_match('/^(?:sql_|packed_|standalone_)/', $rule)) { continue; }
    $kit->invoke($sc, $cw[$i], $job);
    $r = $row($cw[$i]);
    t_eq("SG.WP.$rule", $r['threat_name'] ?? null, "the ClamAV walk: finding on $what");
    t_eq($want !== 'moved', is_file($cw[$i]), "the ClamAV walk treats it as the full scan does: $what");
}

// contain-active and apply-policy go through the same call, after the fact.
foreach ($CASES as $i => [$what, , , $want]) {
    if ($want !== 'left' && $want !== 'one') { continue; }
    $r = $row($paths[$i]);
    $a = $sc->applyThreatPolicy($paths[$i], (int) $r['id'], 'critical', $r['threat_name'], $job);
    t_ok($a['action'] === 'flagged' && is_file($paths[$i]), "asking the policy again later still leaves it: $what");
    $q = $sc->quarantine($paths[$i], (int) $r['id'], 'critical');
    t_ok(empty($q['success']) && is_file($paths[$i]), "an automatic quarantine is refused: $what");
    $q = $sc->quarantine($paths[$i], (int) $r['id']);
    t_ok(!empty($q['success']) && !is_file($paths[$i]), "but an operator's own Quarantine works: $what");
}

// ── The monitor, calling the real policy ────────────────────────────────────
$root = $ctx['sandbox'] . '/mon';
@mkdir($root . '/database', 0700, true);
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg("$root/backend"));
copy("$repo/VERSION", "$root/VERSION");
$paths = $plant($root . '/home');
file_put_contents("$root/in.json", json_encode(['paths' => $paths, 'set' => $SET, 'q' => "$root/quarantine"]));
file_put_contents("$root/drive.py", <<<'PY'
import importlib.util, json, os, sys, time
root = sys.argv[1]
s = importlib.util.spec_from_file_location('m', root + '/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
j = json.load(open(root + '/in.json'))
c = m.db_connect()
for k, v in j['set'].items():
    m.db_set(c, k, v)
m.db_set(c, 'quarantine_dir', j['q'])
paths = j['paths'] if isinstance(j['paths'], list) else list(j['paths'].values())
for p in paths:
    m.handle(c, p)
# Findings in a plugin folder with no plugin in it yet wait two minutes (SERV-77).
m.packages_due(c, None, time.time() + 1000)
m.prevent_flush(c)
out = {}
for p in paths:
    r = c.execute("SELECT threat_name, status FROM threats WHERE file_path=? ORDER BY id LIMIT 1", (p,)).fetchone()
    out[p] = {'threat_name': r[0], 'status': r[1]} if r else None
# A file that was removed before and is back: the name gains '.recurring'.
calls = []
real = m.apply_policy
m.apply_policy = lambda *a: calls.append(a[1])
m._seen_before = lambda p: True
back = [p for p in paths if out[p] and m.heuristic(p, open(p, 'rb').read() if os.path.exists(p) else b'')
        and m.heuristic(p, open(p, 'rb').read())[0] in m.REPORT_RULES]
for p in back:
    m.handle(c, p)
m.packages_due(c, None, time.time() + 1000)
# SERV-86: TwoSigns rules go to apply-policy by design; only those may.
two = [p for p in back if m.heuristic(p, open(p, 'rb').read())[0] in m.TWO_SIGN_RULES]
out['back'] = [len(back), len(m._prevent_pending)]
out['handed'] = [sorted(set(calls)) == sorted(two), len(calls), len(two)]
# End to end: the real policy, on the files that came back, leaves every one.
m.apply_policy = real
for p in back:
    m.handle(c, p)
m.prevent_flush(c)
out['back_left'] = [p for p in back if not os.path.exists(p)]
print(json.dumps(out))
PY
);
// The product's own CLI creates the database the monitor then opens.
exec('php ' . escapeshellarg("$root/backend/cli/serverscrub.php") . ' contain-active --dry-run 2>&1', $o, $made);
t_eq(0, $made, 'the installed copy has a database: ' . substr(implode(' ', $o), 0, 200));
exec('SG_ROOT=' . escapeshellarg($root) . ' python3 ' . escapeshellarg("$root/drive.py") . ' ' . escapeshellarg($root) . ' 2>' . escapeshellarg("$root/err"), $lines, $rc);
$theirs = json_decode((string) end($lines), true);
t_ok(is_array($theirs), 'the monitor ran every case' . (is_array($theirs) ? '' : ': ' . substr((string) @file_get_contents("$root/err"), -600)));
if (is_array($theirs)) {
    $left = count(array_filter($CASES, function ($c) { return $c[3] === 'left'; }));
    // Changed on purpose (Shakaal 2 #33, SERV-86): was [$left, 0, 0]. The
    // monitor hands the TwoSigns rules to apply-policy, which judges them;
    // every other review finding is still not handed over, and the real
    // policy leaves all of them in place.
    t_eq([$left, 0], $theirs['back'], 'every review finding that came back is seen, and none waits to be taken');
    t_ok(($theirs['handed'][0] ?? false) === true, 'only TwoSigns rules are handed to the policy (' . ($theirs['handed'][1] ?? '?') . ' calls, ' . ($theirs['handed'][2] ?? '?') . ' TwoSigns files)');
    t_eq([], $theirs['back_left'] ?? null, 'and the real policy leaves every file that came back in place');
    $judge('the monitor:', $paths, function (string $p) use ($theirs) { return $theirs[$p] ?? null; });
}
