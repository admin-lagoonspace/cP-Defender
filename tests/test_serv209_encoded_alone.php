<?php
/**
 * SERV-209: an encoded string alone quarantined a genuine file.
 *
 * 24 Dec, 10:45:09: a site builder republished a static site, and the monitor
 * quarantined its contact-form handler (api.php, 210,069 bytes) in the same
 * second. The live contact form broke. The file has form-handling functions,
 * no eval and no shell, and one base64_decode() of a 182 KB string that
 * decodes to JSON form definitions. long_b64 ("a quoted base64 run of 500+
 * characters") was the only sign, and WeakPatterns::leave() let only three
 * cases stay: wflogs, data after the end of the script, or 3+ quarantines a
 * day. The same held for hex_str, long_base64 and hex_string_long.
 *
 * Now, in scan and monitor alike: JSON data in a file that cannot run code is
 * no finding; another encoded run is reported and moved only with a second
 * sign (it runs what it decodes, or a TwoSigns sign). Files already taken on
 * that sign alone are listed once, with Restore; none is put back.
 *
 * The first half runs anywhere on strings in memory. The second half writes
 * an eval fixture, so it runs in docker only. INERT: nothing is executed.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
// SG_209_ENGINE_ONLY=1: only the end-to-end half, so the same file can be run
// against an older engine (v4.42.3) to show cases 1 and 3 fail there by behaviour.
$engineOnly = getenv('SG_209_ENGINE_ONLY') === '1';
if (!$engineOnly) { require_once $ctx['repo'] . '/backend/lib/EncodedData.php'; }
require_once $ctx['repo'] . '/backend/lib/WeakPatterns.php';
$repo = $ctx['repo'];

// ── The shapes, in memory ───────────────────────────────────────────────────
$forms = [];
for ($i = 0; $i < 900; $i++) {
    $forms[] = ['id' => "field_$i", 'type' => $i % 3 ? 'text' : 'email', 'label' => "Field number $i", 'required' => $i % 2 === 0,
                'placeholder' => str_repeat('Your answer here. ', 4)];
}
$json = json_encode(['forms' => [['name' => 'contact', 'fields' => $forms]]]);
$b64 = base64_encode($json);
t_ok(strlen($b64) > 150000, 'the blob is the size of the real one (about 180 KB), so the bounds are exercised: ' . strlen($b64));
$handler = "<?php\n// A site builder's contact form handler (synthetic).\n"
         . "function sb_forms() { return json_decode(base64_decode(\$GLOBALS['SB_FORMS']), true); }\n"
         . "\$GLOBALS['SB_FORMS'] = '" . $b64 . "';\n"
         . "function sb_field_valid(array \$f, string \$v): bool { return !\$f['required'] || trim(\$v) !== ''; }\n"
         . "function sb_send(string \$to, array \$post): bool {\n  \$body = '';\n"
         . "  foreach (sb_forms()['forms'][0]['fields'] as \$f) { \$body .= \$f['label'] . ': ' . strip_tags((string) (\$post[\$f['id']] ?? '')) . \"\\n\"; }\n"
         . "  return mail(\$to, 'Contact form', \$body);\n}\n"
         . "if (\$_SERVER['REQUEST_METHOD'] === 'POST') { header('Content-Type: application/json'); echo json_encode(['ok' => sb_send('owner@example.test', \$_POST)]); }\n";
$ev = 'ev' . 'al';
$runsIt = str_replace("function sb_field_valid", "\$sb_code = base64_decode(\$GLOBALS['SB_FORMS']); $ev(\$sb_code);\nfunction sb_field_valid", $handler);
$noise = "<?php\n\$sb_cache = '" . base64_encode(random_bytes(3000)) . "';\nfunction sb_cache() { global \$sb_cache; return strlen(\$sb_cache); }\n";
$hexJson = "<?php\n\$sb_map = '" . bin2hex(json_encode(['a' => str_repeat('x', 200)])) . "';\nfunction sb_map() { global \$sb_map; return json_decode(hex2bin(\$sb_map), true); }\n";

if (!$engineOnly):
t_ok(EncodedData::blob($handler), 'case 1: the builder handler holds JSON data and nothing that runs code: no finding');
t_ok(!EncodedData::blob($runsIt), 'case 2: the same file passing the decoded value to eval is no data blob');
t_ok(EncodedData::runs($runsIt), 'case 2: and running what it decodes is the second sign that moves it');
t_ok(!EncodedData::runs($handler), 'case 1: the handler does not run what it decodes, so it has no second sign');
t_ok(!EncodedData::blob($noise), 'case 3: base64 of non-JSON bytes is not called data: reported');
t_ok(!EncodedData::runs($noise) && !EncodedData::sink($noise), 'case 3: and nothing runs it, so it is reported, never moved');
t_ok(EncodedData::blob($hexJson), 'a hex run of JSON is data as well');
t_ok(!EncodedData::blob(str_replace("return strlen", "return \$sb_cache(", $noise)), 'a variable function keeps the finding');
t_ok(!EncodedData::blob("<?php\n\$a = '" . base64_encode('{"a":1') . str_repeat('A', 600) . "';\n"), 'JSON that does not parse is not data');
$many = "<?php\n" . str_repeat("\$x[] = '" . base64_encode(json_encode(['p' => str_repeat('q', 400)])) . "';\n", EncodedData::RUNS_MAX + 1);
t_ok(!EncodedData::blob($many), 'more runs than the cap is not called data: bounded, and unknown is reported');

foreach (['SG.RT.long_b64', 'SG.RT.hex_str', 'SG.PHP.long_base64', 'SG.PHP.hex_string_long', 'SG.RT.long_b64.recurring', 'SG.Learned.exact.SG.RT.long_b64'] as $n) {
    t_eq(true, EncodedData::rule($n) !== null, "the four encoded-only rules are recognised in every form: $n");
}
t_eq(null, EncodedData::rule('SG.PHP.eval_base64'), 'eval of base64 is not an encoded-only rule: it acts as before');
t_eq(null, EncodedData::rule('SG.PHP.char_code_obf'), 'char_code_obf stays out of SERV-209: only the four the ticket names');

// ── The monitor agrees, on the same bytes, through stdin ────────────────────
// t_python(), not a guessed path: a git worktree has no python/ folder, and
// proc_open of a missing interpreter crashed this test with fwrite(null).
$py = getenv('SG_PYTHON') ?: t_python();
if ($py === null) { t_ok(false, 'a Python 3 to run the monitor with: none found, so the monitor side is NOT checked'); exit(1); }
$drive = 'import importlib.util,sys,os,tempfile,json' . "\n"
       . 'os.environ["SG_ROOT"]=tempfile.mkdtemp()' . "\n"
       . 's=importlib.util.spec_from_file_location("m",sys.argv[1]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)' . "\n"
       . 'out=[]' . "\n"
       . 'for b in json.loads(sys.stdin.read()):' . "\n"
       . '    d=bytes.fromhex(b);out.append([m.encoded_blob(d), m.encoded_rule("SG.RT.long_b64") is not None, m.encoded_rule("SG.RT.eval_base64")])' . "\n"
       . 'print(json.dumps(out))' . "\n";
$f = $ctx['sandbox'] . '/drive209.py';
file_put_contents($f, $drive);
$io = proc_open([$py, $f, $repo . '/backend/daemon/monitor.py'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pp);
fwrite($pp[0], json_encode(array_map('bin2hex', [$handler, $runsIt, $noise, $hexJson, $many])));
fclose($pp[0]);
$o = (string) stream_get_contents($pp[1]);
$err = (string) stream_get_contents($pp[2]);
proc_close($io);
$got = json_decode(trim($o), true);
t_eq([[true, true, null], [false, true, null], [false, true, null], [true, true, null], [false, true, null]], $got,
     'the monitor calls the same files data, and the same ones not, as the scan: ' . substr($err, -300));

t_contains(t_fn_body((string) file_get_contents($repo . '/backend/lib/WeakPatterns.php'), 'encodedAlone', 'php'), 'EncodedData::rule($threatName) === null || self::secondSign($path)',
           'the policy leaves an encoded-only finding in place unless a second sign holds');
t_contains((string) file_get_contents($repo . '/backend/lib/Scanner.php'), 'WeakPatterns::encodedAlone($filePath, $threatName)',
           'and the policy asks it, after wordpress.org\'s lists, so a plugin\'s own file is still withdrawn rather than only reported');

endif;

if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (the rest runs in docker: it writes an eval fixture and runs both engines with quarantine on)\n";
    return;
}

// ── Both engines, quarantine on, on disk ────────────────────────────────────
$SET = ['auto_quarantine' => '1', 'auto_prevent' => '1', 'policy_high_action' => 'quarantine', 'policy_medium_action' => 'quarantine'];
$plant = function (string $home) use ($handler, $runsIt, $noise): array {
    $p = [];
    foreach (['builder' => $handler, 'runs' => $runsIt, 'noise' => $noise, 'disguised' => $noise] as $k => $c) {
        $d = "$home/u$k/public_html";
        @mkdir($d, 0755, true);
        file_put_contents($p[$k] = $d . ($k === 'disguised' ? '/wp-zq-cache.php' : '/api.php'), $c);
    }
    return $p;
};
foreach ($SET as $k => $v) { Database::setSetting($k, $v); }
$home = $ctx['sandbox'] . '/home';
$paths = $plant($home);
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home]);
$sc = new Scanner();
$sc->runPatternScan($home, $job);
$rows = function (string $p): array { return Database::fetchAll("SELECT threat_name, status, severity FROM threats WHERE file_path=? ORDER BY id", [$p]); };
t_eq([], $rows($paths['builder']), 'scan, case 1: the builder handler has no finding at all');
t_ok(is_file($paths['builder']), 'scan, case 1: and stays where it is');
// Case 2 as the ticket states it ("quarantined") is not what this asserts: eval
// of a decoded value is eval_decoded_payload, a TwoSigns rule, and one sign is
// reported there by design (SERV-83, SERV-86). Raised in the hand-off.
t_eq('SG.WP.eval_decoded_payload', $rows($paths['runs'])[0]['threat_name'] ?? null, 'scan, case 2: running what it decodes is a finding of its own, never dropped as data');
t_ok(!is_file($paths['disguised']), 'scan: an encoded string plus a second sign (a WordPress-like name) moves the file: ' . json_encode($rows($paths['disguised'])));
$r = $rows($paths['noise']);
t_ok(is_file($paths['noise']) && $r && $r[0]['status'] === 'active' && $r[0]['severity'] === 'medium',
     'scan, case 3: a non-JSON blob nothing runs is reported (medium) and left: ' . json_encode($r));

$root = $ctx['sandbox'] . '/mon';
@mkdir($root . '/database', 0700, true);
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg("$root/backend"));
copy("$repo/VERSION", "$root/VERSION");
$mp = $plant($root . '/home');
file_put_contents("$root/in.json", json_encode(['paths' => array_values($mp), 'set' => $SET, 'q' => "$root/quarantine"]));
file_put_contents("$root/drive.py", 'import importlib.util, json, sys, os
root = sys.argv[1]
s = importlib.util.spec_from_file_location("m", root + "/backend/daemon/monitor.py")
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
j = json.load(open(root + "/in.json"))
c = m.db_connect()
for k, v in j["set"].items():
    m.db_set(c, k, v)
m.db_set(c, "quarantine_dir", j["q"])
for p in j["paths"]:
    m.handle(c, p)
m.prevent_flush(c)
out = {}
for p in j["paths"]:
    r = c.execute("SELECT threat_name, status, severity FROM threats WHERE file_path=? ORDER BY id LIMIT 1", (p,)).fetchone()
    out[p] = [list(r) if r else None, os.path.exists(p)]
print(json.dumps(out))
');
putenv("SG_ROOT=$root");
exec('php ' . escapeshellarg("$root/backend/cli/serverscrub.php") . ' status >/dev/null 2>&1');
exec('SG_ROOT=' . escapeshellarg($root) . ' python3 ' . escapeshellarg("$root/drive.py") . ' ' . escapeshellarg($root) . ' 2>&1', $mo);
putenv('SG_ROOT=' . $ctx['sandbox']);
$m = json_decode((string) end($mo), true) ?: [];
t_eq([null, true], $m[$mp['builder']] ?? 'no answer', 'monitor, case 1: no finding, file in place: ' . substr(implode("\n", $mo), -400));
t_eq('SG.WP.eval_decoded_payload', $m[$mp['runs']][0][0] ?? null, 'monitor, case 2: running what it decodes is a finding of its own, never dropped as data');
t_eq(false, $m[$mp['disguised']][1] ?? null, 'monitor: an encoded string plus a second sign (a WordPress-like name) moves the file: ' . json_encode($m[$mp['disguised']] ?? null));
t_ok(($m[$mp['noise']][1] ?? false) === true && ($m[$mp['noise']][0][1] ?? '') === 'active',
     'monitor, case 3: a non-JSON blob is reported and left: ' . json_encode($m[$mp['noise']] ?? null));

// ── Acceptance 5: what was taken on that sign alone is listed, not restored ──
$vault = $ctx['sandbox'] . '/vault209';
@mkdir($vault, 0700, true);
$ids = [];
foreach (['builder' => $handler, 'runs' => $runsIt] as $k => $c) {
    file_put_contents("$vault/$k", $c);
    $ids[$k] = (int) Database::insert('threats', ['file_path' => "/home/x$k/public_html/api.php", 'threat_name' => 'SG.RT.long_b64', 'threat_type' => 'webshell',
        'severity' => 'medium', 'status' => 'quarantined', 'quarantine_path' => "$vault/$k", 'detected_at' => time()]);
}
$db = Database::get();
$db->exec("DELETE FROM settings WHERE key IN ('encoded_taken_4424','encoded_taken_ids')");
$once = new ReflectionMethod('Database', 'migrate');
$once->setAccessible(true);
try { $once->invoke(null, $db); } catch (\Throwable $e) { t_ok(false, 'the migration ran: ' . $e->getMessage()); }
$listed = json_decode((string) Database::setting('encoded_taken_ids', '[]'), true);
t_ok(in_array($ids['builder'], $listed, true), 'after the update the builder handler is listed as "may be genuine; check before restoring", with Restore');
t_ok(!in_array($ids['runs'], $listed, true), 'one that runs what it decodes is not listed');
t_ok(is_file("$vault/builder") && Database::fetchOne('SELECT status FROM threats WHERE id=?', [$ids['builder']])['status'] === 'quarantined',
     'and nothing is restored automatically: the copy is still in quarantine');
// The label promises no more than the check knows: no code runner was seen, nothing more.
$lt = t_fn_body((string) file_get_contents($repo . '/frontend/js/app.js'), 'loadTwinTaken');
t_contains($lt, 'They may be genuine; check before restoring.', 'the Settings list says "may be genuine; check before restoring"');
t_ok(strpos($lt, 'probably genuine') === false, 'and does not call them probably genuine');
