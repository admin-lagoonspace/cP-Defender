<?php
/**
 * Wordfence's own data file became "critical, returning malware" (SERV-85).
 *
 * In 40 seconds the monitor quarantined wp-content/wflogs/config-transient.php
 * three times: for 500 base64 characters, then as critical because Wordfence
 * had written it again, then by the fingerprint it had just learned from it.
 * The file starts with exit and __halt_compiler(): nothing in it can run.
 *
 * Both halves matter. Data that cannot run is not judged as code; and what
 * merely LOOKS like such a file, a shell written back, and a script that runs
 * the data, are still found. INERT: payloads are never executed and "~" splits
 * the names.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';
require_once $ctx['repo'] . '/backend/lib/WeakPatterns.php';
require_once $ctx['repo'] . '/backend/lib/Scanner.php';

// ── 1. What counts as a hard stop ───────────────────────────────────────────
$b64  = substr(str_repeat('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo', 40), 0, 1200);
$data = "\n\$x = '$b64'; " . bin2hex(str_repeat('wordfence', 30)) . "\n\$_GET['a'](\$_POST['b']); ev" . "al(base64_" . "decode('x'));\n";
$w = '<?php exit(\'Access denied\'); __halt_compiler(); ?>';
$stops = [
    'Wordfence\'s own line' => $w, 'die without a bracket' => "<?php\ndie; __halt_compiler();", 'exit with a number' => '<?php exit(0);__halt_compiler();',
    'a comment between' => "<?php /* Wordfence * data */ // x\nexit(\"no\"); # y\n __HALT_COMPILER();",
];
$not = [
    'code before it' => "<?php \$a = 1; exit; __halt_compiler();", 'text before the tag' => " <?php exit; __halt_compiler();",
    'a conditional exit' => "<?php if (!\$_GET) exit; __halt_compiler();", 'a function call inside exit' => "<?php exit(phpversion()); __halt_compiler();",
    'a variable in its string' => "<?php exit(\"\$a\"); __halt_compiler();", 'the stop only in a comment' => "<?php /* exit; __halt_compiler(); */",
    'the stop only in a string' => "<?php \$s = 'exit; __halt_compiler();';", 'exit only in a comment' => "<?php // exit;\n__halt_compiler_x();",
    'a comment closed by ?>' => "<?php // ?> <?php echo 1; exit; __halt_compiler();", 'no halt' => "<?php exit('Access denied'); ?>",
    'the stop past 4 KB' => '<?php /*' . str_repeat('x', 4100) . '*/ exit; __halt_compiler();',
];
foreach ($stops as $k => $s) { $c = WeakPatterns::code($s . $data); t_ok(strpos($c, $s) === 0 && trim(substr($c, strlen($s))) === '', "$k: nothing after it is judged"); }
foreach ($not as $k => $s) { t_eq($s . $data, WeakPatterns::code($s . $data), "$k: the whole file is judged"); }
$t = microtime(true);
WeakPatterns::code('<?php ' . str_repeat('/**/', 1000) . 'x __halt_compiler');
t_ok(microtime(true) - $t < 0.5, 'a head made to be slow is not');

$R = '/home/a/public_html/'; $L = $R . 'wp-content/wflogs/';
$C = []; $NO = [null, null]; $HID = ['hidden_code_in_data', 'medium'];
foreach ($stops as $k => $s) { $C[] = ["data behind: $k", $L . 'config.php', $s . $data, null, null]; }
$shell = "\n" . str_replace('~', '', 'if (hash_equals("0123456789abcdef0123456789abcdef", md5($_GET["k"]))) { move_up~loaded_file($_FILES["f"]["tmp_name"], $_POST["n"]); echo "<input type=\'file\' name=\'f\'>"; }');
$php = '<?php ev' . 'al($_POST["x"]); /* ' . str_repeat('inert ', 20) . '*/';
$C[] = ['PHP encoded in the data of a file in uploads', $R . 'wp-content/uploads/d.php', $w . "\n" . base64_encode($php), $HID[0], $HID[1]];
$C[] = ['the same as hex, in lines', $R . 'wp-content/uploads/e.php', $w . "\n" . chunk_split(bin2hex($php), 76, "\n"), $HID[0], $HID[1]];
$C[] = ['an attack request Wordfence logged', $L . 'attack-data.php', $w . "\n" . base64_encode($php), null, null];
$C[] = ['ordinary encoded data in uploads', $R . 'wp-content/uploads/f.php', $w . "\n" . base64_encode(str_repeat('{"a":1,"b":[2,3]}', 60)), null, null];
t_engines($ctx, $C);

// ── 2. Scan and monitor, through every pattern ──────────────────────────────
$sb = str_replace('\\', '/', $ctx['sandbox']);
$home = "$sb/home/acct/public_html/wp-content";
foreach (['wflogs', 'uploads', 'gallery', 'plugins/zz'] as $d) { @mkdir("$home/$d", 0777, true); }
$load = function (string $f) { return "<?php\n\$d = file_get_contents(dirname(__DIR__) . '/$f');\n\$d = substr(\$d, strpos(\$d, '?>') + 3);\n\$c = base64_" . "decode(\$d);\nev" . "al(\$c);\n"; };
// path => [content, monitor rule, scanner rule, stays?]
$F = [
    'wflogs/config-transient.php' => [$w . $data, null, null, true],
    'uploads/data.php'            => [$w . $data, null, null, true],
    'wflogs/rules.php'            => ["<?php\nif (!defined('WFWAF_VERSION')) { die; }\n\$this->x = '$b64';\n", 'SG.RT.long_b64', 'SG.PHP.long_base64', true],
    'uploads/weak.php'            => ["<?php\n\$x = '$b64';\n", 'SG.RT.long_b64', 'SG.PHP.long_base64', false],
    // Changed on purpose, SERV-86 (18 Dec 2026): eval_decoded_payload now acts
    // with two signs (B: decoded code run; G: nothing else in the file), so the
    // scan names it by that rule, with its signs; it was SG.PHP.eval_base64.
    'gallery/both.php'            => ["<?php\n\$x = '$b64';\n@ev" . "al(base64_" . "decode(\$x));\n", 'SG.RT.eval_base64', 'SG.WP.eval_decoded_payload', false],
    'plugins/zz/load1.php'        => [$load('wflogs/attack-data.php'), 'SG.WP.eval_decoded_payload', 'SG.WP.eval_decoded_payload', true],
    'plugins/zz/load2.php'        => [$load('uploads/d.php'), 'SG.WP.eval_decoded_payload', 'SG.WP.eval_decoded_payload', true],
    'plugins/zz/module.php'       => ["<?php\n\$x = '$b64'; \$y = gzinflate(base64_" . "decode(\$x)); ev" . "al(\$y);\n", 'SG.WP.eval_decoded_payload', 'SG.WP.eval_decoded_payload', true],
];
foreach (['code before it', 'a conditional exit', 'a function call inside exit', 'the stop only in a comment', 'the stop only in a string'] as $i => $k) {
    foreach (['wflogs', 'gallery'] as $d) { $F["$d/n$i.php"] = [$not[$k] . "\n\$_GET['a'](\$_POST['b']);\n", 'SG.RT.c99_shell', 'SG.PHP.c99_shell', false]; }
}
foreach ($F as $n => [$c]) { file_put_contents("$home/$n", $c); }
$m = t_monitor($ctx, array_map(function ($n) use ($home) { return ["$home/$n", '']; }, array_keys($F)), true);
$i = 0;
foreach ($F as $n => [$c, $want]) { t_eq($want, $m[$i++][0] ?? null, "the monitor on $n"); }
foreach (['low', 'medium', 'high', 'critical'] as $s) { Database::setSetting("policy_{$s}_action", 'quarantine'); }
Database::setSetting('auto_quarantine', '1');
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $home]);
$sc = new Scanner();
$sc->runPatternScan("$sb/home", $job);
foreach ($F as $n => [$c, , $want, $stays]) {
    $r = Database::fetchAll('SELECT threat_name FROM threats WHERE file_path=? ORDER BY id', ["$home/$n"]);
    t_eq($want, $r ? end($r)['threat_name'] : null, "the scan on $n");
    t_eq($stays, is_file("$home/$n"), "$n " . ($stays ? 'stays where it is' : 'is quarantined'));
}

// ── 3. A weak finding never grows ───────────────────────────────────────────
$names = ['SG.RT.long_b64', 'SG.RT.hex_str.recurring', 'SG.PHP.long_base64', 'SG.Learned.exact.SG.RT.long_b64.recurring.recurring', 'SG.Learned.variant.SG.RT.hex_str'];
foreach ($names as $n) { t_ok(WeakPatterns::is($n), "$n is weak"); }
foreach (['SG.RT.c99_shell', 'SG.Learned.exact.SG.RT.eval_base64.recurring', 'SG.WP.long_b64', 'operator:x', 'SG.Learned.exact.operator_SG.RT.long_b64'] as $n) { t_ok(!WeakPatterns::is($n), "$n is not"); }
foreach ((array) json_decode((string) file_get_contents($ctx['repo'] . '/backend/data/weak-patterns.json'), true)['names'] as $n) {
    t_ok(isset(Signatures::BUILTIN[$n]) || strpos((string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py'), "('$n',") !== false, "the listed pattern $n exists");
}
$p = "$home/uploads/again.php";
$gone = 0;
for ($i = 0; $i < 5; $i++) {
    file_put_contents($p, "<?php\n\$x$i = '$b64';\n");
    $id = (int) Database::insert('threats', ['file_path' => $p, 'threat_name' => 'SG.RT.long_b64', 'severity' => 'medium', 'status' => 'active', 'hash' => hash_file('sha256', $p), 'detected_at' => time()]);
    $sc->applyThreatPolicy($p, $id, 'critical', 'SG.RT.long_b64');
    clearstatcache();
    $gone += is_file($p) ? 0 : 1;
}
t_eq(2, $gone, 'a file that is only encoded is quarantined twice in a day, then left');
t_eq(1, (int) Database::fetchOne("SELECT COUNT(*) c FROM security_events WHERE type='weak_file_returns' AND target=?", [$p])['c'], 'and the administrator is told once');
t_ok(!is_file(LearnedSignatures::file()) || strpos((string) file_get_contents(LearnedSignatures::file()), 'long_b64') === false, 'nothing was learned from it');

// ── 4. Clean-up on update ───────────────────────────────────────────────────
$row = function (string $from, string $kind, string $v, string $why = '') { return ['kind' => $kind, 'value' => $v, 'from' => $from, 'example' => '/x', 'why' => $why, 'source_sha256' => hash('sha256', $v), 'source_shape' => '', 'learned_at' => '2026-12-01']; };
$weakFile = "<?php // only encoded\n\$y = '$b64';\n";
$rows = [$row('SG.RT.long_b64.recurring', 'exact', hash('sha256', $weakFile)), $row('SG.RT.long_b64', 'variant', str_repeat('b', 64)),
         $row('SG.Learned.exact.SG.RT.hex_str.recurring.recurring', 'ioc', 'x.invalid'), $row('SG.PHP.long_base64', 'exact', str_repeat('c', 64)),
         $row('SG.RT.c99_shell.recurring', 'exact', str_repeat('d', 64)), $row('operator:mine', 'exact', str_repeat('e', 64), 'taught by an operator'),
         $row('SG.RT.long_b64.recurring', 'exact', str_repeat('f', 64), 'taught by an operator'), ['kind' => 'forgotten', 'source_sha256' => str_repeat('a', 64)]];
$f = LearnedSignatures::file();
file_put_contents($f, '[{"kind":"exact","va');
$r = WeakPatterns::withdraw();
t_ok($r['error'] !== '' && file_get_contents($f) === '[{"kind":"exact","va', 'a damaged file is left exactly as it was');
file_put_contents($f, json_encode($rows)); touch($f, time() + 5); clearstatcache();
t_eq(null, LearnedSignatures::match($weakFile), 'a fingerprint from a weak finding matches nothing, even before it is removed');
t_eq([null, null], t_monitor($ctx, [["$sb/w1.php", $weakFile]])[0] ?? 0, 'nor do the monitor\'s rules on their own');
$qid = (int) Database::insert('threats', ['file_path' => "$home/wflogs/old.php", 'threat_name' => 'SG.Learned.exact.SG.RT.long_b64.recurring.recurring', 'severity' => 'critical', 'status' => 'quarantined', 'detected_at' => time()]);
$r = WeakPatterns::withdraw();
t_eq([false, 4, ''], [$r['done'], $r['forgotten'], $r['error']], 'the next update tries again and removes the four weak rows');
t_ok(in_array("$home/wflogs/old.php", $r['listed'], true), 'the file taken that way is listed');
t_contains((string) Database::fetchOne('SELECT detail FROM threats WHERE id=?', [$qid])['detail'], 'Probably not malware', 'with the reason');
$left = array_column(json_decode((string) file_get_contents($f), true), 'value');
t_eq([str_repeat('d', 64), str_repeat('e', 64), str_repeat('f', 64)], $left, 'strong, operator-taught and the operator\'s own weak one stay');
$was = file_get_contents($f);
t_ok(WeakPatterns::withdraw()['done'] && file_get_contents($f) === $was, 'a second run changes nothing');
$inst = (string) file_get_contents($ctx['repo'] . '/install.sh');
t_ok(strpos($inst, 'learned withdraw-weak') < strpos($inst, 'contain-active"') || strpos($inst, 'learned withdraw-weak') < strrpos($inst, 'contain-active'), 'it runs in the new version\'s install step, before contain-active');
