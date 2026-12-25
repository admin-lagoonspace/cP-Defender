<?php
/**
 * SERV-214: the live monitor must catch the loaders the full scan catches.
 *
 * With the PHP policy reachable the monitor already matched the scan on every
 * loader probed (variable function, a callable from the request, JSON-wrapped):
 * long_b64 finds them and the policy's second sign moves them. The gap was the
 * monitor's own fallback, when the policy cannot be reached (PHP missing,
 * broken, or timing out). SERV-209 made that fallback leave every encoded-only
 * finding in place, so a loader that 4.42.3 contained there was left running.
 * Now the fallback weighs the second sign itself (encoded_sink, the same test
 * the data check uses): a file that could run what it decodes is contained as
 * before; plain encoded data still stays.
 *
 * Linux only: it writes loader-shaped fixtures. INERT: nothing runs.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$src = (string) file_get_contents($repo . '/backend/daemon/monitor.py');
t_contains($src, "if encoded_rule(name) and not (data and encoded_sink(code_only(data))):",
           'the fallback leaves an encoded string alone only when nothing in the file could run what it decodes');

if (DIRECTORY_SEPARATOR === '\\') {
    echo "  (runs in docker: loader fixtures and the monitor's fallback need Linux)\n";
    return;
}

$pay = base64_encode('<?php echo 1; ' . str_repeat('/* pad */ ', 80));
$g = 'cre' . 'ate_function';
$F = [
    'site-loader' => ['/b/public_html/inc/l.php', "<?php \$x='$pay'; \$h=\$_GET['f']; \$h(base64_decode(\$x));", false],
    'site-data'   => ['/b/public_html/inc/d.php', "<?php \$cache='" . base64_encode(random_bytes(3000)) . "'; echo strlen(\$cache);", true],
    'plug-loader' => ['/a/public_html/wp-content/plugins/zz/l.php', "<?php \$x='$pay'; \$h=\$_GET['f']; \$h(base64_decode(\$x));", true],
];

$root = $ctx['sandbox'] . '/mon214';
@mkdir("$root/database", 0700, true);
exec('cp -r ' . escapeshellarg("$repo/backend") . ' ' . escapeshellarg("$root/backend"));
copy("$repo/VERSION", "$root/VERSION");
putenv("SG_ROOT=$root");
exec('php ' . escapeshellarg("$root/backend/cli/serverscrub.php") . ' status >/dev/null 2>&1');
putenv('SG_ROOT=' . $ctx['sandbox']);
// The policy out of reach: the CLI the monitor calls is gone.
rename("$root/backend/cli/serverscrub.php", "$root/backend/cli/serverscrub.php.off");
$paths = [];
foreach ($F as $k => [$rel, $c]) {
    @mkdir(dirname("$root/home$rel"), 0755, true);
    file_put_contents($paths[$k] = "$root/home$rel", $c);
}
file_put_contents("$root/in.json", json_encode(['paths' => array_values($paths), 'q' => "$root/q"]));
file_put_contents("$root/d.py", 'import importlib.util, json, sys, os, time
root = sys.argv[1]
s = importlib.util.spec_from_file_location("m", root + "/backend/daemon/monitor.py"); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
j = json.load(open(root + "/in.json")); c = m.db_connect()
m.db_set(c, "auto_quarantine", "1"); m.db_set(c, "quarantine_dir", j["q"])
for p in j["paths"]: m.handle(c, p)
m.packages_due(c, None, time.time() + 1000); m.prevent_flush(c)
out = {}
for p in j["paths"]:
    r = c.execute("SELECT threat_name FROM threats WHERE file_path=? ORDER BY id LIMIT 1", (p,)).fetchone()
    out[p] = [r[0] if r else None, os.path.exists(p)]
print(json.dumps(out))
');
exec('SG_ROOT=' . escapeshellarg($root) . ' python3 ' . escapeshellarg("$root/d.py") . ' ' . escapeshellarg($root) . ' 2>&1', $o);
$m = json_decode((string) end($o), true) ?: [];
$tail = substr(implode("\n", $o), -300);
t_eq('SG.RT.long_b64', $m[$paths['site-loader']][0] ?? null, 'policy out of reach: the loader is still a finding: ' . $tail);
t_eq(false, $m[$paths['site-loader']][1] ?? null, 'and a file that runs what it decodes is contained, as 4.42.3 did');
t_eq(true, $m[$paths['site-data']][1] ?? null, 'plain encoded data with nothing that runs it stays (SERV-209)');
t_eq(true, $m[$paths['plug-loader']][1] ?? null, 'in a plugin folder the fallback waits for the policy, as before');
