<?php
/**
 * The 181 fingerprints of December 12 and 13 reach every server, not only new ones
 * (SERV-70).
 *
 * 189 files confirmed as malware on a live server came to 98 distinct sha256
 * values; 14 copies of one family and 2 cloaking pages were confirmed later from
 * quarantine and trash folders, and 67 more the next day. They ship in backend/data/learned-seed.json, beside the 1,023 that
 * were there. A server that has been running for months also has its own
 * database/learned-signatures.json, and the monitor has the previous list in
 * memory; an update that only helped a fresh install would have missed the
 * server they came from.
 *
 * The 114 were screened before shipping: none is a file of WordPress 6.0 to 7.2 (172
 * releases, 18,043 distinct files) or of the plugin gate's corpus.
 *
 * No sample is on the machine this was written on, so what can be shown is
 * that all 181 are loaded by both engines, and that a file whose hash is added
 * the same way is found and removed.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$NEW  = ['incident-2026-12-12' => 112, 'incident-2026-12-13' => 27, 'cache-dropin-2026-12-13' => 40, 'sql-admin-creator-2026-12' => 1, 'packed-shell-2026-12' => 1];
$all  = 'bfa04f73e934d0652ced293b75d518992309b5a25624ae389b61637edc5f8910';
$ship = $ctx['repo'] . '/backend/data/learned-seed.json';
$seed = json_decode((string) file_get_contents($ship), true);
$mine = []; $by = []; $bad = 0; $old = [];
foreach ($seed as $r) {
    if (!isset($NEW[$r['from']])) { $old[] = $r; continue; }
    $mine[] = $r['value'];
    $by[$r['from']] = ($by[$r['from']] ?? 0) + 1;
    if ($r['kind'] !== 'exact' || !preg_match('/^[0-9a-f]{64}$/', $r['value']) || $r['value'] === hash('sha256', '')
        || $r['source_sha256'] !== $r['value'] || preg_match('#/|\\\\|\.php|\.com|public_html#i', $r['example'])) { $bad++; }
}
ksort($by); ksort($NEW); sort($mine);
t_eq($NEW, $by, '181 fingerprints ship: 179 from the incident, and the two whose files are described');
t_eq($all, hash('sha256', implode("\n", $mine)), 'and they are the 181 that were confirmed, none lost, changed or doubled');
t_eq(0, $bad, 'each is a hash and nothing else: no name, path or domain');
foreach (array_keys($NEW) as $from) {
    t_ok(Prevent::isIndicator("SG.Learned.exact.$from"), "$from is acted on, not only reported, when auto_prevent is on");
}

// A server that was installed long ago: the old list is loaded, and it has
// fingerprints of its own.
$d = $ctx['sandbox'] . '/l';
@mkdir($d, 0777, true);
define('SG_LEARNED_SEED', "$d/seed.json");
define('SG_LEARNED_FILE', "$d/learned.json");
$BODY = t_inert_payload('SERV-70 stand-in for a confirmed file');
$row  = ['kind' => 'exact', 'value' => hash('sha256', $BODY), 'from' => 'incident-2026-12-12',
         'source_sha256' => hash('sha256', $BODY), 'learned_at' => '2026-12-12'];
$had  = ['kind' => 'exact', 'value' => str_repeat('ab', 32), 'from' => 'SG.WP.alfa_web_shell', 'source_sha256' => str_repeat('ab', 32)];
file_put_contents(SG_LEARNED_SEED, json_encode($old));
file_put_contents(SG_LEARNED_FILE, json_encode([$had]));
touch(SG_LEARNED_SEED, time() - 86400);
$index = new ReflectionMethod('LearnedSignatures', 'index');
$index->setAccessible(true);
t_eq(0, count(array_intersect_key($index->invoke(null)['exact'], array_flip($mine))), 'before the update the server knows none of them');
file_put_contents(SG_LEARNED_SEED, json_encode(array_merge($seed, [$row])));      // what the update does
$ix = $index->invoke(null)['exact'];
t_eq(181, count(array_intersect_key($ix, array_flip($mine))), 'after it the scanner has all 181, in the same process');
t_ok(isset($ix[$had['value']]), 'and still has what the server learned itself');
t_eq('SG.Learned.exact.incident-2026-12-12', LearnedSignatures::matchExact($BODY)['name'] ?? null, 'a file is matched by its exact hash');

Database::setSetting('auto_prevent', '1');
$h = $ctx['sandbox'] . '/home/acct/public_html';
@mkdir($h, 0755, true);
file_put_contents("$h/x.php", $BODY);
file_put_contents("$h/y.php", $BODY . ' ');
$job = (int) Database::insert('scan_jobs', ['scan_type' => 'full', 'status' => 'running', 'started_at' => time(), 'scan_path' => $h]);
(new Scanner())->runPatternScan($h, $job);
t_ok(!file_exists("$h/x.php"), 'a scan takes the matching file out of the site');
t_ok(is_file("$h/y.php"), 'and a file one byte different is not touched');

// ── The monitor, which was running when the update came in ──────────────────
$win = DIRECTORY_SEPARATOR === '\\';
$py  = getenv('PYTHON_BIN') ?: ($win ? 'python' : 'python3');
file_put_contents("$h/x.php", $BODY);
file_put_contents("$d/old.json", json_encode($old));
file_put_contents("$d/mine.json", json_encode($mine));
file_put_contents("$d/m.py", <<<'PY'
import importlib.util, json, os, shutil, sys
repo, d, body = sys.argv[1:4]
shutil.copy(d + '/seed.json', d + '/new.json')
shutil.copy(d + '/old.json', d + '/live.json')
os.utime(d + '/live.json', (1, 1))
os.environ.update(SG_ROOT=d, SG_LEARNED_SEED=d + '/live.json', SG_LEARNED_FILE=d + '/learned.json')
s = importlib.util.spec_from_file_location('m', repo + '/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
mine = json.load(open(d + '/mine.json'))
def n():
    m._load_learned()
    return sum(1 for h in mine if h in m._learned['exact'] and m.indicator_rule('SG.Learned.exact.' + m._learned['exact'][h]['from']) == 'exact_hash')
before, hit0 = n(), m.scan(body)
shutil.copy(d + '/new.json', d + '/live.json')
print(json.dumps([before, hit0, n(), m.scan(body), 'ab' * 32 in m._learned['exact']]))
PY
);
$out = (string) @shell_exec(escapeshellarg($py) . ' ' . escapeshellarg("$d/m.py") . ' ' . escapeshellarg($ctx['repo']) . ' '
     . escapeshellarg($d) . ' ' . escapeshellarg("$h/x.php") . ' 2>' . ($win ? 'NUL' : '/dev/null'));
$lines = array_values(array_filter(explode("\n", trim($out))));
$got = $lines ? json_decode(end($lines), true) : null;
if ($got === null && $win) {
    echo "  (no Python here: the monitor's half runs in docker)\n";
} else {
    t_eq([0, null, 181, ['SG.Learned.exact.incident-2026-12-12', 'medium'], true], $got,
         'the running monitor picks up all 181 from the updated file, matches by hash, and keeps its own');
}
