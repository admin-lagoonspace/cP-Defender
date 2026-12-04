<?php
// Shakaal probe: shipped seed vs a clean corpus; tombstones across a seed replacement. Usage: php probe_seed.php <corpus>
$ctx = require __DIR__ . '/../bootstrap.php';
$repo = dirname(__DIR__, 2);
define('SG_LEARNED_FILE', $ctx['sandbox'] . '/seedprobe/learned.json');
define('SG_LEARNED_SEED', $ctx['sandbox'] . '/seedprobe/seed.json');
@mkdir(dirname(SG_LEARNED_FILE), 0777, true);
copy("$repo/backend/data/learned-seed.json", SG_LEARNED_SEED);
require_once "$repo/backend/lib/LearnedSignatures.php";
$active = count(LearnedSignatures::all());
echo "seed rows active=$active\n";
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($argv[1], FilesystemIterator::SKIP_DOTS));
$n = 0; $hits = [];
foreach ($it as $f) {
  if (!$f->isFile() || $f->getSize() > 2*1024*1024 || strpos($f->getPathname(), '/static-site/') !== false) continue;
  $n++; if ($m = LearnedSignatures::match(file_get_contents($f->getPathname()))) $hits[] = $m['name'] . '  ' . $f->getPathname();
}
echo "corpus files=$n seed_matches_on_clean=" . count($hits) . "\n"; foreach (array_slice($hits, 0, 10) as $h) echo "  HIT $h\n";
// Tombstones: forget one shipped source and one shipped ioc, then replace the seed as an update would.
$rows = json_decode(file_get_contents(SG_LEARNED_SEED), true);
$src = null; foreach ($rows as $r) if ($r['kind'] === 'variant') { $src = $r['source_sha256']; break; }
$f1 = LearnedSignatures::forget($src);
$f2 = LearnedSignatures::forgetMatching("<?php \$u='https://www-data.sbs/x';");
$after = count(LearnedSignatures::all());
echo "forget(source)=$f1 forgetMatching(ioc)=$f2 active $active -> $after\n";
sleep(1); copy("$repo/backend/data/learned-seed.json", SG_LEARNED_SEED); touch(SG_LEARNED_SEED, time() + 5);
$re = LearnedSignatures::all(); $back = 0;
foreach ($re as $r) if (($r['source_sha256'] ?? '') === $src || ($r['value'] ?? '') === 'www-data.sbs') $back++;
echo "after seed replaced: active=" . count($re) . " forgotten rows back=$back\n";
echo "ioc still matches after forget: " . (LearnedSignatures::match("<?php \$u='https://www-data.sbs/x';") ? 'YES' : 'no') . "\n";
// The monitor must agree.
$py = sprintf("import importlib.util,os;os.environ['SG_LEARNED_FILE']=%s;os.environ['SG_LEARNED_SEED']=%s;s=importlib.util.spec_from_file_location('m','%s/backend/daemon/monitor.py');m=importlib.util.module_from_spec(s);s.loader.exec_module(m);m.LEARNED_FILE=%s;m.LEARNED_SEED=%s;m._load_learned();L=m._learned;print('monitor active=%%d src_back=%%d ioc_match=%%s'%%(len(L['exact'])+len(L['variant'])+len(L['ioc']),sum(1 for k in ('exact','variant','ioc') for r in L[k].values() if r.get('source_sha256')==%s),m.learned_match(b\"<?php \$u='https://www-data.sbs/x';\")))",
  var_export(SG_LEARNED_FILE, true), var_export(SG_LEARNED_SEED, true), $repo, var_export(SG_LEARNED_FILE, true), var_export(SG_LEARNED_SEED, true), var_export($src, true));
passthru('python3 -c ' . escapeshellarg($py));
