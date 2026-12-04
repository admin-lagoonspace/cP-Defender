<?php
// Shakaal probe: new SEO/oneliner heuristics and HTML inspection on a real corpus. Usage: php probe_seo.php <corpus>
$ctx = require __DIR__ . '/../bootstrap.php';
require_once dirname(__DIR__, 2) . '/backend/lib/Signatures.php';
require_once dirname(__DIR__, 2) . '/backend/lib/LearnedSignatures.php';
$corpus = $argv[1];
$new = ['request_to_exec_oneliner', 'seo_gambling_doorway', 'seo_gambling_stuffed', 'seo_cloaking'];
$pats = Signatures::activePatterns();
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($corpus, FilesystemIterator::SKIP_DOTS));
$n = $html = 0; $heur = []; $flatHtml = []; $t0 = microtime(true); $tHtml = 0;
foreach ($it as $f) {
  $p = $f->getPathname();
  if (strpos($p, '/static-site/') !== false) continue;
  if (!$f->isFile() || !Heuristics::shouldInspect($p, $f->getSize())) continue;
  $n++; $c = file_get_contents($p);
  $h = Heuristics::evaluate($p, $c);
  if ($h && (in_array($h['name'], $new, true) || preg_match('/\.html?$/i', $p))) $heur[] = "$h[name]/$h[severity]  " . substr($p, strlen($corpus));
  if (preg_match('/\.html?$/i', $p)) {
    $html++; $t = microtime(true);
    foreach ($pats as $s => $re) if (@preg_match($re, $c)) { $flatHtml[] = "SG.PHP.$s  " . substr($p, strlen($corpus)); break; }
    $tHtml += microtime(true) - $t;
  }
}
// The new rules evaluated directly, in case a stronger rule won evaluate().
$direct = [];
foreach (Heuristics::rules() as $r) if (in_array($r['name'], $new, true)) $rules[$r['name']] = $r;
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($corpus, FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
  $p = $f->getPathname();
  if (!$f->isFile() || strpos($p, '/static-site/') !== false || !Heuristics::shouldInspect($p, $f->getSize())) continue;
  $c = file_get_contents($p);
  foreach ($rules as $name => $r) if (Heuristics::matches($r, $p, $c)) $direct[] = "$name  " . substr($p, strlen($corpus));
}
printf("inspected=%d html=%d  %.1fs\n", $n, $html, microtime(true) - $t0);
echo "new-rule matches (direct): " . count($direct) . "\n"; foreach (array_slice($direct, 0, 25) as $d) echo "  $d\n";
echo "evaluate() hits on html or new rules: " . count($heur) . "\n"; foreach (array_slice($heur, 0, 15) as $d) echo "  $d\n";
echo "flat PHP patterns on html: " . count($flatHtml) . "\n"; foreach (array_slice($flatHtml, 0, 15) as $d) echo "  $d\n";
// Cost: a static site.
$site = "$corpus/static-site"; $files = glob("$site/*.html");
$t = microtime(true); $bytes = 0;
foreach ($files as $p) { $c = file_get_contents($p); $bytes += strlen($c); Heuristics::evaluate($p, $c); LearnedSignatures::match($c);
  foreach ($pats as $re) if (@preg_match($re, $c)) break; }
printf("static site: %d pages, %.0f MB, %.1fs (heuristics+learned+%d flat patterns)\n", count($files), $bytes/1048576, microtime(true)-$t, count($pats));
