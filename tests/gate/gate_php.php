<?php
/**
 * The scanner half of the plugin gate (SERV-44 R9, SERV-45 R6.2).
 *
 * Runs the scanner's own per-file verdict on every file under the tree given:
 * Heuristics::shouldInspect() to choose, then what runPatternScan() and the
 * ClamAV walk's kitInspect() call -- Heuristics::evaluate() with every rule,
 * report-only included, and the learned store as shipped (the screened
 * incident hashes are a SERV-45 rule). It calls the product's functions and
 * copies no rule. One JSON line per finding; the last line is a summary.
 *
 * Usage: php tests/gate/gate_php.php <tree>
 */
require __DIR__ . '/../bootstrap.php';
require_once dirname(__DIR__, 2) . '/backend/lib/Prevent.php';
require_once dirname(__DIR__, 2) . '/backend/lib/OfficialChecksums.php';

$root = rtrim(str_replace('\\', '/', (string) ($argv[1] ?? '')), '/');
if ($root === '' || !is_dir($root)) { fwrite(STDERR, "usage: gate_php.php <tree>\n"); exit(2); }

$files = 0; $read = 0;
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    if (!$f->isFile() || $f->isLink()) { continue; }
    $files++;
    $p = str_replace('\\', '/', $f->getPathname());
    $size = (int) $f->getSize();
    $disguise = Heuristics::disguiseName($p) && $size > 0;
    if (!$disguise && !Heuristics::shouldInspect($p, $size) && !Heuristics::exactOnlyName($p, $size)) { continue; }
    $c = $disguise ? Heuristics::disguisedPhp($p) : @file_get_contents($p);
    if ($c === null) { continue; }      // named as an image, script or font, and not PHP
    if ($c === false) { continue; }
    $read++;
    Heuristics::resetKitCache();
    $names = []; $acts = [];
    if (Heuristics::exactOnlyName($p, $size)) {
        $l = LearnedSignatures::matchExact($c);
        if ($l) { $names[$l['name']] = $l['severity']; }
    } else {
        $h = Heuristics::evaluate($p, $c);
        if ($h) {
            $names['SG.WP.' . $h['name']] = $h['severity'];
            if (!$h['report_only']) { $acts['SG.WP.' . $h['name']] = true; }
            foreach ($h['also'] as $a) { $names['SG.WP.' . $a] = '?'; }
        }
        $l = Heuristics::kitConfigName($p) !== null ? LearnedSignatures::matchExact($c) : LearnedSignatures::match($c);
        if ($l) { $names[$l['name']] = $l['severity']; }
        // The ClamAV walk's rule set too (kitOnly), in case it differs.
        $k = Heuristics::evaluate($p, $c, true);
        if ($k) {
            $names['SG.WP.' . $k['name']] = $k['severity'];
            if (!$k['report_only']) { $acts['SG.WP.' . $k['name']] = true; }
        }
    }
    foreach (Heuristics::unchecked() as $u) {
        echo json_encode(['engine' => 'scanner', 'path' => substr($p, strlen($root) + 1), 'rule' => 'NOT CHECKED ' . $u, 'severity' => '-',
                          'serv45' => false, 'official' => null], JSON_UNESCAPED_SLASHES) . "\n";
    }
    // Is this wordpress.org's own file for the release? Scanner::runPatternScan()
    // then records fingerprints only, so a heuristic name here is suppressed
    // in the product. plugin_gate.py seeds the
    // cache with the hashes pinned in official-sums.tsv and blocks the network.
    $official = $names ? OfficialChecksums::verify($p, $c) : null;
    foreach ($names as $n => $sev) {
        $short = preg_replace('/^SG\.WP\./', '', $n);
        echo json_encode(['engine' => 'scanner', 'path' => substr($p, strlen($root) + 1), 'rule' => $n, 'severity' => $sev,
                          'serv45' => Prevent::isIndicator($n) || in_array($short, Heuristics::PREVENT_REPORT, true),
                          'acts' => isset($acts[$n]), 'official' => $official],
                         JSON_UNESCAPED_SLASHES) . "\n";
    }
}
echo json_encode(['summary' => true, 'engine' => 'scanner', 'files' => $files, 'read' => $read]) . "\n";
