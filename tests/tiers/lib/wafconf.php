<?php
/**
 * Tiered suites helper: write the WAF config the product generates for a mode.
 *   php tests/tiers/lib/wafconf.php OUT.conf on|detectiononly|off
 * Same route as test_waf_pear_lfi.php: WAFInstaller::setMode() into a sandbox
 * (removed by bootstrap.php on exit), Apache validation stubbed.
 */
$ctx = require __DIR__ . '/../../bootstrap.php';
$c = $ctx['sandbox'] . '/c'; $i = $ctx['sandbox'] . '/i';
@mkdir($c, 0700, true); @mkdir($i, 0700, true);
WAFInstaller::setConfDir($c);
WAFInstaller::setIncludeDir($i);
WAFInstaller::setRunner(function (string $cmd) { return ['out' => 'Syntax OK', 'code' => 0]; });
// Scanner blocking at test scale (docker/waf-scanblock.sh): more than 10
// missing pages in 10 s per address, 25 per /24, refused for 60 s.
if (getenv('SG_SCANBLOCK_TEST') === '1') {
    require_once __DIR__ . '/../../../backend/lib/WAFScanBlock.php';
    WAFScanBlock::save(['limit' => 10, 'window' => 10, 'net_limit' => 25, 'block' => 60]);
}
$r = WAFInstaller::setMode($argv[2] ?? 'on');
if (empty($r['success'])) { fwrite(STDERR, 'setMode failed: ' . json_encode($r) . "\n"); exit(1); }
file_put_contents($argv[1], (string) file_get_contents($c . '/serverscrub-waf.conf'));
echo "wrote {$argv[1]}\n";
