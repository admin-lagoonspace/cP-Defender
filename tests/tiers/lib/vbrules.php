<?php
/**
 * Tiered suites helper (SERV-195): write the visitor-block rules the product
 * generates, reading the list at LIST.
 *   php tests/tiers/lib/vbrules.php OUT.conf LIST
 */
$ctx = require __DIR__ . '/../../bootstrap.php';
require_once __DIR__ . '/../../../backend/lib/VisitorBlock.php';
file_put_contents($argv[1], VisitorBlock::rulesText($argv[2] ?? '/etc/sg-vb.txt'));
echo "wrote {$argv[1]}\n";
