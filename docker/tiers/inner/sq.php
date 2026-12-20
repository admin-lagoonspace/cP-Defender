<?php
/*
 * Test harness only: run one SQL statement on a ServerScrub database and
 * print the rows the way the sqlite3 CLI did (one per line, columns joined by
 * "|", or by the third argument). install no longer brings the sqlite3 CLI
 * (finding 38), so tiers that called it read nothing: finding 44.
 * Usage: php sq.php DB "SQL" [separator]
 */
if ($argc < 3) { fwrite(STDERR, "usage: php sq.php DB SQL [separator]\n"); exit(2); }
try {
    $d = new PDO('sqlite:' . $argv[1]);
    $d->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $d->setAttribute(PDO::ATTR_TIMEOUT, 9);
    $sep = $argv[3] ?? '|';
    foreach ($d->query($argv[2])->fetchAll(PDO::FETCH_NUM) as $r) {
        echo implode($sep, array_map(function ($v) { return $v === null ? '' : (string) $v; }, $r)), "\n";
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'sq.php: ' . $e->getMessage() . "\n");
    exit(1);
}
