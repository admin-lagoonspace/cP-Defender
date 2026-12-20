<?php
/**
 * Docker tiers read the database through PHP, not the sqlite3 CLI (finding 44).
 *
 * install stopped bringing the sqlite3 command (finding 38). linux-matrix
 * then read empty values on all 8 distros and reported "detected /2" while
 * the product had detected both files: the harness failed, not ServerScrub,
 * and it blocked the 4.41.3 stamp. genuine-real, selfcheck-truthful and
 * upgrade-keeps passed only because their images still shipped sqlite3.
 * They now go through docker/tiers/inner/sq.php, which prints rows as the
 * CLI did.
 */
require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);
foreach (['genuine-real.sh', 'selfcheck-truthful.sh', 'upgrade-keeps.sh', 'inner/linux-one.sh'] as $f) {
    $code = implode("\n", array_filter(preg_split('/\R/', (string) file_get_contents("$repo/docker/tiers/$f")),
                                       function ($l) { return !preg_match('/^\s*#/', $l); }));
    t_ok(!preg_match('/\bsqlite3\s+(-|\$)/', $code), "$f does not call the sqlite3 CLI, which install no longer brings");
}

$php = PHP_BINARY;
$db = str_replace('\\', '/', sys_get_temp_dir()) . '/sg-sq-' . getmypid() . '-' . bin2hex(random_bytes(3)) . '.db';
$p = new PDO("sqlite:$db");
$p->exec("CREATE TABLE settings(key TEXT, value TEXT); INSERT INTO settings VALUES ('a','1'),('b',NULL)");
$p = null;
$sq = function (string ...$a) use ($php, $repo, $db) {
    $cmd = escapeshellarg($php) . ' ' . escapeshellarg("$repo/docker/tiers/inner/sq.php") . ' ' . escapeshellarg($db);
    foreach ($a as $x) { $cmd .= ' ' . escapeshellarg($x); }
    exec($cmd . ' 2>&1', $out, $rc);
    return [$rc, implode("\n", $out)];
};
t_eq([0, "a=1\nb="], $sq("select key||'='||coalesce(value,'') from settings order by key"), 'rows one per line, as the CLI printed them');
t_eq([0, "a|1\nb|"], $sq('select key, value from settings order by key'), 'columns joined by "|", NULL as empty, as the CLI did');
t_eq([0, "a | 1\nb |"], $sq('select key, value from settings order by key', ' | '), 'with the separator genuine-real used (exec() trims the trailing space)');
t_eq(0, $sq("update settings set value='2' where key='a'")[0], 'a write succeeds');
t_eq([0, '2'], $sq("select value from settings where key='a'"), 'and is kept');
t_eq(1, $sq('select x from nothing')[0], 'an error is an exit code, not an empty value read as zero');
@unlink($db);
