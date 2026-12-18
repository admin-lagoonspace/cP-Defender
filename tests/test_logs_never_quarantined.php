<?php
/**
 * An account's logs and statistics are never scanned or quarantined.
 *
 * Prod, 16 Dec 2026: the daily scan quarantined /home/<user>/logs/modsec2_*.gz,
 * tmp/awstats/*.txt and tmp/analog/<n>/cache. They hold attack strings because
 * they record attacks; none runs. Built-in exclusions now cover them, in the
 * scan and the monitor alike. The walk that feeds ClamAV ignored every
 * exclusion, built-in and operator's (prod had added these by hand): it now
 * honours both. Mirrored in monitor.py BUILTIN_SKIP.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

foreach (['/home/acct/logs/modsec2_example.com-Dec-2026.gz', '/home2/acct/tmp/awstats/awstats122026.example.com.txt',
          '/home/acct/tmp/analog/3/cache', '/home/acct/tmp/webalizer/usage_202612.html', '/home/acct/access-logs/example.com'] as $p) {
    t_ok(Heuristics::isExcluded($p), "$p: logs and statistics are excluded by default");
}
foreach (['/home/acct/public_html/logs/x.php', '/home/acct/public_html/tmp/awstats.php', '/home/acct/tmp/x.php', '/home/acct/public_html/wp-content/logs.php'] as $p) {
    t_ok(!Heuristics::isExcluded($p), "$p: a site's own folder called logs, or the rest of tmp, is still scanned");
}

// The ClamAV walk honours exclusions (here an operator's, in the sandbox).
$sb = str_replace('\\', '/', $ctx['sandbox']);
$root = "$sb/home/acct"; foreach (['logs', 'public_html'] as $d) { @mkdir("$root/$d", 0755, true); }
file_put_contents("$root/logs/modsec2.gz", 'inert log');
file_put_contents("$root/public_html/index.php", "<?php echo 1;\n");
Database::setSetting(Heuristics::SETTING, "$root/logs/**");
$w = new ReflectionMethod(Scanner::class, 'walkFiles'); $w->setAccessible(true);
$got = array_map(function ($f) use ($root) { return substr(str_replace('\\', '/', $f), strlen($root) + 1); }, iterator_to_array($w->invoke(new Scanner(), $root), false));
t_eq(['public_html/index.php'], $got, 'the walk that feeds ClamAV skips an excluded folder (it took logs that prod had excluded by hand)');
Database::setSetting(Heuristics::SETTING, "$root/logs/modsec2.gz");
$got = iterator_to_array($w->invoke(new Scanner(), $root), false);
t_eq(1, count($got), 'and an excluded file');
Database::setSetting(Heuristics::SETTING, '');

$mon = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
t_ok(strpos($mon, "(?:logs|access-logs|tmp/(?:awstats|analog|webalizer|webalizerftp))/'") !== false, 'the monitor skips the same folders');
