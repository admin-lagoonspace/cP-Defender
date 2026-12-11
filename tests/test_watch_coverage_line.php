<?php
/**
 * The coverage line on the panel and in the morning report states the share
 * of folders watched, not the share of the cap used.
 *
 * Production: 639,742 folders under /home/*\/public_html, rt_max_watches
 * 100,000. The panel showed "100,000 / 100,000" and a red badge, which reads
 * as "at the limit" and says nothing about the 84% of folders that only the
 * 900-second poll looked at. The monitor now counts folders past the cap
 * (rt_watch_total_dirs) and tallies its high-risk set (rt_watch_highrisk);
 * this is the PHP side that turns those into words.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Prevent.php';

$set = function (array $kv) { foreach ($kv as $k => $v) { Database::setSetting($k, (string) $v); } };

$set(['rt_watch_count' => 100000, 'rt_watch_capped' => '1', 'rt_watch_cap_reason' => 'ceiling',
      'rt_watch_total_dirs' => 639742, 'rt_watch_highrisk' => '41210/41210',
      'rt_accounts_total' => 132, 'rt_accounts_unwatched' => 0]);
$c = Prevent::coverage(true);
t_ok(strpos($c['line'], 'of 639,742 (15.6%)') !== false,
     'production\'s state reads as 15.6% of 639,742 folders, not as a full cap: ' . $c['line']);
t_ok(strpos($c['line'], 'all 41,210 high-risk folders') !== false,
     'the line says the high-risk set is whole when it is');
t_eq(15.6, $c['percent'], 'the API carries the percentage for the panel');
t_ok($c['amber'], 'a capped monitor is amber even with every high-risk folder watched');

$set(['rt_watch_count' => 639742, 'rt_watch_capped' => '0', 'rt_watch_total_dirs' => 639742]);
$c = Prevent::coverage(true);
t_ok(strpos($c['line'], '(100%)') !== false, 'a fully watched tree says 100%: ' . $c['line']);
t_ok(!$c['amber'], 'and is not amber');

$set(['rt_watch_count' => 639741]);
$c = Prevent::coverage(true);
t_ok(strpos($c['line'], '(99.9%)') !== false, 'one unwatched folder is never rounded up to 100%: ' . $c['line']);

$set(['rt_watch_count' => 1000, 'rt_watch_highrisk' => '900/41210']);
$c = Prevent::coverage(true);
t_ok(strpos($c['line'], 'only 900 of 41,210 high-risk folders') !== false,
     'a broken high-risk pass (kernel refused early) is said in words: ' . $c['line']);
t_ok($c['amber'], 'and is amber');

$set(['rt_watch_total_dirs' => 0, 'rt_watch_highrisk' => '', 'rt_watch_count' => 500]);
$c = Prevent::coverage(true);
t_ok(strpos($c['line'], '%') === false, 'a monitor from before this change (no folder count) claims no percentage');
t_eq(null, $c['percent'], 'and the API says null, not 0 or 100');
