<?php
/**
 * SERV-196: the flood guard counted verified search-engine crawlers, then
 * logged a failed block for each.
 *
 * Prod, 4.42.2: in a few hours the flood guard logged "could not block, IP is
 * Googlebot" about 470 times, 26 of them at ERROR. It counted the crawler's
 * requests, crossed the not-found limit, and Firewall::blockIP refused the
 * block (rightly). Then, 23 Dec: ClaudeBot (5 times) and GPTBot were blocked
 * on cleaned sites' dead spam links, because GoodBots verified Google and
 * Bing only. Now verified crawlers are left out before counting, with one
 * INFO summary line per run; a client that only claims a crawler name is
 * counted as before; DNS verdicts are cached between runs, at most 50 lookups
 * per run, and a failed lookup means "not verified". GPTBot (OpenAI's 18
 * published prefixes) and ClaudeBot (216.73.216.0/22, approved by the user)
 * are verified by range, and the WAF scanner rule exempts the same ranges.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/WAFScanBlock.php';

$ref = new ReflectionClass('FirewallEngine'); $bp = $ref->getProperty('backend');
if (PHP_VERSION_ID < 80100) { $bp->setAccessible(true); }
$bp->setValue(null, 'iptables');
$fw = [];
FirewallEngine::setRunner(function ($cmd) use (&$fw) { $fw[] = $cmd; return ['out' => '', 'code' => (strpos($cmd, '-C ') !== false ? 1 : 0)]; });
$fx = $ctx['sandbox'] . '/selfip-gb'; @mkdir($fx, 0777, true);
file_put_contents("$fx/mainip", "198.51.100.5\n");
putenv("SG_SELF_IP_FILES=fib=$fx/none,inet6=$fx/none,mainip=$fx/mainip,ips=$fx/none,cpnat=$fx/none");

// DNS: 203.0.113.60 is a real Googlebot (PTR and forward agree), 203.0.113.61
// claims to be one (its PTR names some other domain); "down" answers nothing.
$dig = ['calls' => 0, 'down' => false];
GoodBots::$digStub = function (array $a) use (&$dig) {
    $dig['calls']++;
    if ($dig['down']) { return []; }
    if ($a[0] === '-x') { return $a[1] === '203.0.113.60' ? ['crawl-203-0-113-60.googlebot.com.'] : ($a[1] === '203.0.113.61' ? ['host.example.net.'] : []); }
    return $a[0] === 'crawl-203-0-113-60.googlebot.com' ? ['203.0.113.60'] : [];
};

$logDir = $ctx['sandbox'] . '/hf-gb'; @mkdir($logDir, 0700, true);
$stamp = date('d/M/Y:H:i:s O');
$mk = function (string $ip, string $path, int $status, string $ua) use ($stamp): string {
    return sprintf('%s - - [%s] "GET %s HTTP/1.1" %d 199 "-" "%s"', $ip, $stamp, $path, $status, $ua);
};
$GB = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
$GPT = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot';
$CL = 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)';
$who = [
    '20.171.206.5'  => $GPT,   // GPTBot, published range
    '216.73.219.10' => $CL,    // ClaudeBot, approved range
    '66.249.66.1'   => $GB,    // Googlebot, published range
    '203.0.113.60'  => $GB,    // Googlebot, verified by DNS
    '203.0.113.61'  => $GB,    // claims Googlebot, PTR elsewhere
    '198.51.100.50' => $GPT,   // claims GPTBot, outside its ranges
];
$lines = [];
foreach ($who as $ip => $ua) { for ($i = 0; $i < 200; $i++) { $lines[] = $mk($ip, '/old-spam-' . $i . '.html', 404, $ua); } }
file_put_contents($logDir . '/cleaned.example.com-ssl_log', implode("\n", $lines) . "\n");

eval('class HttpFloodGB extends HttpFlood {
    public static $dir = "";
    public static function logFiles(int $max = 25): array { return glob(self::$dir . "/*") ?: []; }
}');
HttpFloodGB::$dir = $logDir;
Database::setSetting('hf_miss_threshold', '100');
Database::setSetting('hf_enabled', '1');
Database::setSetting('hf_monitor_only', '0');
Database::setSetting('bf_whitelist', '');

$res = HttpFloodGB::analyse();
$ips = array_column($res['findings'], 'ip');
foreach (['20.171.206.5' => 'GPTBot from its published range', '216.73.219.10' => 'ClaudeBot from its range',
          '66.249.66.1' => 'Googlebot from its range', '203.0.113.60' => 'Googlebot confirmed by forward-checked reverse DNS'] as $ip => $what) {
    t_ok(!in_array($ip, $ips, true), "$what, 200 dead links: not counted, so never a finding");
}
t_ok(in_array('203.0.113.61', $ips, true), 'a client that only claims to be Googlebot (PTR elsewhere) is counted as before');
t_ok(in_array('198.51.100.50', $ips, true), 'the GPTBot user agent from another address is counted as usual');
$cw = $res['crawlers']; ksort($cw);
t_eq(['ClaudeBot' => 200, 'GPTBot' => 200, 'Googlebot' => 400], $cw, 'and what was left out is counted per crawler for the summary');

// enforce(): no block attempt for a crawler, no WARN/ERROR line, one summary line.
$logFile = SG_LOGS . '/' . date('Y-m-d') . '.log';
$before = is_file($logFile) ? count(file($logFile)) : 0;
$fw = [];
$e = HttpFloodGB::enforce();
$new = array_slice(is_file($logFile) ? file($logFile, FILE_IGNORE_NEW_LINES) : [], $before);
$joined = implode("\n", $fw);
foreach (['20.171.206.5', '216.73.219.10', '66.249.66.1', '203.0.113.60'] as $ip) {
    t_ok(strpos($joined, $ip) === false, "no block attempt against verified crawler $ip");
}
t_ok(strpos($joined, '203.0.113.61') !== false && strpos($joined, '198.51.100.50') !== false, 'the impostors are blocked');
$noisy = array_filter($new, function ($l) { return preg_match('/\b(WARN|ERROR)\b/', $l) && preg_match('/Googlebot|GPTBot|ClaudeBot|crawler/i', $l); });
t_eq([], array_values($noisy), 'no WARN or ERROR line about a crawler (470 of them in a few hours on prod)');
$sum = array_values(array_filter($new, function ($l) { return strpos($l, 'requests from verified crawlers not counted') !== false; }));
t_eq(1, count($sum), 'exactly one summary line for the run');
t_ok(isset($sum[0]) && strpos($sum[0], 'INFO') !== false && strpos($sum[0], '800 requests') !== false, 'at INFO, with the number (' . ($sum[0] ?? '') . ')');

// Cache: the DNS verdicts hold for the next run; no new lookups.
$calls = $dig['calls'];
HttpFloodGB::analyse();
t_eq($calls, $dig['calls'], 'the next run uses the cached verdicts (kept at least 1 h): no DNS at all');

// DNS down: counted, no crash.
Database::query('DELETE FROM good_bot_cache');
$dig['down'] = true;
$res = HttpFloodGB::analyse();
t_ok(in_array('203.0.113.60', array_column($res['findings'], 'ip'), true), 'with DNS down a crawler outside the published ranges is not verified, and is counted');
t_ok(!in_array('20.171.206.5', array_column($res['findings'], 'ip'), true), 'the published ranges still need no DNS');
$dig['down'] = false;

// At most 50 lookups per run.
Database::query('DELETE FROM good_bot_cache');
$lines = [];
for ($n = 1; $n <= 80; $n++) { $lines[] = $mk('192.0.2.' . $n, '/', 200, $GB); }
file_put_contents($logDir . '/cleaned.example.com-ssl_log', implode("\n", $lines) . "\n");
$dig['calls'] = 0;
HttpFloodGB::analyse();
t_ok($dig['calls'] <= 2 * GoodBots::LOOKUPS_PER_RUN && GoodBots::LOOKUPS_PER_RUN === 50, 'at most 50 verifications per run (' . $dig['calls'] . ' dig calls)');

// Firewall's own check knows the new crawlers too.
t_eq('GPTBot', GoodBots::nameFor('74.7.244.10'), 'GPTBot is a crawler the firewall refuses to block');
t_eq('ClaudeBot', GoodBots::nameFor('216.73.216.1'), 'so is ClaudeBot');

// The WAF scanner rule exempts the same ranges, by address.
$cdir = $ctx['sandbox'] . '/wafconf-gb'; @mkdir($cdir, 0700, true);
$r = WAFScanBlock::render();
t_ok(preg_match('/SecRule REMOTE_ADDR "@ipMatch [^"]*20\.171\.206\.0\/24[^"]*216\.73\.216\.0\/22[^"]*" "id:30175,phase:1,pass,nolog,t:none,setvar:tx\.sg_sb_allow=1"/', $r) === 1,
     'the WAF not-found rule leaves GPTBot and ClaudeBot out by their ranges, never by their names');

GoodBots::$digStub = null; FirewallEngine::setRunner(null);
