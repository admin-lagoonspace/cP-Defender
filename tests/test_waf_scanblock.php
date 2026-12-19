<?php
/**
 * Scanner blocking in the WAF: 404 bursts, the cut-off user agent, secret-file
 * probes (rules 30120-30131).
 *
 * Production, 16 Dec 2026: a scan spread over 51 addresses of one /24 made 75%
 * of all traffic. Each address stayed under every per-IP limit, and every 404
 * booted WordPress in PHP. Hand rules on the server stopped it: a per-IP 404
 * burst (more than 60 in 60 s, refused for 10 min), the user agent
 * "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" with nothing
 * after it (secret-file hunters on Google Cloud), and probes for .env, .git/,
 * shell histories, cloud keys and site backups. This is the product version:
 * the limits and an allow-list are settings, a per-/24 counter catches the
 * spread-out scan, the refusals block in Detection only as our own rules do,
 * and they are marked for the 4.40.6 static error-page guard. The real module
 * runs it in docker/waf-scanblock.sh.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/WAFScanBlock.php';

$cdir = $ctx['sandbox'] . '/wafconf-sb'; $idir = $ctx['sandbox'] . '/wafinc-sb';
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir); WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $c) { return ['out' => 'Syntax OK', 'code' => 0]; });
$conf = function () use ($cdir): string { return (string) file_get_contents($cdir . '/serverscrub-waf.conf'); };

// This server's addresses come from fixtures, so the config is the same on
// every machine (4.41.1, Shakaal: only 127.0.0.1 and ::1 were exempt, and the
// server's own public address -- wp-cron, loopback requests -- was refused).
$fx = $ctx['sandbox'] . '/selfip'; @mkdir($fx, 0777, true);
file_put_contents("$fx/fib", "Local:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 127.0.0.1\n        /32 host LOCAL\n     |-- 203.0.113.5\n        /32 host LOCAL\n     |-- 203.0.113.255\n        /32 link BROADCAST\n");
file_put_contents("$fx/inet6", "00000000000000000000000000000001 01 80 10 80       lo\n20010db8000000000000000000000005 02 40 00 80     eth0\n");
file_put_contents("$fx/mainip", "203.0.113.5\n");
file_put_contents("$fx/ips", "203.0.113.6:255.255.255.0:203.0.113.255\nnot-an-ip:x\n");
file_put_contents("$fx/cpnat", "10.0.0.7 198.51.100.7\n");
putenv("SG_SELF_IP_FILES=fib=$fx/fib,inet6=$fx/inet6,mainip=$fx/mainip,ips=$fx/ips,cpnat=$fx/cpnat");
$self = WAFScanBlock::serverAddresses();
t_eq(['203.0.113.5', '2001:db8::5', '203.0.113.6', '10.0.0.7', '198.51.100.7'], $self,
     'every address of this server: interfaces, cPanel main and added IPs, both sides of NAT; no broadcast, no loopback twice, nothing that is not an IP');
$selfList = implode(',', $self);

// Defaults: what the hand rules on the server did, minus the /24 counter.
$s = WAFScanBlock::settings();
t_eq([true, 60, 60, 600], [$s['enabled'], $s['limit'], $s['window'], $s['block']], 'on by default, with the limits proven on the server: 60 missing pages in 60 s, refused for 10 minutes');
// Changed on purpose in 4.41.1 (Shakaal NO-GO): this asserted a /24 limit of
// 300 on by default; a CDN /24 then refused a fresh address that made no 404.
t_eq(0, $s['net_limit'], 'the /24 counter is off by default: a CDN or NAT /24 must not refuse its other users');

foreach (['detectiononly', 'on'] as $mode) {
    WAFInstaller::setMode($mode);
    $c = $conf();
    foreach ([30120, 30121, 30122, 30123, 30124, 30125, 30126, 30127, 30128, 30129, 30130, 30132, 30133, 30134, 30135] as $id) { t_ok(strpos($c, 'id:' . $id . ',') !== false, "$mode: rule $id is in the config"); }
    t_ok(strpos($c, 'id:30131,') === false, "$mode: 30131, the /24 counter, is not written while it is off");
    t_ok(strpos($c, '"@ipMatch 127.0.0.1,::1,' . $selfList . '"') !== false, "$mode: every address of this server is exempt, not only loopback (wp-cron, Site Health, link checkers)");
    t_ok(strpos($c, '"@streq %{SERVER_ADDR}" "id:30133,') !== false, "$mode: and so is a request from the very address it was sent to");
    // Changed on purpose (17 Dec): the setvar moved to the last link of a chain
    // that first rules out a script name with PATH_INFO (/x.php/x.css).
    // Changed on purpose again (4.41.3): a third link keeps readme/changelog
    // files counted (wpscan's plugin enumeration, Shakaal Q2).
    t_ok(preg_match('/id:30134,phase:1,[^"]*chain"\s*\n\s*SecRule REQUEST_FILENAME "!@rx [^"]*php[^"]*\/"[^\n]*chain"\s*\n\s*SecRule REQUEST_FILENAME "!@rx [^"]*readme[^"]*"[^\n]*sg_sb_nocount=1/', $c) === 1 && strpos($c, '\.(?:jpe?g|png|gif|webp') !== false,
         "$mode: missing images, styles, scripts and fonts are marked not counted on the request as sent (one shop page with 70 dead thumbnails refused its shopper)");
    t_ok(preg_match('/id:30135,phase:1,[^"]*chain"\s*\n\s*SecRule REQUEST_FILENAME "!@rx [^"]*php[^"]*\$"[^\n]*chain"\s*\n\s*SecRule REQUEST_FILENAME "!@rx [^"]*php[^"]*\/"[^\n]*sg_sb_nocount=1/', $c) === 1,
         "$mode: a self-declared crawler is counted for scripts only (Googlebot re-checking 75 dead permalinks was refused)");
    t_ok(strpos($c, 'ahrefsbot|semrushbot') !== false, "$mode: SEO crawlers are crawlers (AhrefsBot re-checking 75 dead links was refused for 10 min)");
    // Changed on purpose (4.41.3): the repeat is the whole URI, the last two
    // are remembered, and a script is never a repeat (Shakaal Q1, R4, Q4).
    t_ok(strpos($c, 'id:30137,phase:1,pass,nolog,setvar:tx.sg_sb_path=%{REQUEST_URI}') !== false
         && preg_match('/SecRule USER:LAST404 "@streq %\{TX\.SG_SB_PATH\}" "id:30136,phase:1,[^"]*chain"\s*\n\s*SecRule REQUEST_FILENAME "!@rx [^"]*php[^"]*\$"[^\n]*chain"\s*\n\s*SecRule REQUEST_FILENAME "!@rx [^"]*php[^"]*\/"[^\n]*sg_sb_nocount=1/', $c) === 1
         && strpos($c, 'SecRule USER:PREV404 "@streq %{TX.SG_SB_PATH}" "id:30138,') !== false
         && strpos($c, 'setvar:user.prev404=%{USER.LAST404},expirevar:user.prev404=') !== false
         && strpos($c, '(?:readme|changelog|license)') !== false
         && strpos($c, 'setvar:user.last404=%{TX.SG_SB_PATH},expirevar:user.last404=') !== false,
         "$mode: the same dead page again from one address does not count (65 clicks behind one office address refused every site)");
    t_eq(3, preg_match_all('/SecRule &TX:SG_SB_NOCOUNT "@eq 0" "chain"/', $c), "$mode: all three counting rules skip what is not counted");
    foreach ([30123, 30124, 30125, 30126, 30132] as $id) {
        t_ok(preg_match('/"id:' . $id . ',phase:1,deny,status:403,[^"]*chain"/', $c) === 1,
             "$mode: rule $id refuses in phase 1, before WordPress");
        t_ok(preg_match('/"id:' . $id . ',[^"]*setenv/', $c) === 0,
             "$mode: rule $id sets nothing on its first link: ModSecurity runs those actions when that link alone matches, and in Docker every request was then marked refused and the error-page guard turned all of WordPress into 403s");
    }
    t_eq(5, preg_match_all('/^\s+SecRule [^\n]+"[^"]*setenv:SG_WAF_DENIED=1,ctl:ruleEngine=On"\s*$/m', $c),
         "$mode: the five refusals (4.41.2 added 30132, X/X/cache.php) mark the request and switch the engine on in the LAST link only, so Detection only still blocks them and nothing else");
    t_ok(strpos($c, '"@streq Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"') !== false, "$mode: the cut-off user agent is matched exactly, never a real Chrome");
    t_ok(preg_match('/"@ipMatch 127\.0\.0\.1,::1[",]/', $c) === 1, "$mode: this server itself is always exempt (the WAF self-test, cPanel's own checks)");
    t_ok(preg_match('/initcol:user=sgip_%\{REMOTE_ADDR\}/', $c) && preg_match('/initcol:resource=sgnet_%\{TX\.1\}/', $c),
         "$mode: counters of our own (USER and RESOURCE, keyed sgip_/sgnet_), not the CRS's ip collection (keyed by address and user agent, so a rotating agent would escape)");
    t_ok(preg_match('/&USER:N404 "@eq 0" "setvar:user\.n404=0,expirevar:user\.n404=60"/', $c) === 1,
         "$mode: the window starts at the first 404 and does not slide, so a crawler at a steady slow rate never adds up to a block");
}

// The allow-list and the numbers are validated: they are written into Apache's config.
$r = WAFScanBlock::save(['enabled' => '1', 'limit' => '120', 'window' => '30', 'block' => '900', 'net_limit' => '500',
                         'allow' => "192.0.2.10\n198.51.100.0/24, 2001:db8::/32\n10.0.0.1\" deny\nexample.test\n300.1.1.1"]);
t_ok($r['success'], 'valid settings are saved');
t_eq(['192.0.2.10', '198.51.100.0/24', '2001:db8::/32'], $r['settings']['allow'], 'addresses and networks are kept');
t_eq(4, count($r['rejected']), 'anything else is refused and named (10.0.0.1", deny, example.test, 300.1.1.1): a quote or a host name above all');
WAFInstaller::setMode('on');
$c = $conf();
t_ok(strpos($c, '"@ipMatch 127.0.0.1,::1,' . $selfList . ',192.0.2.10,198.51.100.0/24,2001:db8::/32"') !== false, 'the allow-list reaches the config, after this server\'s own addresses');
t_ok(strpos($c, 'id:30131,') !== false && preg_match('/RESOURCE:BLOCK "@eq 1" "chain"\s*\n\s*SecRule USER:N404NET "@ge 20"/', $c) === 1,
     'switched on, the /24 refusal reaches only addresses that made 20 (limit 120 / 6) counted misses themselves, never a fresh one behind the same CDN');
t_ok(strpos($c, 'deny\n') === false && strpos($c, 'example.test') === false, 'and nothing refused does');
t_ok(preg_match('/USER:N404 "@gt 120"/', $c) && preg_match('/expirevar:user\.block=900/', $c), 'the limits reach the config');
$r = WAFScanBlock::save(['limit' => '2', 'window' => '999999', 'block' => '-5', 'net_limit' => 'abc']);
$s = WAFScanBlock::settings();
t_ok($s['limit'] >= 10 && $s['window'] <= 3600 && $s['block'] >= 60, 'numbers out of range are clamped, never written raw');
WAFScanBlock::save(['enabled' => '0']);
WAFInstaller::setMode('on');
t_ok(strpos($conf(), 'id:30123,') === false, 'switched off, no scanner rule is written');
t_ok(strpos($conf(), 'id:30111,') !== false, 'and our PEAR rules stay');
WAFScanBlock::save(['enabled' => '1']);

// Wiring.
$api = (string) file_get_contents($ctx['repo'] . '/backend/api/index.php');
t_contains(t_fn_body($api, 'routeWAF', 'php'), "'scanblock'", 'the panel reads and saves the settings through the API');
t_ok(preg_match("/'scanblock'.{0,600}Auth::requireRole\('admin'/s", $api) === 1, 'saving needs an admin');
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
t_ok(strpos($js, 'function saveScanBlock(') !== false && strpos($js, "API.post('waf/scanblock'") !== false && strpos($js, "API.get('waf/scanblock'") !== false, 'the WAF page has the settings');
$ins = (string) file_get_contents($ctx['repo'] . '/backend/lib/WAFInstaller.php');
t_ok(preg_match("#^require_once __DIR__ \. '/WAFScanBlock\.php';#m", $ins) === 1, 'WAFInstaller loads it itself');

// The hand rules on the server use 39000-39011; ours must not collide with them,
// or Apache refuses the config while the hand file is still there.
WAFInstaller::setMode('on');
t_eq(0, preg_match_all('/id:390(?:0\d|1[01]),/', $conf()), 'no id of the hand rules (39000-39011) is reused, so both can be loaded during the switch');

// 4.41.2: the X/X/cache.php probe of the twin-folder back doors (prod, 16 Dec 2026).
WAFInstaller::setMode('on');
t_ok(preg_match('#"@rx \(\?:\^\|/\)\(\[\^/\]\+\)/\\\\1/cache\\\\\.php\$"#', $conf()) === 1, 'requests for <seg>/<seg>/cache.php are refused (images/images, cgi-bin/cgi-bin, colors/ocean/ocean)');
