<?php
/**
 * SERV-223 / 249 / 252 / 263: Blocking mode refused genuine requests, and the
 * fixes lived only as hand rules on one server.
 *
 * Prod, 29 Dec 2026, the first day of WAF Blocking. OWASP CRS's anomaly verdict
 * refused, with a 403:
 *   - a cache plugin's PURGE to its own site from the server itself, every 15
 *     minutes (911100, method not allowed);
 *   - ServerScrub's own licence check, POST /modules/servers/licensing/verify.php
 *     (930120, score 5) -- any customer on a Blocking server fails licence checks;
 *   - a real Contact Form 7 message (941160 + 932380, score 5).
 * Seven days of Watching mode had 13,557 would-be refusals, 353 on editor and
 * admin paths, among them Elementor's global-classes PUT (51) and WHMCS client
 * area pages (56). On 30 Dec a Filament (Livewire) invoice form on a billing app
 * was refused 11 times in 11 minutes (SERV-272, score 15). The prod fixes are hand rules 9913010-9913012 in
 * modsec2.user.conf. Every other server running Blocking would refuse the same.
 *
 * Now the product ships them (WAFAppExceptions, 30180-30187), each one method,
 * one path, the contributing rule ids and where possible the one field, and
 * never the verdict rules. This file checks what is written and that the hand
 * copies are reported, never edited. docker/waf-genuine-requests.sh sends the
 * genuine requests and the attacks to a real Apache + CRS in Blocking mode.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/WAFAppExceptions.php';
require_once $ctx['repo'] . '/backend/lib/WAFInstaller.php';

/** The rule with this id, every chain link included. */
function wae_rule(string $conf, string $id): string
{
    $lines = explode("\n", $conf);
    $out = []; $in = false;
    foreach ($lines as $i => $l) {
        if (!$in && strpos($l, '"id:' . $id . ',') !== false) {
            $in = true;
            if ($i > 0 && preg_match('/^\s*SecRule .*\\\\$/', $lines[$i - 1])) { $out[] = $lines[$i - 1]; }
        }
        if ($in) {
            $out[] = $l;
            if (!preg_match('/[",]chain[",]/', $l) && !preg_match('/\\\\$/', $l)) { break; }
        }
    }
    return implode("\n", $out);
}

$r = WAFAppExceptions::render(['198.51.100.5', '2001:db8::5', 'not-an-ip', '198.51.100.5', '']);

// ── Never the verdict ─────────────────────────────────────────────────────────
t_ok(strpos($r, '949110') === false && strpos($r, '980170') === false,
     'no exception touches 949110 or 980170: removing the verdict lets ANY attack through on that path');
t_ok(preg_match('/ruleRemoveByTag|ruleEngine=(?:Off|DetectionOnly)|ruleRemoveById=9[0-9]{5}-/', $r) === 0,
     'no exception switches off a tag, a range or the engine: each names its rules');
preg_match_all('/"id:(\d+),/', $r, $m);
t_eq(['30180', '30181', '30182', '30183', '30184', '30185', '30186', '30187'], $m[1],
     'eight rules, in ServerScrub\'s own 3018x band: clear of prod\'s 9913010-9913012 and of the 15000-29999 exclusion bands');
t_ok(substr_count($r, 'phase:1,') === 8, 'all in phase 1: a phase-2 removal comes too late where the CRS loads before this file (#84)');

// ── SERV-249: PURGE from the server itself only ──────────────────────────────
$a = wae_rule($r, '30180'); $b = wae_rule($r, '30181');
t_ok(strpos($a, '"@streq PURGE"') !== false && strpos($b, '"@streq PURGE"') !== false, 'only the PURGE method');
t_ok(strpos($a, 'ctl:ruleRemoveById=911100"') !== false && substr_count($a, 'ctl:') === 1,
     'PURGE removes 911100 and nothing else');
t_ok(preg_match('/@ipMatch 127\.0\.0\.1,::1,198\.51\.100\.5,2001:db8::5"/', $a) === 1,
     'from loopback and this server\'s own addresses, each once, the garbage entry dropped');
t_ok(strpos($a, '&REQUEST_HEADERS:X-Forwarded-For "@eq 0"') !== false,
     'without X-Forwarded-For: behind cPanel\'s nginx EVERY visitor connects from the server\'s own address, '
   . 'so the connection alone would let any outside PURGE through');
t_ok(strpos($b, '&REQUEST_HEADERS:X-Forwarded-For "@eq 1"') !== false
     && strpos($b, '"@rx ([0-9A-Fa-f:.]+)\s*$" "capture,chain"') !== false
     && preg_match('/SecRule TX:1 "@ipMatch 127\.0\.0\.1,::1,198\.51\.100\.5,2001:db8::5" "ctl:ruleRemoveById=911100"/', $b) === 1,
     'through the proxy only when the LAST forwarded entry (the one nginx appends) is local too: the left of the header is the client\'s own text');
$many = [];
for ($i = 1; $i <= 200; $i++) { $many[] = '10.0.' . intdiv($i, 250) . '.' . ($i % 250); }
t_ok(preg_match('/@ipMatch ([^"]+)"/', WAFAppExceptions::render($many), $mm) === 1
     && count(explode(',', $mm[1])) === WAFAppExceptions::MAX_ADDRESSES,
     'a server with hundreds of addresses gets a bounded list, not a rule Apache takes a second to parse');

// ── SERV-252: the licence check ──────────────────────────────────────────────
$l = wae_rule($r, '30182');
t_ok(strpos($l, '"@streq POST"') !== false
     && strpos($l, 'REQUEST_FILENAME "@streq /modules/servers/licensing/verify.php" "ctl:ruleRemoveById=930120"') !== false
     && substr_count($l, 'ctl:') === 1,
     'POST to exactly the licence path removes only 930120; GET there and any other path are untouched');

// ── SERV-263: Contact Form 7 ─────────────────────────────────────────────────
$c = wae_rule($r, '30183');
t_ok(strpos($c, '"@streq POST"') !== false && substr_count($c, 'ctl:') === 2
     && strpos($c, 'ctl:ruleRemoveById=941160,ctl:ruleRemoveById=932380"') !== false,
     'CF7 removes only 941160 and 932380, the two that scored the genuine message');
preg_match('/REQUEST_FILENAME "@rx ([^"]+)"/', $c, $cm);
$re = '#' . str_replace('#', '\#', $cm[1] ?? '^$') . '#';
t_ok(preg_match($re, '/wp-json/contact-form-7/v1/contact-forms/123/feedback') === 1
     && preg_match($re, '/blog/wp-json/contact-form-7/v1/contact-forms/7/feedback') === 1,
     'the feedback endpoint matches, also for WordPress in a subfolder');
foreach (['/wp-json/contact-form-7/v1/contact-forms/123/feedback/schema', '/wp-json/contact-form-7/v1/contact-forms/abc/feedback',
          '/wp-json/contact-form-7/v1/contact-forms/123', '/x.php/wp-json/contact-form-7/v1/contact-forms/1/feedback/../../../x',
          '/wp-admin/admin-ajax.php'] as $p) {
    t_ok(preg_match($re, $p) !== 1, 'and nothing else: ' . $p);
}

// ── SERV-223: Elementor global classes, WHMCS tickets ────────────────────────
$e = wae_rule($r, '30184');
t_ok(strpos($e, '"@streq PUT"') !== false
     && strpos($e, 'ctl:ruleRemoveById=911100,ctl:ruleRemoveById=942290"') !== false && substr_count($e, 'ctl:') === 2,
     'the global-classes PUT drops the method check and 942290 (its $$type keys read as MongoDB operators), nothing else');
preg_match('/REQUEST_FILENAME "@rx ([^"]+)"/', $e, $em);
$ere = '#' . ($em[1] ?? '^$') . '#';
t_ok(preg_match($ere, '/wp-json/elementor/v1/global-classes') === 1 && preg_match($ere, '/wp-json/elementor/v1/global-classes/usage') !== 1
     && preg_match($ere, '/wp-json/wp/v2/users') !== 1, 'only the global-classes route, not its neighbours or other routes');
foreach (['30185' => 'ARGS:message', '30186' => 'ARGS:replymessage'] as $id => $f) {
    $w = wae_rule($r, (string) $id);
    t_ok(strpos($w, 'ctl:ruleRemoveTargetById=930120;' . $f . '"') !== false && substr_count($w, 'ctl:') === 1,
         "WHMCS $id: 930120 stands aside for $f alone, so a path in a ticket passes and every other field is still checked");
}

// ── SERV-272: Livewire / Filament ─────────────────────────────────────────────
$lw = wae_rule($r, '30187');
t_ok(strpos($lw, '"@streq POST"') !== false && strpos($lw, '&REQUEST_HEADERS:X-Livewire "@eq 1"') !== false
     && strpos($lw, 'REQUEST_HEADERS:Content-Type "@rx ^application/json"') !== false,
     'only a Livewire request: POST, its X-Livewire header and a JSON body');
t_ok(strpos($lw, 'ctl:ruleRemoveById=941100,ctl:ruleRemoveById=941160,ctl:ruleRemoveById=932370,ctl:ruleRemoveById=932380"') !== false
     && substr_count($lw, 'ctl:') === 4,
     'the four rules that scored the genuine invoice form on prod (score 15), no others');
t_ok(strpos($lw, '&ARGS_GET "@eq 0"') !== false,
     'and only with no query string: an attack in the URL of a Livewire request is scored by all four as before');
preg_match('/REQUEST_FILENAME "@rx ([^"]+)"/', $lw, $lm);
$lre = '#' . ($lm[1] ?? '^$') . '#';
foreach (['/livewire/message/app.filament.resources.invoice-resource.pages.create-invoice', '/livewire/update', '/app/livewire/update'] as $p) {
    t_ok(preg_match($lre, $p) === 1, 'Livewire 2 and 3 endpoints match: ' . $p);
}
foreach (['/livewire/updates', '/livewire/message/', '/livewire/message/a/b', '/livewire/upload-file', '/livewire/livewire.js', '/other.php'] as $p) {
    t_ok(preg_match($lre, $p) !== 1, 'and nothing else: ' . $p);
}

// ── Written into the config, for Apache and for nginx ────────────────────────
$cdir = $ctx['sandbox'] . '/wafconf-ae'; $idir = $ctx['sandbox'] . '/wafinc-ae';
@mkdir($cdir, 0700, true); @mkdir($idir, 0700, true);
WAFInstaller::setConfDir($cdir); WAFInstaller::setIncludeDir($idir);
WAFInstaller::setRunner(function (string $c) {
    return ['out' => preg_match('/ -t$/', $c) ? 'Syntax OK' : '', 'code' => 0];
});
$fx = $ctx['sandbox'] . '/selfip-ae'; @mkdir($fx, 0777, true);
file_put_contents("$fx/mainip", "198.51.100.9\n");
putenv("SG_SELF_IP_FILES=fib=$fx/none,inet6=$fx/none,mainip=$fx/mainip,ips=$fx/none,cpnat=$fx/none");
$w = WAFInstaller::setMode('on');
$conf = (string) @file_get_contents($cdir . '/serverscrub-waf.conf');
t_ok(!empty($w['success']), 'the config is written (' . json_encode($w['error'] ?? '') . ')');
$end = strpos($conf, "# -- end of ServerScrub's own rules --");
$at = strpos($conf, '"id:30180,');
t_ok($at !== false && $end !== false && $at < $end,
     'inside ServerScrub\'s own-rules block, so the nginx config (built from that block) carries them too');
t_ok(preg_match('/@ipMatch 127\.0\.0\.1,::1,198\.51\.100\.9"/', $conf) === 1,
     'the address is read when the config is written: install, update (install.sh --register-only) and mode change re-detect it');
file_put_contents("$fx/mainip", "198.51.100.10\n");
WAFInstaller::setMode('on');
t_ok(strpos((string) @file_get_contents($cdir . '/serverscrub-waf.conf'), '198.51.100.10"') !== false,
     'a changed address is picked up on the next write, not frozen at install');
putenv('SG_SELF_IP_FILES');

// ── Prod's hand copies: reported, never edited ───────────────────────────────
$uc = $ctx['sandbox'] . '/modsec2.user.conf';
$hand = "# hand fixes\nSecRule REQUEST_METHOD \"@streq PURGE\" \"id:9913010,phase:1,pass,nolog,chain\"\n"
      . "#SecRule REQUEST_METHOD \"@streq POST\" \"id:9913011,phase:1,pass,nolog\"\n"
      . "SecRule REQUEST_FILENAME \"@rx feedback$\" \"id:9913012,phase:1,pass,nolog,ctl:ruleRemoveById=941160\"\n"
      . "SecRule REQUEST_URI \"@beginsWith /livewire/message/\" \"id:9913020,phase:1,pass,nolog,ctl:ruleRemoveById=941100\"\n";
file_put_contents($uc, $hand);
WAFAppExceptions::$userConf = $uc;
$h = WAFAppExceptions::handCopies();
t_eq(['9913010', '9913012', 'livewire'], array_map('strval', array_keys($h['found'])), 'the live hand rules are found, a Livewire one by its path; the commented-out one is not in force and not reported');
$notes = WAFAppExceptions::handCopyNotes();
t_ok(count($notes) === 3 && strpos($notes[0], 'superseded') !== false && strpos($notes[0], $uc) !== false,
     'each is reported as superseded, naming the file, for the operator to remove');
t_eq($hand, file_get_contents($uc), 'and the operator\'s file is left byte for byte as it was');
WAFAppExceptions::$userConf = $ctx['sandbox'] . '/no-such-modsec2.user.conf';
t_eq([], WAFAppExceptions::handCopyNotes(), 'no file is nothing to report');
if (DIRECTORY_SEPARATOR === '/' && function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    chmod($uc, 0000);
    WAFAppExceptions::$userConf = $uc;
    $n = WAFAppExceptions::handCopyNotes();
    t_ok(count($n) === 1 && strpos($n[0], 'cannot tell') !== false, 'an unreadable file is "cannot tell", never reported as having no copies');
    chmod($uc, 0600);
}
WAFAppExceptions::$userConf = null;
t_ok(array_key_exists('hand_exception_notes', WAFInstaller::status()), 'the panel\'s WAF card gets the notes');

$sh = t_shell($ctx['repo'] . '/install.sh');
t_ok(preg_match('/for _id in 9913010 9913011 9913012; do/', $sh) === 1 && strpos($sh, 'modsec2.user.conf') !== false,
     'install and update (register-only) report the same hand rules');
$blk = substr($sh, (int) strpos($sh, '_SG_USERCONF='));
$blk = substr($blk, 0, (int) strpos($blk, "\nfi\n") + 4);
t_ok(strlen($blk) > 100 && preg_match('/\b(?:sed -i|rm|mv|cp|tee)\b|>/', str_replace(['2>/dev/null'], '', $blk)) !== 1,
     'and never edit, move or overwrite the operator\'s file');


WAFInstaller::setRunner(null);
