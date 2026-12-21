<?php
/**
 * No Apache, no WAF offer; a distribution rule set is named for what it is.
 *
 * Shakaal 1, 16 Dec, Debian 12 with no Apache: waf/engine-status said
 * apache:null and can_install:true, the card read "ServerScrub can install and
 * configure ModSecurity", and waf/engine-install ran apt-get install
 * libapache2-mod-security2 -- which pulled in apache2-bin, the web server the
 * installer takes care never to add -- then failed fetching the rule set. The
 * same offer showed on all eight systems without Apache.
 *
 * And on Debian with the distribution's modsecurity-crs loaded, the card said
 * no rule set was found, and after the refused install told the operator to
 * re-apply the mode, which fails the same way (4.41.1).
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = dirname(__DIR__);
require_once "$repo/backend/lib/WAFInstaller.php";

$root = sys_get_temp_dir() . '/wafnoap-' . mt_rand(10000, 99999);
@mkdir("$root/etc", 0755, true);
$ran = [];
WAFInstaller::setRunner(function (string $cmd) use (&$ran): array { $ran[] = $cmd; return ['out' => '', 'code' => 0]; });
WAFInstaller::setRoot($root);
WAFInstaller::setConfDir("$root/etc/serverscrub/waf");

$s = WAFInstaller::status();
t_ok(empty($s['apache_present']), 'a server with no Apache is seen as one');
t_ok(empty($s['can_install']), 'and the WAF engine is not offered for install there');
t_contains((string) $s['claim'], 'needs Apache', 'the card says plainly that the WAF needs Apache');
t_ok(strpos((string) $s['claim'], 'can install') === false, 'and does not say ServerScrub can install it');
$r = WAFInstaller::install();
t_ok(empty($r['success']), 'an install asked for anyway is refused');
t_contains((string) ($r['error'] ?? ''), 'Apache', 'saying why');
$pkg = array_filter($ran, function ($c) { return (bool) preg_match('/\b(?:apt-get|dnf|yum)\b/', $c); });
t_eq([], array_values($pkg), 'and no package is installed: ServerScrub never adds a web server');

// Debian with Apache, ModSecurity and the distribution's rule set.
@mkdir("$root/etc/apache2/conf-available", 0755, true);
@mkdir("$root/usr/sbin", 0755, true); touch("$root/usr/sbin/apache2");
@mkdir("$root/usr/lib/apache2/modules", 0755, true); touch("$root/usr/lib/apache2/modules/mod_security2.so");
@mkdir("$root/usr/share/modsecurity-crs/rules", 0755, true); touch("$root/usr/share/modsecurity-crs/rules/REQUEST-901-INITIALIZATION.conf");
$s = WAFInstaller::status();
t_ok(!empty($s['apache_present']), 'Debian\'s Apache is found');
t_ok(!empty($s['distro_crs']), 'and so is the distribution\'s rule set');
t_contains((string) $s['claim'], 'modsecurity-crs', 'the card names the distribution\'s rule set instead of saying none was found');
t_ok(strpos((string) $s['claim'], 'no OWASP Core Rule Set was found') === false, 'it does not say no rule set was found');
t_ok(empty($s['can_install']), 'ServerScrub\'s WAF is not offered beside it (4.41.1)');
$ran = [];
$r = WAFInstaller::install();
t_ok(empty($r['success']) && strpos((string) ($r['error'] ?? ''), 'modsecurity-crs') !== false, 'an install asked for anyway is refused, naming the package');
t_ok(strpos((string) ($r['error'] ?? ''), 'Re-apply') === false, 'without the advice to re-apply, which fails the same way');
// SERV-120: the refusal said "this is planned for 4.41.1" while 4.41.1 was
// live and still refusing. Messages promise no version.
foreach (['card' => (string) $s['claim'], 'refusal' => (string) ($r['error'] ?? '')] as $where => $msg) {
    t_ok(stripos($msg, 'planned') === false && !preg_match('/\b\d+\.\d+\.\d+\b/', $msg),
         "the $where promises no release: a version named here goes stale the day it ships");
}
t_eq([], array_values(array_filter($ran, function ($c) { return (bool) preg_match('/\b(?:apt-get|dnf|yum|apache2ctl|apachectl)\b/', $c); })), 'and Apache is not touched');

WAFInstaller::setRoot(null); WAFInstaller::setRunner(null); WAFInstaller::setConfDir(null);
exec('rm -rf ' . escapeshellarg($root));
