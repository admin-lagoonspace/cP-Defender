<?php
/**
 * The WAF include goes where this server's Apache reads it.
 *
 * testlinux (AlmaLinux 8, plain httpd + mod_security, no cPanel), 16 Dec:
 * install.sh's ModSecurity hook creates /etc/apache2/conf.d/modsec_vendor_configs
 * (cPanel's layout) wherever it finds a ModSecurity config. WAFInstaller took
 * the mere existence of /etc/apache2/conf.d as "cPanel EasyApache 4" and wrote
 * its include there, a directory httpd never reads. install() said "WAF active",
 * Apache's config test passed, and a PEAR installer request got 200: the WAF
 * was not loaded at all.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = dirname(__DIR__);
require_once "$repo/backend/lib/WAFInstaller.php";

$root = sys_get_temp_dir() . '/wafflav-' . mt_rand(10000, 99999);
$mk = function (string $d) use ($root): void { @mkdir("$root$d", 0755, true); };

t_ok(method_exists('WAFInstaller', 'setRoot'), 'the installer can be pointed at a test root');
if (method_exists('WAFInstaller', 'setRoot')) {
    WAFInstaller::setRoot($root);
    $mk('/etc/httpd/conf.d');
    $mk('/etc/apache2/conf.d/modsec_vendor_configs/serverscrub');     // what install.sh leaves
    t_eq("$root/etc/httpd/conf.d/zz-serverscrub-waf.conf", WAFInstaller::includePath(),
        'plain httpd with install.sh\'s cPanel-shaped folder: the include goes where httpd reads it');

    $mk('/usr/local/cpanel');
    t_eq("$root/etc/apache2/conf.d/zz-serverscrub-waf.conf", WAFInstaller::includePath(),
        'on cPanel it still goes to EasyApache\'s conf.d');

    exec('rm -rf ' . escapeshellarg($root)); $mk('/etc/apache2/conf-enabled'); $mk('/etc/apache2/conf-available');
    t_eq("$root/etc/apache2/conf-enabled/zz-serverscrub-waf.conf", WAFInstaller::includePath(), 'Debian: conf-enabled');

    exec('rm -rf ' . escapeshellarg($root)); @mkdir($root);
    t_eq(null, WAFInstaller::includePath(), 'no Apache: no include, and install() can say so');
    WAFInstaller::setRoot(null);
}
exec('rm -rf ' . escapeshellarg($root));

// The behaviour itself is checked with real httpd and mod_security by
// docker/waf-plain-httpd.sh, which every preflight runs. It failed 3 of 11 on
// b7e0513 (include in cPanel's folder, PEAR request 200) and passes with this.
$sh = (string) file_get_contents("$repo/docker/waf-plain-httpd.sh");
t_contains($sh, 'set -euo pipefail', 'the real-Apache check cannot abort silently');
t_contains($sh, 'remove mod_security_crs', 'it removes the distro rule set, which once answered 403 in our place');
t_contains($sh, "config-create+/x') == 403", 'and fails unless our own rule answers 403');
t_contains((string) file_get_contents("$repo/scripts/preflight.py"), 'waf_plain_probe()', 'and preflight runs it');
