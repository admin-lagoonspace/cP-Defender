<?php
/**
 * Plain Linux: a site outside /home and /var/www is scanned, watched, and its
 * web-shell requests are read (parity, 4.43.0).
 *
 * The site inventory (SERV-137) knew a vhost at /srv/site, but the scan and the
 * monitor walked only the scan_paths setting (/home and /var/www on a new
 * install). So that site was never scanned and nothing written there was
 * seen. The web-shell request check (SERV-47) read only cPanel's domlogs, so
 * on plain Linux it read no log at all: a POST to a shell answered 200 and
 * nobody was blocked.
 *
 * Now, on plain Linux only:
 *  - a whole-server scan (full or quick, scheduled or from the panel) adds every
 *    site root outside the scan paths. A scan of one chosen folder stays that
 *    folder. cPanel is unchanged (test_site_inventory_golden.php).
 *  - the monitor watches the same roots (test_monitor_site_roots.py);
 *  - web-shell requests are read from the logs SiteLogs reads: a site's own
 *    CustomLog, and the server-wide access_log, with the target resolved in
 *    whichever site holds it.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Scanner.php';
require_once $ctx['repo'] . '/backend/lib/WebShellRequests.php';
Database::get();

$sb = str_replace('\\', '/', $ctx['sandbox']);
$R  = "$sb/lroot";
$mk = function (string $p, string $body) use ($R): void { @mkdir(dirname($R . $p), 0755, true); file_put_contents($R . $p, $body); };
$mk('/etc/httpd/conf/httpd.conf', "IncludeOptional conf.d/*.conf\nCustomLog logs/access_log combined\n");
$mk('/etc/httpd/conf.d/sites.conf',
    "<VirtualHost *:80>\n ServerName site.example\n DocumentRoot /srv/site\n CustomLog /srv/logs/site-access.log combined\n</VirtualHost>\n"
  . "<VirtualHost *:80>\n ServerName inner.example\n DocumentRoot /srv/site/inner\n</VirtualHost>\n"
  . "<VirtualHost *:80>\n ServerName shop.example\n DocumentRoot /opt/shop/public\n</VirtualHost>\n"
  . "<VirtualHost *:80>\n ServerName top.example\n DocumentRoot /srv\n</VirtualHost>\n"
  . "<VirtualHost *:80>\n ServerName home.example\n DocumentRoot $sb/home/alice/public_html\n</VirtualHost>\n");
foreach (['/srv/site/inner', '/opt/shop/public', '/srv/logs'] as $d) { @mkdir($R . $d, 0755, true); }
@mkdir("$sb/home/alice/public_html", 0755, true);
@mkdir("$R$sb/home/alice/public_html", 0755, true);

SiteInventory::setRoot($R);
SiteInventory::setCacheFile("$sb/lroot-inventory.json");
SiteInventory::setCpanelUsersDir("$R/var/cpanel/users");
SiteInventory::setUserdataDir("$R/var/cpanel/userdata");
SiteLogs::setRoot($R);
Scanner::setCpanelUsersDir("$R/var/cpanel/users");
Database::setSetting('scan_paths', "$sb/home");
t_eq('vhosts', SiteInventory::source(), 'precondition: a plain Linux server, sites from the vhosts');

// ── scan roots ───────────────────────────────────────────────────────────────
$extra = method_exists("SiteInventory", "extraRoots") ? SiteInventory::extraRoots(["$sb/home"]) : [];
t_eq(['/opt/shop/public', '/srv/site'], $extra,
     'site roots outside the scan paths: /srv/site and /opt/shop/public; /srv/site/inner once, inside /srv/site; '
   . '/srv (a top-level folder) never; the site in /home not twice');

$full = Scanner::resolveScanPaths('full')['paths'];
t_ok(in_array('/srv/site', $full, true) && in_array("$sb/home", $full, true),
     'a full scan walks the scan paths AND the site at /srv/site, which no scan reached before');
$sched = Scanner::resolveScanPaths('full', "$sb/home")['paths'];
t_ok(in_array('/srv/site', $sched, true), 'the scheduler (which passes every scan path) gets the site roots too');
$quick = Scanner::resolveScanPaths('quick', "$sb/home")['paths'];
t_ok(in_array('/srv/site', $quick, true), 'so does a scheduled quick scan');
$one = Scanner::resolveScanPaths('full', "$sb/home/alice")['paths'];
t_eq(["$sb/home/alice"], $one, 'a scan of one chosen folder stays that folder');

// ── web-shell requests from plain-Linux logs ─────────────────────────────────
$inert = "<?php echo 1;\n";
$shell = "$R/srv/site/wp-content/uploads/x8f3a.php";
$other = "$R/opt/shop/public/up/y.php";
foreach ([$shell, $other] as $f) { @mkdir(dirname($f), 0755, true); file_put_contents($f, $inert); }
WebShellRequests::$judge = function (array $files) use ($shell, $other) {
    $o = [];
    foreach ($files as $f) { if ($f === $shell || $f === $other) { $o[$f] = 'SG.WP.alfa_web_shell'; } }
    return $o;
};
WebShellRequests::$backend = 'csf';
putenv('SG_DOMLOG_DIR=' . "$sb/no-domlogs");
$now = time();
$line = function (string $ip, string $path) use ($now): string {
    return $ip . ' - - [' . date('d/M/Y:H:i:s O', $now - 30) . '] "POST ' . $path . ' HTTP/1.1" 200 12 "-" "x"' . "\n";
};
$mk('/srv/logs/site-access.log', $line('203.0.113.10', '/wp-content/uploads/x8f3a.php'));
$mk('/etc/httpd/logs/access_log', $line('203.0.113.11', '/up/y.php'));
$mk('/var/log/httpd/access_log', $line('203.0.113.11', '/up/y.php'));
Database::setSetting('webshell_block', 'report');
Database::query("DELETE FROM settings WHERE key = 'webshell_log_state'");
$fw = new class extends Firewall {
    public $calls = [];
    public function blockIP(string $ip, string $reason = '', bool $permanent = false, int $ttl = 86400, bool $force = false, string $source = 'manual'): array
    { $this->calls[] = $ip; return ['success' => true]; }
};
$r = WebShellRequests::run(null, $fw);
t_ok($r['logs'] >= 2, 'plain Linux: the site\'s own log and the server-wide log are read (before: no log at all)');
t_ok(in_array($shell, $r['malicious'], true), 'the POST to the shell in /srv/site, from the site\'s own log, is found');
t_ok(in_array($other, $r['malicious'], true), 'and the one in a server-wide log is matched to the site that holds the file');
t_eq('', $r['error'], 'and it is not reported as "no readable logs"');
