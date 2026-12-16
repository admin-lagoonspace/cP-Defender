<?php
/**
 * A site sent to a gambling domain while its owner can still sign in.
 *
 * Production, 5 Dec 2026 04:18: the site's .htaccess was rewritten to pass
 * wp-admin, wp-login.php, wp-content, wp-includes and wp-json through with
 * [L], then "RewriteRule ^ https://<other domain> [R=302,L]": every visitor
 * went to a gambling site, the owner saw a working dashboard. Beside it, 24
 * static HTML pages titled "NAGAWIN Game Online x ..." with hidden
 * (display:none) toto/togel link blocks. 4.40.3 found neither.
 *
 * Both are reported, never removed (an owner may move domains on purpose; the
 * pages are the customer's files). The redirect is high when its target is on
 * none of the account's domains, medium when the account's domains could not
 * be read, and not reported when the target is the account's own.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$users = $ctx['sandbox'] . '/redir-cpusers';
@mkdir($users, 0700, true);
file_put_contents("$users/acct", "DNS=owner-site.test\nDNS1=owner-shop.test\nDNS2=sub.owner-site.test\nUSER=acct\n");
Heuristics::setCpanelUsersDir($users);
putenv('SG_CPUSERS_DIR=' . $users);

$wp = "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\n"
    . "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n";
$away = function (string $to) use ($wp): string {
    return "RewriteEngine On\nRewriteRule ^wp-admin - [L]\nRewriteRule ^wp-login\\.php$ - [L]\nRewriteRule ^wp-content - [L]\n"
         . "RewriteRule ^wp-includes - [L]\nRewriteRule ^wp-json - [L]\nRewriteRule ^ https://$to/ [R=302,L]\n" . $wp;
};
$cond = "RewriteEngine On\nRewriteCond %{REQUEST_URI} !^/wp-admin\nRewriteCond %{REQUEST_URI} !^/wp-login\\.php\n"
      . "RewriteCond %{REQUEST_URI} !^/wp-json\nRewriteRule ^(.*)$ https://win-777-gacor.test/\$1 [R=301,L]\n" . $wp;
$move = "RewriteEngine On\nRewriteCond %{HTTP_HOST} ^old-name\\.test$ [NC]\nRewriteRule ^(.*)$ https://new-name.test/\$1 [R=301,L]\n";
$https = "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]\n" . $wp;
$commented = "RewriteEngine On\n# RewriteRule ^wp-admin - [L]\n# RewriteRule ^wp-login\\.php$ - [L]\n# RewriteRule ^wp-content - [L]\n# RewriteRule ^ https://gamble.test/ [R=302,L]\n" . $wp;

$H = '/home/acct/public_html/.htaccess';
$who = function (string $path, string $c): array {
    $h = Heuristics::evaluate($path, $c, false);
    return [$h['name'] ?? null, $h['severity'] ?? null, !empty($h['report_only']) || $h === null];
};
t_eq(['site_redirect_away', 'high', true], $who($H, $away('nagawin-play.test')), 'the production shape, to a domain not on the account: high, reported, left in place');
t_eq(['site_redirect_away', 'high', true], $who($H, $cond), 'the same with RewriteCond exemptions and ^(.*)$: high, reported');
t_eq(['site_redirect_away', 'medium', true], $who('/home/nobody/public_html/.htaccess', $away('nagawin-play.test')),
     "the account's domains cannot be read: medium, not a claim that the target is foreign");
foreach (['owner-shop.test', 'www.owner-site.test', 'owner-site.test'] as $own) {
    t_eq([null, null, true], $who($H, $away($own)), "a redirect to the account's own $own is the owner's business: not reported");
}
foreach (['a domain move with no WordPress exemptions' => $move, 'the usual http to https rule' => $https,
          'WordPress alone' => $wp, 'the shape commented out' => $commented] as $what => $c) {
    t_eq([null, null, true], $who($H, $c), "$what: not reported");
}

// The monitor agrees: its .htaccess path (scan() -> site_redirect_away()).
$py = is_file($ctx['repo'] . '/python/python.exe') ? $ctx['repo'] . '/python/python.exe' : 'python3';
$cases = [[$H, $away('nagawin-play.test')], [$H, $cond], ['/home/nobody/public_html/.htaccess', $away('nagawin-play.test')],
          [$H, $away('owner-shop.test')], [$H, $https], [$H, $move], [$H, $commented]];
$jf = $ctx['sandbox'] . '/redir-cases.json'; $mf = $ctx['sandbox'] . '/redir-ask.py';
file_put_contents($jf, json_encode(array_map(function ($c) { return [$c[0], base64_encode($c[1])]; }, $cases)));
file_put_contents($mf, "import sys, os, json, base64, importlib.util\nos.environ['SG_ROOT'] = sys.argv[3]\nos.environ['SG_CPUSERS_DIR'] = sys.argv[4]\n"
    . "s = importlib.util.spec_from_file_location('m', sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
    . "print('JSON' + json.dumps([m.site_redirect_away(p, base64.b64decode(c)) for p, c in json.load(open(sys.argv[2]))]))\n");
$o = [];
exec(escapeshellarg($py) . ' ' . escapeshellarg($mf) . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon/monitor.py') . ' '
     . escapeshellarg($jf) . ' ' . escapeshellarg($ctx['sandbox']) . ' ' . escapeshellarg($users) . ' 2>&1', $o);
t_eq(['high', 'high', 'medium', null, null, null, null], json_decode(substr((string) end($o), 4), true),
     'the monitor judges the same seven .htaccess files the same way: ' . substr((string) end($o), 0, 60));
$mon = (string) file_get_contents($ctx['repo'] . '/backend/daemon/monitor.py');
t_ok(strpos($mon, "away = site_redirect_away(path, data)") !== false, "the monitor's .htaccess branch asks the redirect rule");
t_ok(in_array('site_redirect_away', Heuristics::PREVENT_REPORT, true), 'Prevent only reports the redirect, it never removes the .htaccess');

// The spam pages: hidden gambling link blocks.
$page = "<!DOCTYPE html><html><head><title>NAGAWIN Game Online x Hiburan Terbaik</title></head><body><h1>NAGAWIN</h1>"
      . "<div style=\"display:none\"><a href=\"https://ex.test/1\">situs toto</a> <a href=\"https://ex.test/2\">togel online</a></div></body></html>";
$hidden1 = "<html><body><p>Our bakery</p><div style=\"display: none\"><a href=\"https://ex.test/\">gacor</a></div></body></html>";
$visible = "<html><body><p>Lottery results</p><a href=\"https://ex.test/1\">toto results</a> <a href=\"https://ex.test/2\">togel</a></body></html>";
$tabs = "<html><body><div class=\"tab\" style=\"display:none\"><a href=\"#a\">Booking slot</a> <a href=\"#b\">Next slot</a></div></body></html>";
t_engines($ctx, [
    ['a spam page with a hidden toto/togel link block', '/home/acct/public_html/nagawin-game.html', $page, 'seo_gambling_hidden_links', 'medium'],
    ['one hidden gambling link', '/home/acct/public_html/bakery.html', $hidden1, null, null],
    ['visible lottery links', '/home/acct/public_html/lotto.html', $visible, null, null],
    ['hidden tabs that say "slot"', '/home/acct/public_html/book.html', $tabs, null, null],
]);
$h = Heuristics::evaluate('/home/acct/public_html/nagawin-game.html', $page, false);
t_ok(!empty($h['report_only']), "the spam page is reported, not removed: it is the customer's file");
