<?php
/**
 * Country lookups are local, from DB-IP Lite; ip-api.com is gone (SERV-100).
 *
 * Every reputation check asked ip-api.com for the country and the ASN, over
 * plain HTTP with the address (often a real visitor's) in the URL, on a free
 * service whose terms forbid commercial use; it was on by default. Decided 14
 * Dec 2026: a local country database. DB-IP's IP to Country Lite is CC BY 4.0
 * (commercial use allowed with attribution, shown in the panel), monthly, and
 * is fetched over HTTPS by the reputation job when over 35 days old. The ASN
 * is no longer looked up. Documentation addresses (RFC 5737/3849) only.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
$sb = str_replace('\\', '/', $ctx['sandbox']);
foreach (['backend/lib', 'backend/cron', 'backend/api', 'backend/daemon', 'frontend/js'] as $d) {
    foreach (glob("$repo/$d/*.{php,py,js}", GLOB_BRACE) ?: [] as $f) {
        t_ok(!preg_match('#ip-api\.com/#i', (string) file_get_contents($f)), basename($f) . ' does not call ip-api.com');
    }
}
putenv("SG_GEO_DIR=$sb/geo");
$src = "$sb/src"; @mkdir($src, 0755, true);
$csv = "192.0.2.0,192.0.2.255,CA\n198.51.100.0,198.51.100.127,BR\n198.51.100.128,198.51.100.255,ZZ\n2001:db8::,2001:db8::ffff,DE\n";
$ym = gmdate('Y-m');
file_put_contents("$src/dbip-country-lite-$ym.csv.gz", gzencode($csv));
putenv("SG_GEO_BASE=file://$src");
t_eq('', GeoCountry::lookup('192.0.2.7'), 'with no table yet a lookup is unknown, never a guess');
t_eq('updated', GeoCountry::refreshIfStale(), 'the first refresh builds the table');
t_eq('CA', GeoCountry::lookup('192.0.2.7'), 'an IPv4 address in a range gets its country');
t_eq('BR', GeoCountry::lookup('198.51.100.127'), 'the last address of a range is in it');
t_eq('', GeoCountry::lookup('198.51.100.200'), 'ZZ (no country) is unknown');
t_eq('', GeoCountry::lookup('203.0.113.1'), 'an address in no range is unknown');
t_eq('DE', GeoCountry::lookup('2001:db8::10'), 'IPv6 is looked up too');
t_eq('current', GeoCountry::refreshIfStale(), 'a fresh table is not fetched again');
touch("$sb/geo/country-v4.bin", time() - 40 * 86400);
unlink("$src/dbip-country-lite-$ym.csv.gz");
file_put_contents("$src/dbip-country-lite-" . gmdate('Y-m', strtotime('first day of last month')) . '.csv.gz', gzencode("192.0.2.0,192.0.2.255,FR\n"));
Database::setSetting('geo_country_tried', '0');
t_eq('updated', GeoCountry::refreshIfStale(), 'a stale table is refreshed, from last month\'s file early in a month');
t_eq('FR', GeoCountry::lookup('192.0.2.7'), 'and the new data is used');
touch("$sb/geo/country-v4.bin", time() - 40 * 86400);
file_put_contents("$src/dbip-country-lite-" . gmdate('Y-m', strtotime('first day of last month')) . '.csv.gz', gzencode("192.0.2.128,192.0.2.255,US\n192.0.2.0,192.0.2.10,US\n"));
Database::setSetting('geo_country_tried', '0');
t_contains(GeoCountry::refreshIfStale(), 'failed', 'a file with rows out of order is refused');
t_eq('FR', GeoCountry::lookup('192.0.2.7'), 'and the old table stays in use');
t_eq('waiting', GeoCountry::refreshIfStale(), 'a failed refresh is not retried within the day');
$rep = new IPReputation();
$m = new ReflectionMethod('IPReputation', 'getCountry'); $m->setAccessible(true);
t_eq('FR', $m->invoke($rep, '192.0.2.7'), 'the reputation check takes its country from the local table');
t_contains((string) file_get_contents("$repo/frontend/js/app.js"), 'IP Geolocation by DB-IP', 'the panel credits DB-IP, as its licence requires');
t_contains((string) file_get_contents("$repo/backend/cron/scheduler.php"), 'GeoCountry::refreshIfStale()', 'the reputation job refreshes the table');
