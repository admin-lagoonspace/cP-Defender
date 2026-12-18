<?php
/**
 * A not-malware verdict carries to the same bytes at the same place on another site.
 *
 * Prod, 16 Dec 2026: GoDaddy's SSO mu-plugin, wp-content/mu-plugins/sso.php,
 * was marked not malware on three sites and reported again on a fourth with
 * the SAME sha256. Verdicts were keyed on (full path, hash), and the full path
 * differs by account name. They now cover the same hash at the same
 * site-relative path (from wp-content/, wp-admin/ or wp-includes/, else from
 * the account's home) under any /homeN/<user>/. Still never by hash alone:
 * the same bytes in uploads/, or outside /home, are judged again, because
 * where a file lives is part of what makes it benign. The monitor mirrors it
 * (tests/test_verdict_carries_same_place.py).
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$h = hash('sha256', "<?php /* GoDaddy SSO, synthetic */\n");
$h2 = hash('sha256', "<?php /* other bytes */\n");
foreach (['/home/alpha/public_html/wp-content/mu-plugins/sso.php', '/home/beta/public_html/wp-content/mu-plugins/sso.php',
          '/home2/gamma/site.test/wp-content/mu-plugins/sso.php'] as $p) {
    Database::query("INSERT INTO file_verdicts (file_path, sha256, verdict, created_by) VALUES (?, ?, 'not_malware', 't')", [$p, $h]);
}

$fourth = '/home/delta/public_html/wp-content/mu-plugins/sso.php';
t_ok(Verdicts::isCleared($fourth, $h), 'the fourth site\'s sso.php, same bytes, same place: covered by the verdict on the other three');
t_eq('/home/alpha/public_html/wp-content/mu-plugins/sso.php', Verdicts::covering($fourth, $h)['carried_from'] ?? null, 'and the covering verdict says where it came from');
t_ok(Verdicts::isCleared('/home3/eps/addon.test/blog/wp-content/mu-plugins/sso.php', $h), 'also in an addon domain or a subfolder install, on another /homeN');
t_ok(!Verdicts::isCleared($fourth, $h2), 'other bytes at that place: reported (a replaced sso.php does not inherit the clearance)');
t_ok(!Verdicts::isCleared('/home/delta/public_html/wp-content/uploads/sso.php', $h), 'the same bytes in uploads/: judged again, the place is part of the verdict');
t_ok(!Verdicts::isCleared('/home/delta/public_html/wp-content/mu-plugins/sub/sso.php', $h), 'the same bytes one folder deeper: judged again');
t_ok(!Verdicts::isCleared('/tmp/home/delta/public_html/wp-content/mu-plugins/sso.php', $h), 'outside /homeN: never carried');
t_ok(!Verdicts::isCleared('/home/delta/public_html/x/../wp-content/mu-plugins/sso.php', $h), 'a path with ../ never matches');
t_ok(!Verdicts::isCleared($fourth, null) && !Verdicts::isCleared($fourth, ''), 'no hash, no verdict');

Database::query("INSERT INTO file_verdicts (file_path, sha256, verdict, created_by) VALUES (?, ?, 'not_malware', 't')", ['/home/alpha/public_html/old.php', $h2]);
t_ok(Verdicts::isCleared('/home/beta/public_html/old.php', $h2), 'outside WordPress the place is the path from the account home');
t_ok(!Verdicts::isCleared('/home/beta/public_html/sub/old.php', $h2), 'and only that path');

$t = ThreatStore::record(['file_path' => $fourth, 'threat_name' => 'php_in_mu_plugins', 'threat_type' => 'webshell',
                          'severity' => 'high', 'status' => 'active', 'hash' => $h]);
t_eq(null, $t, 'the scanner records nothing for the fourth site: no row, so no policy action either');
$t = ThreatStore::record(['file_path' => $fourth, 'threat_name' => 'php_in_mu_plugins', 'threat_type' => 'webshell',
                          'severity' => 'high', 'status' => 'active', 'hash' => $h2]);
t_ok($t !== null, 'while different bytes there are still recorded');

$idx = Database::fetchAll("PRAGMA index_list(file_verdicts)");
t_ok(in_array('idx_verdict_sha', array_column($idx, 'name'), true), 'the hash lookup has an index (it runs for every finding)');
