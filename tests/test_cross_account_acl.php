<?php
/**
 * SERV-90 findings 40 and 41 (Shakaal 2, 2026-12-18): the page said
 * "protected by its folder" for wp-config.php files another account could
 * really read.
 *
 * 40: the folders above a file were judged by mode bits alone. `setfacl
 *     u:bob:x` on public_html (0750, group nobody) let bob `cat` three
 *     wp-config.php files the page called protected.
 * 41: the web server's user was counted only under DSO. The link attack is
 *     Apache following a link as that user, whatever runs PHP, so with
 *     public_html 0750:nobody and wp-config 644 it reads the file under
 *     PHP-FPM too, and the page said "protected".
 *
 * Here: the access-list arithmetic (acl(5)) on getfacl -n lines, and the
 * source shape. Real accounts, setfacl and runuser are in test_cross_account
 * (docker, root).
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/CrossAccount.php';

$owner = 1001; $ogid = 99; $bob = 1002; $bobG = [1002 => true];
$pub = ['user::rwx', 'user:1002:--x', 'group::r-x', 'mask::r-x', 'other::---'];
t_eq(true, CrossAccount::aclPermits($pub, $bob, $bobG, $owner, $ogid, 1), 'c5/c6: public_html 0750 with u:bob:x lets bob through: not "protected by its folder"');
t_eq(false, CrossAccount::aclPermits(['user::rwx', 'user:1002:--x', 'group::r-x', 'mask::r--', 'other::---'], $bob, $bobG, $owner, $ogid, 1),
     'a mask without x takes the named entry away again');
t_eq(false, CrossAccount::aclPermits(['user::rwx', 'user:1003:--x', 'group::r-x', 'mask::r-x', 'other::---'], $bob, $bobG, $owner, $ogid, 1),
     'an entry for someone else does not let bob in');
t_eq(true, CrossAccount::aclPermits(['user::rwx', 'group::r-x', 'group:1002:--x', 'mask::r-x', 'other::---'], $bob, $bobG, $owner, $ogid, 1),
     'a named group bob is in lets him through');
t_eq(false, CrossAccount::aclPermits(['user::rwx', 'group::---', 'group:1002:r--', 'mask::rwx', 'other::--x'], $bob, $bobG, $owner, $ogid, 1),
     'a group entry that matches but does not grant is a refusal, even when other would');
t_eq(null, CrossAccount::aclPermits(['user::rwx', 'group::r-x', 'other::---'], $bob, $bobG, $owner, $ogid, 1),
     'a folder with no access list leaves the decision to the mode bits');
t_eq(true, CrossAccount::aclPermits(['# file: x', 'user::rwx', 'user:1002:--x\t#effective:--x', 'group::r-x', 'mask::r-x', 'other::---'], $bob, $bobG, $owner, $ogid, 1),
     'getfacl comments and headers are ignored');

$src = (string) file_get_contents($repo . '/backend/lib/CrossAccount.php');
$judge = t_fn_body($src, 'judge', 'php');
t_ok($judge !== '' && strpos($judge, "defaultHandler() !== 'dso'") === false && strpos(t_fn_body($src, 'webUid', 'php'), "'dso'") === false,
     '41: the web server user is a reader under every PHP handler, not only DSO');
t_contains(t_fn_body($src, 'closedParent', 'php'), 'self::dirAcl(', '40: a folder shut by its mode is asked for its access list');
t_contains($judge, "'verdict' => 'unknown'", 'a folder list that cannot be read is "could not be determined", never protected');
