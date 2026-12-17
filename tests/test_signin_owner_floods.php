<?php
/**
 * CRITICAL tier — the sign-in limit never locks the owner out, under floods.
 *
 * 16 Dec 2026 (4.41.0 candidate): one count per user name, shared by every new
 * address, let a single bot that guessed again as each wait ended keep the owner
 * out from anywhere new: not in after 30 minutes (31 tries), 51 tries with five
 * bot addresses. Fixed in 86a927a (per address and per /24, IPv6 /48).
 *
 * Every bot here honours Retry-After exactly and guesses again the second its
 * wait ends (the worst case for the owner); the owner retries the same way.
 * Also bounds what a flood is allowed: one address, and one /24, stay slow.
 *
 * Known and accepted (Shakaal 2026-12-16): an owner on the SAME /24 (/48) as a
 * bot that never stops can be held; his known addresses and the SSH tunnel
 * still get in, which is asserted below.
 */
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/SignInLimit.php';

$now = 1900000000;
SignInLimit::$clock = function () use (&$now) { return $now; };

/** Bots flood for $dur seconds; the owner arrives at $at from $owner. */
$flood = function (array $bots, string $owner, int $at, int $dur) use (&$now) {
    SignInLimit::clear(); $now += 100000; $start = $now;
    $next = array_fill_keys($bots, 0); $oat = $now + $at; $in = null; $tries = 0; $allowed = 0;
    for ($s = 0; $s < $dur; $s++) {
        foreach ($bots as $b) {
            if ($now >= $next[$b]) { $w = SignInLimit::claim($b, 'owner'); if ($w === 0) { $allowed++; } $next[$b] = $now + max(1, $w); }
        }
        if ($in === null && $now >= $oat) {
            $tries++; $w = SignInLimit::claim($owner, 'owner');
            if ($w === 0) { $in = $now - $oat; SignInLimit::succeeded($owner, 'owner'); } else { $oat = $now + $w; }
        }
        $now++;
    }
    return ['in' => $in, 'tries' => $tries, 'per_min' => $allowed / ($dur / 60)];
};
$spread = function (int $n) { $a = []; for ($i = 0; $i < $n; $i++) { $a[] = (11 + intdiv($i, 250)) . '.' . ($i % 250) . '.7.9'; } return $a; };
$one24  = function (int $n) { $a = []; for ($i = 1; $i <= $n; $i++) { $a[] = "203.0.113.$i"; } return $a; };

foreach ([
    ['one bot address',                ['203.0.113.9']],
    ['five bots in five /24s',          $spread(5)],
    ['250 bots in one /24',             $one24(250)],
    ['500 bots in 500 different /24s',  $spread(500)],
] as $case) {
    $r = $flood($case[1], '198.51.100.7', 600, 1800);
    t_eq(0, $r['in'], "{$case[0]}, bots never stop: the owner from a NEW address gets in at his first try");
}
$v6 = []; for ($i = 1; $i <= 20; $i++) { $v6[] = "2001:db8:1:$i::5"; }
$r = $flood($v6, '2001:db8:2::9', 600, 1800);
t_eq(0, $r['in'], 'IPv6: 20 bots in one /48, the owner from another /48 gets in at once');

// What a flood is allowed: one address and one network stay slow.
$r = $flood(['203.0.113.9'], '198.51.100.7', 600, 1800);
t_ok($r['per_min'] <= 2.0, sprintf('one address that never stops gets at most ~1 guess a minute (%.1f/min)', $r['per_min']));
$r = $flood($one24(250), '198.51.100.7', 600, 1800);
t_ok($r['per_min'] <= 3.0, sprintf('250 addresses in one /24 together get at most a few guesses a minute (%.1f/min)', $r['per_min']));

// The ways in that must always work, whatever the flood.
SignInLimit::clear(); SignInLimit::succeeded('203.0.113.200', 'owner');
for ($i = 1; $i <= 60; $i++) { SignInLimit::claim("203.0.113.$i", 'owner'); $now++; }
t_eq(0, SignInLimit::claim('203.0.113.200', 'owner'), 'an address the owner signed in from before is not held by its flooded /24');
t_eq(0, SignInLimit::claim('uid:0', 'owner'), 'the SSH tunnel (root, told apart by the kernel) is never held');
for ($i = 0; $i < 40; $i++) { SignInLimit::claim('uid:1001', 'owner'); $now++; }
t_eq(0, SignInLimit::claim('uid:0', 'owner'), 'a site user on the server failing through the tunnel does not hold root');
SignInLimit::clear();
t_eq(0, SignInLimit::waiting(), '`serverscrub signin-limit clear` forgets every wait');
SignInLimit::$clock = null;
