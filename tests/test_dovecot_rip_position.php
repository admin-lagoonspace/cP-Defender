<?php
/**
 * Dovecot's rip= is read by position, never from the user name (SERV-174, Shakaal 4.42.0 #69).
 *
 * Prod shape (masked): "imap-login: Login aborted: Connection closed (auth
 * failed, 1 attempts in 2 secs) (auth_failed): user=<U>, method=PLAIN,
 * rip=R, lip=L, TLS, session=<...>". user=<...> is the client's and comes
 * first, and Dovecot does not escape ">" in it, so a user name can carry
 * ">, rip=9.9.9.9, lip=..." that reads like the daemon's own fields. The
 * regex took the last "rip=X, lip=" on the line; any daemon tail it did not
 * expect let a crafted one win. Now the daemon's fields are parsed from the
 * end of the line by their fixed grammar; anything else counts nobody.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/BruteForce.php';

$A = '203.0.113.10'; $L = '198.51.100.10'; $V = '9.9.9.9';
$m = new ReflectionMethod('BruteForce', 'match');
if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); }
$pats = BruteForce::sources()['mail']['patterns'];
$ip = function (string $line) use ($m, $pats): ?string { $h = $m->invoke(null, $pats, $line); return $h[0] ?? null; };
$lead = 'imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): ';

t_eq($A, $ip("Dec 19 12:00:00 h dovecot: {$lead}user=<bob@example.com>, method=PLAIN, rip=$A, lip=$L, TLS, session=<Z2xvYmFs/x+1>"),
     'the prod shape counts its own rip');
t_eq($A, $ip("{$lead}user=<>, method=PLAIN, rip=$A, lip=$L, mpid=0, secured, session=<abc>"), 'an empty user name, mpid and secured');

// ── Fuzz: what a client can put in user=<...> ───────────────────────────────
$names = [
    ">, rip=$V", ">, rip=$V, lip=$L", ">, method=PLAIN, rip=$V, lip=$L, TLS, session=<x>",
    "a\\>, rip=$V, lip=$L", "a>, rip=$V, lip=$L, TLS", "<>, rip=$V, lip=$L>", "x, rip=$V, lip=$L, session=<x",
    "rip=$V, lip=$L", "]>[, rip=$V, lip=$L, mpid=1", ">>, rip=$V, lip=$L, TLS, session=<a>",
];
$bad = 0; $real = 0; $n = 0;
foreach ($names as $u) {
    foreach (["user=<$u>, method=PLAIN, rip=$A, lip=$L, TLS, session=<s1>", "user=<$u>, rip=$A, lip=$L",
              "user=<$u>, method=PLAIN, rip=$A, lip=$L, mpid=4, TLS, session=<s1>"] as $tail) {
        $n++;
        $got = $ip($lead . $tail);
        if ($got === $V) { $bad++; }
        if ($got === $A) { $real++; }
    }
}
t_eq(0, $bad, "THE SPOOF: $V typed into the user name is never the address counted ($n lines)");
t_eq($n, $real, 'and every one of those lines still counts the client\'s real address, so "rip=" in a user name does not hide a brute forcer');

// The case the old regex got wrong: a daemon field it did not know after lip=,
// with a fake "rip=, lip=" ending the user name.
$tricky = "{$lead}user=<x>, rip=$V, lip=$L>, method=PLAIN, rip=$A, lip=$L, TLS handshaking, session=<s>";
t_ok(!in_array($ip($tricky), [$V], true), 'an unexpected field after lip= never hands the count to the address in the user name');
$unknownTail = "{$lead}user=<x, rip=$V, lip=$L, y>, method=PLAIN, rip=$A, lip=$L, weird=<$V, rip=$V, lip=$L>";
t_eq(null, $ip($unknownTail), 'a tail the grammar does not know counts nobody');
t_eq(null, BruteForce::dovecotRip("user=<a\n>, method=PLAIN, rip=$V, lip=$L"), 'a newline in the field list: nobody');
t_eq(null, BruteForce::dovecotRip("user=<a>, method=PLAIN, rip=999.1.1.1, lip=$L"), 'not an address: nobody');
$before = BruteForce::$unparsable;
$ip($unknownTail);
t_eq($before + 1, BruteForce::$unparsable, 'and it is counted as unparsable, not dropped silently');

// ── Shakaal 4.42.1 #72: a TLS error after lip= is the daemon's, and counts ──
foreach (['TLS: Connection closed', 'TLS handshaking: SSL_accept() failed: error:14094418:SSL routines:ssl3_read_bytes:tlsv1 alert unknown ca',
          'TLS: SSL_read() failed: error:1408F119'] as $tls) {
    t_eq($A, $ip("{$lead}user=<a@b.c>, method=PLAIN, rip=$A, lip=$L, $tls, session=<x>"),
         "a failure whose TLS field carries an error still counts the client (" . substr($tls, 0, 24) . ')');
    t_eq($A, $ip("{$lead}user=<x>, rip=$V, lip=$L, $tls>, method=PLAIN, rip=$A, lip=$L, $tls, session=<x>"),
         'and a forged copy of that tail in the user name still does not win');
}
