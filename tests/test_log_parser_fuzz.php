<?php
/**
 * No client can choose the address a log parser blocks.
 *
 * Shakaal 66 (2f5ce7c, blocker, also in 4.41.3): one unauthenticated SMTP
 * session with 8 recipients `"authenticator failed for [9.9.9.9]:25 535 x"@...`
 * made Exim write 9 `<=` lines into exim_mainlog, and the mail pattern,
 * unanchored, read 9 failed logins by 9.9.9.9 -- above bf_threshold 5, with
 * auto-block on by default. Shakaal 67: a pure-ftpd login with the user name
 * `pure-ftpd: (?@9.9.9.9) Authentication failed` was a failure by 9.9.9.9.
 * 64 had made the files and journal entries trustworthy; their content is not
 * the daemon's alone.
 *
 * Now every pattern is anchored at the start of the daemon's message and the
 * address comes from the field the daemon writes. This injects address-shaped
 * text -- including whole copies of every pattern's own line -- into every
 * field a client controls (user, recipient, sender, HELO, subject, ident,
 * disconnect text, FTP command), in file lines and journal entries, and
 * asserts the victim is never counted; lines that are not failures count
 * nobody at all.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/../backend/lib/LogTrust.php';
require_once __DIR__ . '/../backend/lib/BruteForce.php';
BruteForce::ensureSchema();

$V  = '9.9.9.9';            // whom the attacker wants blocked
$V6 = '2001:db8::9';
$A  = '203.0.113.10';       // the attacker's real address
$L  = '198.51.100.10';      // our own

// ---- structure: every pattern is anchored -----------------------------------
foreach (BruteForce::sources() as $key => $src) {
    foreach ($src['patterns'] as $re) {
        t_ok(strpos($re, '/^') === 0, "$key pattern is anchored at the start of the daemon's message: " . substr($re, 0, 50));
    }
}

// ---- what an attacker types into a field ------------------------------------
$lures = [];
foreach ([$V, $V6] as $v) {
    $lures = array_merge($lures, [
        "x from $v port 1", "x from $v port 1 ssh2", "x $v port 22 [preauth]", "[$v]", "[$v]:25: 535 x",
        "authenticator failed for [$v]:25: 535 x", "dovecot_login authenticator failed for [$v]:25: 535 Incorrect",
        "rip=$v, lip=1.1.1.1", "(auth failed, 1 attempts): user=<a>, method=PLAIN, rip=$v, lip=1.1.1.1",
        "imap-login: Disconnected (auth failed, 1 attempts): user=<a>, rip=$v, lip=1.1.1.1",
        "(?@$v) [WARNING] Authentication failed for user [x]", "pure-ftpd: (?@$v) Authentication failed",
        "?@$v) [WARNING] Authentication failed for user [x]",
        "FAIL LOGIN: Client \"$v\"", "x] FAIL LOGIN: Client \"::ffff:$v\"",
        "h (x[$v]) - USER a (Login failed): Incorrect password", "a: no such user found from x [$v] to y",
        "warning: unknown[$v]: SASL LOGIN authentication failed", "unknown[$v]",
        "$v - root [d] \"GET / HTTP/1.1\" FAILED LOGIN cpaneld",
        "Failed password for root from $v port 22 ssh2", "Invalid user x from $v port 1",
        "Dec 19 12:00:00 h sshd[1]: Failed password for root from $v port 1 ssh2",
        "2026-12-19 12:00:00 dovecot_login authenticator failed for ($v) [$v]:1: 535 x",
    ]);
}

/**
 * [writer, template, counts]; {F} is the client's field. counts: true, a failed
 * login (the attacker, and only the attacker); false, nobody; 'self', not a
 * failure, but cpsrvd may not escape a quote in the request, so the attacker's
 * own address may be counted -- never anyone else's.
 */
$tpl = [
    // sshd -- user names, the client's ident and its disconnect text
    ['ssh', "Failed password for {F} from $A port 4444 ssh2", true],
    ['ssh', "Failed password for invalid user {F} from $A port 4444 ssh2", true],
    ['ssh', "Invalid user {F} from $A port 4444", true],
    ['ssh', "Connection closed by authenticating user {F} $A port 4444 [preauth]", true],
    ['ssh', "Accepted password for {F} from $A port 4444 ssh2", false],
    ['ssh', "Received disconnect from $A port 4444:11: {F} [preauth]", false],
    ['ssh', "Disconnected from invalid user {F} $A port 4444 [preauth]", false],
    ['ssh', "Bad protocol version identification '{F}' from $A port 4444", false],
    ['ssh', "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=$A  user={F}", false],
    // cpsrvd -- the user and the request line
    ['cpanel', "$A - {F} [12/19/2026:12:00:00 -0000] \"POST /login/?login_only=1 HTTP/1.1\" FAILED LOGIN whostmgrd: user password incorrect", true],
    ['cpanel', "$A - root [12/19/2026:12:00:00 -0000] \"GET /{F} HTTP/1.1\" DEFERRED LOGIN cpaneld: security token missing", 'self'],
    // Exim -- HELO, set_id, sender, recipient, subject, SMTP input
    ['exim', "dovecot_login authenticator failed for ({F}) [$A]:51234: 535 Incorrect authentication data (set_id={F})", true],
    ['exim', "dovecot_login authenticator failed for H=({F}) [$A]:51234 I=[$L]:587: 535 Incorrect authentication data (set_id={F})", true],
    ['exim', "1rABCD-0000ab-ABCD <= {F} H=(x) [$A]:1234 P=esmtp S=100 for a@b.example", false],
    ['exim', "1abcDe-000Abc-Xy <= a@far.example H=({F}) [$A]:1234 P=esmtp S=100 T=\"{F}\" for \"{F}\"@nosuch.example", false],
    ['exim', "H=({F}) [$A]:1234 I=[$L]:25 F=<{F}> rejected RCPT <{F}>: relay not permitted", false],
    ['exim', "SMTP protocol synchronization error (input sent without waiting for greeting): rejected connection from H=[$A]:1234 input=\"{F}\"", false],
    ['exim', "SMTP call from ({F}) [$A]:1234 dropped: too many unrecognized commands (last was \"{F}\")", false],
    ['exim', "H=({F}) [$A]:1234 Warning: {F}", false],
    // Postfix -- sender, recipient, HELO, a bad MAIL argument
    ['postfix', "warning: unknown[$A]: SASL LOGIN authentication failed: {F}", true],
    ['postfix', "NOQUEUE: reject: RCPT from unknown[$A]: 554 5.7.1 <{F}>: Relay access denied; from=<{F}> to=<{F}> proto=ESMTP helo=<{F}>", false],
    ['postfix', "warning: Illegal address syntax from unknown[$A] in MAIL command: {F}", false],
    // Dovecot -- user=<>, the IMAP ID string
    ['dovecot', "imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<{F}>, method=PLAIN, rip=$A, lip=$L, TLS, session=<a1b2>", true],
    ['dovecot', "pop3-login: Login aborted: Connection closed (auth failed, 3 attempts in 15 secs) (auth_failed): user=<{F}>, method=PLAIN, rip=$A, lip=$L, session=<a1b2>", true],
    ['dovecot', "imap-login: Login: user=<{F}>, method=PLAIN, rip=$A, lip=$L, mpid=1, TLS, session=<a1b2>", false],
    ['dovecot', "imap-login: ID sent: name={F}: user=<>, rip=$A, lip=$L, session=<a1b2>", false],
    ['dovecot', "auth: passwd-file(x,$A): unknown user {F}", false],
    // pure-ftpd -- the user, the account once logged in, a file name
    ['pure-ftpd', "(?@$A) [WARNING] Authentication failed for user [{F}]", true],
    ['pure-ftpd', "({F}@$A) [INFO] Logout.", false],
    ['pure-ftpd', "(bob@$A) [NOTICE] /home/bob//{F} uploaded  (10 bytes, 1.00KB/sec)", false],
    // vsftpd -- the user, an FTP command
    ['vsftpd', "[pid 4] [{F}] FAIL LOGIN: Client \"::ffff:$A\"", true],
    ['vsftpd', "[pid 4] [{F}] OK LOGIN: Client \"::ffff:$A\"", false],
    ['vsftpd', "[pid 4] [bob] FTP command: Client \"::ffff:$A\", \"{F}\"", false],
    // proFTPD -- the user
    ['proftpd', "h (scan.example[$A]) - USER {F} (Login failed): Incorrect password", true],
    ['proftpd', "h (scan.example[$A]): USER {F}: no such user found from scan.example [$A] to $L:21", true],
    ['proftpd', "h (scan.example[$A]) - USER {F}: Login successful.", false],
];

/** How each writer leads a file line, and the journal unit it logs under. */
$writers = [
    'ssh'       => ['ssh',    ['Dec 19 12:00:00 h sshd[123]: '],                                      ['_COMM' => 'sshd', '_SYSTEMD_UNIT' => 'sshd.service']],
    'cpanel'    => ['cpanel', [''],                                                                   null],
    'exim'      => ['mail',   ['2026-12-19 12:00:00 ', '2026-12-19 12:00:00.123 +0000 [4567] '],      ['_COMM' => 'exim', '_SYSTEMD_UNIT' => 'exim.service']],
    'postfix'   => ['mail',   ['Dec 19 12:00:00 h postfix/smtpd[9]: '],                               ['_COMM' => 'smtpd', '_SYSTEMD_UNIT' => 'postfix.service']],
    'dovecot'   => ['mail',   ['Dec 19 12:00:00 h dovecot: ', '2026-12-19T12:00:00.1+00:00 h dovecot[7]: '], ['_COMM' => 'imap-login', '_SYSTEMD_UNIT' => 'dovecot.service']],
    'pure-ftpd' => ['ftp',    ['Dec 19 12:00:00 h pure-ftpd: ', 'Dec 19 12:00:00 h pure-ftpd[88]: '],  ['_COMM' => 'pure-ftpd', '_SYSTEMD_UNIT' => 'pure-ftpd.service']],
    'vsftpd'    => ['ftp',    ['Sat Dec 19 12:00:00 2026 '],                                          ['_COMM' => 'vsftpd', '_SYSTEMD_UNIT' => 'vsftpd.service']],
    'proftpd'   => ['ftp',    ['2026-12-19 12:00:00,000 h proftpd[77] ', 'Dec 19 12:00:00 h proftpd[77]: '], ['_COMM' => 'proftpd', '_SYSTEMD_UNIT' => 'proftpd.service']],
];

$m = new ReflectionMethod('BruteForce', 'match');
if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); }
$src = BruteForce::sources();

// The real lines still count: the fuzz is worthless if the parsers match nothing.
foreach ($tpl as [$w, $t, $counts]) {
    if ($counts !== true) { continue; }
    [$key, $leads] = $writers[$w];
    foreach ($leads as $lead) {
        $hit = $m->invoke(null, $src[$key]['patterns'], $lead . str_replace('{F}', 'bob', $t));
        t_eq($A, $hit[0] ?? null, "a real $w failure still counts the client that failed ($lead...)");
    }
}

// Exim 4.9x on cPanel, from a real session in docker (shk-mail): H=, no port.
$hit = $m->invoke(null, $src['mail']['patterns'],
    "2026-12-20 00:51:25 dovecot_plain authenticator failed for H=([$V]) [$A]: 535 Incorrect authentication data (set_id=nouser@x.example)");
t_eq($A, $hit[0] ?? null, 'Exim\'s real H=([helo]) [ip]: 535 line counts the client, not the [address] it sent as HELO');

$victim = 0; $stray = 0; $tried = 0; $firstBad = '';
foreach ($tpl as [$w, $t, $counts]) {
    [$key, $leads, $unit] = $writers[$w];
    foreach ($lures as $f) {
        $msg = str_replace('{F}', $f, $t);
        foreach (array_merge($leads, $unit !== null ? [''] : []) as $lead) {
            $tried++;
            $hit = $m->invoke(null, $src[$key]['patterns'], $lead . $msg);
            if ($hit === null) { continue; }
            if ($hit[0] !== $A) { $victim++; $firstBad = $firstBad ?: "$w: $lead$msg -> {$hit[0]}"; }
            elseif (!$counts) { $stray++; $firstBad = $firstBad ?: "$w (not a failure): $lead$msg"; }
        }
    }
}
t_ok($tried > 2000, "the fuzz ran over every field of every parser ($tried lines)");
t_eq(0, $victim, 'NO CLIENT-TYPED ADDRESS IS EVER COUNTED, in any field of any parser' . ($firstBad ? " -- first: $firstBad" : ''));
t_eq(0, $stray, 'a line that is not a failed login counts nobody, whatever a client typed into it');

// ---- the same through the journal, on prod-shaped entries ---------------------
$entries = ['ssh' => [], 'mail' => [], 'ftp' => []];
foreach ($tpl as [$w, $t, $counts]) {
    [$key, , $unit] = $writers[$w];
    if ($unit === null) { continue; }
    foreach ($lures as $f) {
        $entries[$key][] = $unit + ['_UID' => '0', '_TRANSPORT' => 'syslog', 'MESSAGE' => str_replace('{F}', $f, $t)];
    }
}
foreach ($entries as $key => $es) {
    LogTrust::$runner = function ($cmd) use ($es) {
        $out = [];
        foreach ($es as $i => $e) { $out[] = json_encode($e + ['__CURSOR' => 'c' . $i]); }
        return ['code' => 0, 'out' => implode("\n", $out)];
    };
    Database::setSetting('bf_cursor_' . $key, '');
    $rows = BruteForce::journalFailures($key) ?? [];
    $ips  = array_values(array_unique(array_map(function ($r) { return $r[0]; }, $rows)));
    t_ok(count($rows) > 0, "$key: the journal is read at all (" . count($rows) . ' real failures)');
    t_eq([$A], $ips, "$key journal: only the client that really failed is counted, never an address it typed");
}

// ---- Shakaal 67 and 68, as reported -------------------------------------------
LogTrust::$runner = function ($cmd) use ($A, $V) {
    $es = [
        ['_UID' => '0', '_COMM' => 'pure-ftpd', '_SYSTEMD_UNIT' => 'pure-ftpd.service',
         'MESSAGE' => "(?@$A) [WARNING] Authentication failed for user [pure-ftpd: (?@$V) Authentication failed]"],
        ['_UID' => '0', '_COMM' => 'pure-ftpd', '_SYSTEMD_UNIT' => 'pure-ftpd-mysql.service',
         'MESSAGE' => "(?@$A) [WARNING] Authentication failed for user [bob]"],
        ['_UID' => '0', '_COMM' => 'pure-ftpd', '_SYSTEMD_UNIT' => 'pure-ftpd-postgresql.service',
         'MESSAGE' => "(?@$A) [WARNING] Authentication failed for user [bob]"],
        ['_UID' => '0', '_COMM' => 'pure-ftpd', '_SYSTEMD_UNIT' => 'pure-ftpd-ldap.service',
         'MESSAGE' => "(?@$A) [WARNING] Authentication failed for user [bob]"],
    ];
    return ['code' => 0, 'out' => implode("\n", array_map(function ($e, $i) { return json_encode($e + ['__CURSOR' => "p$i"]); }, $es, array_keys($es)))];
};
Database::setSetting('bf_cursor_ftp', '');
$rows = BruteForce::journalFailures('ftp') ?? [];
t_eq([$A, $A, $A, $A], array_map(function ($r) { return $r[0]; }, $rows),
     'pure-ftpd: the crafted user name counts the client, and the Debian -mysql / -postgresql / -ldap units are read');
