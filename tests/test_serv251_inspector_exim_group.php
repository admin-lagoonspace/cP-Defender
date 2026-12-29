<?php
/**
 * SERV-251: Mail Shield scanned nothing, and the panel said it was on.
 *
 * Exim runs the Mail Shield inspector (${run}) as exim_user:exim_group, which
 * is mailnull:mail on cPanel. /etc/serverscrub-mailshield and its policy.json
 * and learned-sha256.txt were root:mailnull 0750/0640, chgrp'd to mailnull's
 * OWN group. As mailnull:mail the inspector could not read the policy, so
 * load_policy() returned {}, clamd_socket was '', and every message on
 * production logged scan=none. Run by hand as uid 47 / gid 12 it said
 * scan=none; after a group ACL for mail it said scan=ok.
 *
 * Here, in Docker as root, with the real setpriv, the real inspector and a
 * clamd that answers INSTREAM:
 *   - the group comes from `exim -bP exim_group`, and the inspector run as
 *     exim_user:exim_group returns scan=ok;
 *   - files an older version wrote with the wrong group are fixed on rewrite;
 *   - the probe FAILS (and the panel goes red) when it is scan=none.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/MailShield.php';

$py = trim((string) shell_exec('command -v python3 2>/dev/null'));
$sp = is_file('/usr/bin/setpriv') ? '/usr/bin/setpriv' : '';
if (PHP_OS_FAMILY !== 'Linux' || !function_exists('posix_geteuid') || posix_geteuid() !== 0 || $py === '' || $sp === '' || !is_file('/.dockerenv')) {
    echo "NEEDS-LINUX serv251: root in a Docker container with python3 and setpriv (creates the mailnull user)\n";
    exit(0);
}

// The cPanel identities: mailnull (47, primary group mailnull 47), group mail (12).
shell_exec('getent group mail >/dev/null || groupadd -g 12 mail; getent group mailnull >/dev/null || groupadd -g 47 mailnull; '
         . 'getent passwd mailnull >/dev/null || useradd -r -u 47 -g mailnull -s /sbin/nologin mailnull 2>&1');
$mailGid = (int) trim((string) shell_exec('getent group mail | cut -d: -f3'));
t_ok($mailGid > 0 && (int) trim((string) shell_exec('id -g mailnull')) !== $mailGid,
     'the harness has mailnull whose primary group is NOT mail, as on cPanel');

$root = '/tmp/t251-' . getmypid();
foreach (['', '/bin', '/sock', '/spool'] as $d) { @mkdir($root . $d, 0755, true); @chmod($root . $d, 0755); }

// A clamd that answers INSTREAM with OK, on a socket the mail group can use.
$sock = $root . '/sock/clamd.sock';
file_put_contents($root . '/bin/clamd.py', <<<'PY'
import socket, struct, sys, os
def recvn(c, n):
    b = b''
    while len(b) < n:
        g = c.recv(n - len(b))
        if not g: raise EOFError
        b += g
    return b
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(sys.argv[1]); os.chmod(sys.argv[1], 0o666); s.listen(5)
while True:
    c, _ = s.accept()
    try:
        recvn(c, 10)                                  # zINSTREAM\0
        while True:
            n = struct.unpack('!L', recvn(c, 4))[0]
            if n == 0: break
            recvn(c, n)
        c.sendall(b'stream: OK\0')
    except Exception: pass
    c.close()
PY);
$clamd = proc_open([$py, $root . '/bin/clamd.py', $sock], [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $pp);
for ($i = 0; $i < 50 && @filetype($sock) !== 'socket'; $i++) { usleep(100000); }
t_eq('socket', @filetype($sock), 'the stand-in clamd is listening');

// A stand-in exim: answers -bP as a cPanel Exim does.
$exim = $root . '/bin/exim';
file_put_contents($exim, "#!/bin/sh\ncase \"\$2\" in\n exim_user) echo 'exim_user = mailnull';;\n exim_group) echo 'exim_group = mail';;\n"
                       . " av_scanner) echo 'av_scanner = clamd:$sock';;\n configure_file) echo /etc/exim.conf;;\n *) echo \"\$2 = \";;\nesac\n");
chmod($exim, 0755);
MailShield::overrideForTests([
    'etc' => $root . '/etc', 'libexec' => $root . '/libexec', 'pending' => $root . '/spool/pending',
    'acls' => $root . '/acls', 'store' => $root . '/store', 'backup' => $root . '/backup',
], ['exim' => $exim, 'python' => $py]);

t_eq(['user' => 'mailnull', 'group' => 'mail'], MailShield::eximIds(), 'THE GROUP COMES FROM `exim -bP exim_group`, not from mailnull\'s own group');

// A learned file left by an older version, with the old (wrong) group.
@mkdir($root . '/etc', 0750, true);
file_put_contents($root . '/etc/learned-sha256.txt', str_repeat('a', 64) . "\n");
chmod($root . '/etc/learned-sha256.txt', 0640);
chgrp($root . '/etc/learned-sha256.txt', 'mailnull');

Database::setSetting('ms_enabled', '1');   // the probe runs only for a Mail Shield that is on
t_ok(MailShield::installInspector(), 'the inspector installs');
t_ok(MailShield::writePolicy(), 'the policy is written');
clearstatcache();
foreach (['/etc', '/etc/policy.json', '/etc/learned-sha256.txt'] as $f) {
    t_eq($mailGid, filegroup($root . $f), "$f is group mail, the group Exim runs \${run} as");
}
t_eq('0640', substr(sprintf('%o', fileperms($root . '/etc/policy.json')), -4), 'and still not world-readable');

// ── The inspector, run exactly as Exim runs it ─────────────────────────────
$eml = $root . '/spool/m.eml';
file_put_contents($eml, "From: a@example.com\r\nTo: b@example.com\r\nSubject: hi\r\n\r\nhello\r\n");
chmod($eml, 0644);
$runAs = function () use ($sp, $py, $root, $eml, $mailGid): string {
    // As Exim runs ${run}: uid exim_user, gid exim_group, supplementary groups = memberships only (initgroups(user, exim_gid)), never mailnull's own group.
    return (string) shell_exec(escapeshellarg($sp) . ' --reuid=mailnull --regid=mail --groups=' . $mailGid . ' -- ' . escapeshellarg($py) . ' -IS '
        . escapeshellarg($root . '/libexec/inspect.py') . ' --policy ' . escapeshellarg($root . '/etc/policy.json')
        . ' --eml ' . escapeshellarg($eml) . ' --id t251 --sender a@example.com --auth - --rcpts b@example.com 2>&1');
};
$o = $runAs();
t_contains($o, 'scan=ok', 'RUN AS mailnull:mail THE INSPECTOR SCANS (scan=ok); production logged scan=none for every message: ' . trim($o));

$p = MailShield::inspectorProbe();
t_eq(true, $p['ok'], 'the probe agrees: ' . $p['why']);
t_eq('ok', $p['scan'], 'with scan=ok');
t_eq('mailnull:mail', $p['as'], 'and says whom it ran as');

// ── The production state: group mailnull. scan=none, and it must be loud ──
chgrp($root . '/etc/policy.json', 'mailnull');
chgrp($root . '/etc', 'mailnull');
t_contains($runAs(), 'scan=none', 'the harness reproduces production: group mailnull gives scan=none');
$p = MailShield::inspectorProbe();
t_eq(false, $p['ok'], 'THE PROBE FAILS on scan=none: the self-check FAILs and the panel goes red, never green');
t_contains($p['why'], 'cannot read', 'and names the cause');
$st = json_decode((string) Database::setting('ms_probe'), true);
t_eq(false, $st['ok'] ?? null, 'the failure is what status() hands the panel');
$ev = Database::fetchOne("SELECT severity, description FROM security_events WHERE type = 'mailshield' ORDER BY id DESC LIMIT 1");
t_eq('critical', $ev['severity'] ?? '', 'and it is a critical alert');

// Every rewrite puts it right (the hourly presence check rewrites the policy).
MailShield::writePolicy();
t_contains($runAs(), 'scan=ok', 'the next policy rewrite restores the group, and scanning');
t_eq(true, MailShield::inspectorProbe()['ok'], 'and the probe passes again');

// ── Wiring ──────────────────────────────────────────────────────────────────
$ms = (string) file_get_contents($repo . '/backend/lib/MailShield.php');
t_contains(t_fn_body($ms, 'presenceCheck', 'php'), 'self::inspectorProbe()', 'the hourly check runs the probe');
t_contains(t_fn_body($ms, 'enable', 'php'), 'self::inspectorProbe()', 'and so does turning Mail Shield on');
$js = (string) file_get_contents($repo . '/frontend/js/app.js');
$lm = t_fn_body($js, 'loadMailShield', 'js');
t_ok(strpos($lm, "d.probe && !d.probe.ok") !== false && strpos($lm, "d.probe && !d.probe.ok") < strpos($lm, "state = 'on'; cls = 'badge-green'"),
     'THE PANEL CHECKS THE PROBE BEFORE IT CAN SAY "on" in green');
t_contains((string) file_get_contents($repo . '/test.sh'), 'MailShield::inspectorProbe()', 'the install self-check runs the probe and FAILs on it');

proc_terminate($clamd);
shell_exec('rm -rf ' . escapeshellarg($root));
