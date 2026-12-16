<?php
/**
 * Uninstalling must leave firewalld working.
 *
 * On a firewalld server FirewallEngine::initialise() adds two permanent
 * things: an ipset `sg_deny` and a rich rule `rule source ipset="sg_deny"
 * drop`. teardown() deleted the ipset and left the rule. The next
 * `firewall-cmd --reload` refused the whole permanent configuration:
 *
 *     Error: INVALID_IPSET: sg_deny        (exit 135)
 *     firewall-cmd --state  ->  failed
 *
 * Reproduced on AlmaLinux 8.10, firewalld 0.9.11, nftables backend (Docker,
 * systemd as PID 1). In that state firewalld's table is EMPTY: the server has
 * no firewall at all, and every later start of firewalld, at every boot,
 * fails the same way until someone removes the rule by hand. uninstall.sh
 * then reloaded a second time for the panel port and said "removed".
 *
 * On the AlmaLinux 8 test server this was TOTAL network loss. /var/log/messages:
 *
 *   02:57:29 firewalld: ERROR: 'python-nftables' failed: Could not process rule:
 *            No such file or directory          (the reload after the uninstall)
 *   03:05:19 NetworkManager: solicit: failure sending router solicitation:
 *            Operation not permitted            (outgoing packets refused too)
 *
 * SSH, ping and outgoing traffic were dead until the server was rebooted from
 * the hypervisor console, and after the reboot firewalld stayed "failed": no
 * firewall at all. In Docker the same leftover gave "failed" with an empty
 * table (open, not dead): the half-applied ruleset is what differs, and the
 * only safe answer is that the leftover never exists and that firewalld is
 * checked, and the network with it, after every change we make to it.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once dirname(__DIR__) . '/backend/lib/FirewallEngine.php';

/** A rule as firewalld sees it, whatever quoting escapeshellarg used (it differs on Windows). */
function fwd_key(string $r): string { return preg_replace('/[^a-z_=]/', '', $r); }

/** A small model of firewalld's permanent config and its reload. */
function fwd_model(array &$st): callable
{
    return function (string $cmd) use (&$st) {
        $st['log'][] = $cmd;
        $ok = ['out' => 'success', 'code' => 0];
        if (strpos($cmd, 'systemctl is-active') === 0) {
            return ['out' => strpos($cmd, 'firewalld') !== false ? 'active' : 'inactive', 'code' => 0];
        }
        if (preg_match('/--new-ipset=(\S+)/', $cmd, $m)) { $st['ipsets'][$m[1]] = true; return $ok; }
        if (preg_match('/--delete-ipset=(\S+)/', $cmd, $m)) {
            if (!isset($st['ipsets'][$m[1]])) { return ['out' => 'Error: INVALID_IPSET', 'code' => 135]; }
            unset($st['ipsets'][$m[1]]); return $ok;
        }
        if (preg_match('/--add-rich-rule=(.*?)(\s+2>.*)?$/', $cmd, $m)) { $st['rules'][fwd_key($m[1])] = true; return $ok; }
        if (preg_match('/--remove-rich-rule=(.*?)(\s+2>.*)?$/', $cmd, $m)) {
            $r = fwd_key($m[1]);
            if (!isset($st['rules'][$r])) { return ['out' => 'Warning: NOT_ENABLED', 'code' => 0]; }
            unset($st['rules'][$r]); return $ok;
        }
        if (strpos($cmd, '--reload') !== false) {
            foreach (array_keys($st['rules']) as $r) {
                if (preg_match('/ipset=(\w+?)drop$/', $r, $m) && !isset($st['ipsets'][$m[1]])) {
                    $st['state'] = 'failed';
                    return ['out' => 'Error: INVALID_IPSET: ' . $m[1], 'code' => 135];
                }
            }
            $st['state'] = 'running'; return $ok;
        }
        if (strpos($cmd, '--state') !== false) {
            return ['out' => $st['state'], 'code' => $st['state'] === 'running' ? 0 : 252];
        }
        if (strpos($cmd, '--get-ipsets') !== false) { return ['out' => implode(' ', array_keys($st['ipsets'])), 'code' => 0]; }
        return $ok;
    };
}

// ── 1. install, then uninstall ──────────────────────────────────────────────
$st = ['ipsets' => [], 'rules' => [], 'state' => 'running', 'log' => []];
FirewallEngine::resetBackend();
FirewallEngine::setRunner(fwd_model($st));
FirewallEngine::initialise();
t_ok(isset($st['ipsets']['sg_deny']) && count($st['rules']) === 1 && $st['state'] === 'running',
    'the model matches what install does on firewalld: an ipset and one rich rule using it');

FirewallEngine::resetBackend();
FirewallEngine::teardown();
t_eq([], array_keys($st['rules']),
    'UNINSTALL REMOVES ITS RICH RULE: left behind, it names an ipset that no longer exists and firewalld refuses its whole configuration');
t_ok(!isset($st['ipsets']['sg_deny']), 'and the ipset itself is gone');
t_eq('running', $st['state'],
    'FIREWALLD IS STILL RUNNING AFTER THE UNINSTALL: "failed" means an empty table, i.e. no firewall, at every boot from then on');

// ── 2. a server already uninstalled by the old code ─────────────────────────
// The ipset is gone, the rule is still there, firewalld is failed. Running
// the uninstaller again (or the teardown) must repair it, not error out.
$st = ['ipsets' => [], 'rules' => [fwd_key('rule source ipset="sg_deny" drop') => true], 'state' => 'failed', 'log' => []];
FirewallEngine::resetBackend();
FirewallEngine::setRunner(fwd_model($st));
FirewallEngine::teardown();
t_eq([], array_keys($st['rules']), 'a dangling rule from an earlier uninstall is removed too');
t_eq('running', $st['state'], 'and firewalld loads again');

FirewallEngine::setRunner(null);
FirewallEngine::resetBackend();

// ── 3. install never leaves firewalld failed either ────────────────────────
// A reload that firewalld refuses is undone at once: our rule and our ipset
// go, firewalld is reloaded without them, and the install is told it failed.
$st = ['ipsets' => [], 'rules' => [], 'state' => 'running', 'log' => [], 'fail_reload' => true];
FirewallEngine::resetBackend();
$model = fwd_model($st);
FirewallEngine::setRunner(function (string $cmd) use (&$st, $model) {
    if (strpos($cmd, '--reload') !== false && !empty($st['fail_reload']) && count($st['rules']) > 0) {
        $st['state'] = 'failed';
        $st['log'][] = $cmd;
        return ['out' => "Error: COMMAND_FAILED: 'python-nftables' failed: Could not process rule", 'code' => 1];
    }
    if (strpos($cmd, '--state') !== false) { $st['log'][] = $cmd; return ['out' => $st['state'], 'code' => $st['state'] === 'running' ? 0 : 252]; }
    return $model($cmd);
});
$r = FirewallEngine::initialise();
t_eq(false, $r['success'], 'A RELOAD FIREWALLD REFUSES IS A FAILED INSTALL STEP, not "Built-in firewall active"');
t_eq([], array_keys($st['rules']), 'and our rule is taken out again');
t_eq('running', $st['state'], 'so firewalld is running when the installer moves on: never a server with no working firewall');
FirewallEngine::setRunner(null);
FirewallEngine::resetBackend();

// ── 4. both scripts check the network, not only firewalld ──────────────────
$deps = file_get_contents(dirname(__DIR__) . '/backend/install/deps.sh');
$inst = file_get_contents(dirname(__DIR__) . '/install.sh');
t_contains($deps, 'ss_net_check()', 'one network check, in deps.sh');
$fn = substr($deps, (int) strpos($deps, 'ss_net_check()'), 2500);
t_contains($fn, 'firewall-cmd --state', 'it asks firewalld whether it is running');
t_contains($fn, '/dev/tcp/', 'it opens an outgoing connection: on the test server sending was refused, not only receiving');
t_contains($fn, 'sshd -T', 'it reads the SSH port from sshd itself');
t_contains($fn, '--query-port', 'and asks the firewall whether that port is open, so the owner is not locked out');
t_ok(substr_count($inst, 'ss_net_check') >= 1, 'install.sh runs it after changing the firewall');

// ── 5. the uninstaller says so when firewalld did not come back ────────────
$un = file_get_contents(dirname(__DIR__) . '/uninstall.sh');
t_contains($un, 'firewall-cmd --state',
    'uninstall.sh checks firewalld is running after its reloads, instead of reporting success regardless');
t_contains($un, 'ss_net_check', 'and checks the network, outgoing and SSH, before it says it is done');

// ── 6. a reboot is the owner's, never ours ──────────────────────────────────
// User decision 2026-12-15: rebooting after uninstall is a manual last step.
$unCode = implode("\n", array_filter(explode("\n", $un), function ($l) { return !preg_match('/^\s*#/', $l); }));
t_ok(!preg_match('/(^|[;&|\s])(reboot|shutdown|systemctl\s+(reboot|poweroff)|init\s+6)(\s|$|;)/m',
        preg_replace('/"[^"\n]*"/', '""', $unCode)),
    'uninstall.sh never reboots or schedules a reboot: a customer server restarts when its owner says so');
t_contains($un, 'Last step: reboot this server when convenient', 'it tells the owner to reboot, as the last step');
t_contains(file_get_contents(dirname(__DIR__) . '/INSTALL.md'), 'reboot the server when convenient',
    'and the uninstall docs list it as the final step');

// ── 7. the boot-time restore unit can actually start ────────────────────────
// It said After=network-pre.target AND Before=network-pre.target. At every
// boot of the AlmaLinux 8 test server systemd logged "Found ordering cycle on
// serverscrub-firewall.service/start ... Job deleted to break ordering cycle":
// the unit never ran, so on nftables/iptables servers every block vanished at
// reboot, and breaking a cycle around network-pre.target is systemd choosing
// which job of the network's own start-up to drop.
$i = file_get_contents(dirname(__DIR__) . '/install.sh');
$u = substr($i, (int) strpos($i, 'Description=ServerScrub firewall rule restore'), 600);
t_ok(strpos($u, 'Before=network-pre.target') !== false, 'the restore unit runs before the network comes up');
t_ok(strpos($u, 'After=network-pre.target') === false,
    'AND NOT ALSO AFTER IT: both together are an ordering cycle and systemd deletes the job at boot');
t_ok(strpos($u, 'After=local-fs.target') !== false, 'it waits for the filesystems the PHP it runs lives on');
t_ok(strpos(substr($i, (int) strpos($i, 'end INSTALL-ONLY SECTIONS')), "sed -i 's/^After=network-pre.target$/After=local-fs.target/'") !== false,
    'an update repairs the unit on servers installed before (the unit is written only at install)');

// ── 8. at boot, on a firewalld server, the restore unit leaves nft alone ───
// The unit runs before the network, so before firewalld. detect() saw no
// active firewalld, chose nftables and built "table inet serverscrub" with a
// drop rule beside firewalld's own tables. On the test server that table was
// still there after the uninstall (which tore down firewalld, the backend it
// detected then) and went only with the next reboot.
$log = [];
FirewallEngine::resetBackend();
FirewallEngine::setRunner(function (string $cmd) use (&$log) {
    $log[] = $cmd;
    if (strpos($cmd, 'is-active') !== false && strpos($cmd, 'firewalld') !== false) { return ['out' => 'inactive', 'code' => 3]; }
    if (strpos($cmd, 'is-enabled') !== false && strpos($cmd, 'firewalld') !== false) { return ['out' => 'enabled', 'code' => 0]; }
    if (strpos($cmd, 'command -v') !== false || strpos($cmd, 'which') !== false) { return ['out' => '/usr/sbin/nft', 'code' => 0]; }
    return ['out' => '', 'code' => 0];
});
$r = FirewallEngine::restore();
$nft = array_filter($log, function ($c) { return preg_match('/(^|\s)nft\s/', $c); });
t_eq([], array_values($nft), 'NO nft COMMAND AT BOOT on a server whose firewalld is enabled: firewalld restores its own ipset');
t_eq(true, $r['success'], 'and the restore reports success: the blocks come back with firewalld');
FirewallEngine::setRunner(null);
FirewallEngine::resetBackend();

$u2 = substr($un, (int) strpos($un, 'section "Removing firewall rules"'));
$before_else = substr($u2, 0, (int) strpos($u2, 'iptables -D INPUT'));
t_ok(strpos($before_else, "FirewallEngine::teardown") !== false, 'the uninstall firewall section is where this test looks');
$pn = strpos($before_else, 'nft delete table inet serverscrub');
t_ok($pn !== false && !preg_match('/^else\b/m', substr($before_else, 0, $pn)),
    'uninstall removes our nft table whatever backend it detects now, not only in the branch where the PHP is gone');
t_contains($un, 'semanage fcontext -d', 'and every SELinux label rule the installer added');
t_contains($un, 'semanage fcontext -d /etc/cron.d/serverscrub', 'including the one for the cron file');
