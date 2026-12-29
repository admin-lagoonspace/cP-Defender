<?php
/**
 * SERV-243: a command that timed out is never "nothing there".
 *
 * Bounding every command (SERV-231/243) made each one return, but several
 * callers then read the empty output of a killed command as an answer.
 * Shakaal's draft on 4.43.2: when a queue read times out, the Mail Queue
 * page says "queue empty" with success. The same pattern was in:
 *   - MailQueue::snapshot()   empty queue, and CACHED for the next views
 *   - MailQueue::count()      0
 *   - MailGuard::queueList()  no messages
 *   - MailGuard::frozenCount() the count grep saw before the kill (too low)
 *   - MailGuard::queueDepth() (was -1 by luck; now said)
 *   - MailGuard::messageView() "That message is no longer in the queue"
 *   - MailGuard::messageHeaders() no source headers, success
 *   - MailQueue::deliveryLog() "nothing found", success
 *   - Firewall add/toggle/delete rule and port-scan rules: success while
 *     iptables, stuck on the xtables lock, never applied anything
 * Each is asserted here against a stand-in exim (and iptables) that prints a
 * little, ignores SIGTERM, and hangs: the shape that held production.
 */

require_once __DIR__ . '/assert.php';
if (DIRECTORY_SEPARATOR !== '/' || !is_dir('/proc/self')) {
    echo "NEEDS-LINUX stand-in exim and process groups: runs in the docker test image\n";
    exit(0);
}
$box = sys_get_temp_dir() . '/sg-243t-' . getmypid() . '-' . bin2hex(random_bytes(4));
@mkdir($box, 0700, true);
// The firewall's iptables is a constant: the stand-in has to be named before config.php is read.
define('IPTABLES_BIN', "$box/iptables");
require_once __DIR__ . '/bootstrap.php';
require_once dirname(__DIR__) . '/backend/lib/MailGuard.php';
require_once dirname(__DIR__) . '/backend/lib/MailQueue.php';
require_once dirname(__DIR__) . '/backend/lib/Firewall.php';
register_shutdown_function(function () use ($box) {
    @exec('pkill -KILL -f ' . escapeshellarg('sleep 300.243') . ' 2>/dev/null');
    @exec('rm -rf ' . escapeshellarg($box));
});

$hang = "trap '' TERM\nsleep 300.243\n";
// -bp prints three frozen messages, then hangs: a partial listing.
file_put_contents("$box/exim", "#!/bin/sh\ncase \"\$*\" in\n"
    . "  *-bp*) printf ' 5m 1.0K 1abcDe-0001AB-XY <a@b.c> *** frozen ***\\n          x@y.z\\n\\n'; printf ' 6m 1.0K 1abcDf-0001AB-XY <a@b.c> *** frozen ***\\n          x@y.z\\n\\n'; printf ' 7m 1.0K 1abcDg-0001AB-XY <a@b.c> *** frozen ***\\n          x@y.z\\n\\n';;\n"
    . "esac\n" . $hang);
file_put_contents("$box/iptables", "#!/bin/sh\n" . $hang);
chmod("$box/exim", 0755); chmod("$box/iptables", 0755);
t_eq("$box/iptables", IPTABLES_BIN, 'the firewall uses the stand-in iptables (else the Firewall checks below prove nothing)');

MailServer::$probe = function (): array { return ['mta' => 'exim', 'flavour' => 'cpanel', 'label' => 'Exim (cPanel)']; };
MailGuard::$eximPaths = ["$box/exim"];
MailGuard::$testLimit = 2;
Firewall::$testLimit  = 2;
$id = '1abcDe-0001AB-XY';
$quick = function (callable $f, string $what) {
    $t0 = microtime(true); $r = $f(); $s = microtime(true) - $t0;
    t_ok($s < 2 + 10, sprintf('%s returns within its limit + 10 s (took %.1f s)', $what, $s));
    return $r;
};

t_eq(-1, $quick(function () { return MailGuard::queueDepth(); }, 'queueDepth'), 'queueDepth: a count exim never gave is unknown (-1), not 0');
t_eq(-1, $quick(function () { return MailGuard::frozenCount(); }, 'frozenCount'),
     'frozenCount: not the 3 grep saw before the kill, but unknown (-1)');

$ql = $quick(function () { return MailGuard::queueList(); }, 'queueList');
t_ok(!empty($ql['timed_out']) && strpos((string) ($ql['error'] ?? ''), 'could not be read') !== false,
     'queueList: says the queue could not be read, not "no messages"');

$mh = $quick(function () use ($id) { return MailGuard::messageHeaders($id); }, 'messageHeaders');
t_ok(empty($mh['success']) && !empty($mh['timed_out']), 'messageHeaders: a timeout is a failure, not a message without headers');

$mv = $quick(function () use ($id) { return MailGuard::messageView($id); }, 'messageView');
t_ok(empty($mv['success']) && !empty($mv['timed_out']), 'messageView: a timeout is a failure');
t_ok(strpos((string) ($mv['error'] ?? ''), 'no longer in the queue') === false,
     'and it never says "no longer in the queue" about a message it could not read');

$qs = new ReflectionMethod('MailGuard', 'queuedIdSet');
$qs->setAccessible(true);
$still = $quick(function () use ($qs, $id) { return $qs->invoke(null, [$id, '1zzzzz-0001AB-XY']); }, 'queuedIdSet');
t_eq(2, count($still), 'queuedIdSet: after a cut-short -bp every id still counts as queued, so nothing is reported as delivered or deleted');

$snap = $quick(function () { return MailQueue::snapshot(true); }, 'MailQueue::snapshot');
t_ok(!empty($snap['timed_out']) && strpos((string) ($snap['error'] ?? ''), 'could not be read') !== false,
     'MailQueue::snapshot: "could not be read", not an empty queue (Shakaal\'s draft major)');
$again = $quick(function () { return MailQueue::snapshot(false); }, 'MailQueue::snapshot (cached)');
t_ok(!empty($again['timed_out']) && empty($again['cached']),
     'and the failure was not cached: the next view asks again instead of showing "empty" for the cache\'s life');
t_eq(-1, $quick(function () { return MailQueue::count(); }, 'MailQueue::count'), 'MailQueue::count: unknown (-1), not an empty queue');

$dl = t_fn_body(t_code(dirname(__DIR__) . '/backend/lib/MailQueue.php'), 'deliveryLog', 'php');
t_contains($dl, "if (\$r['timed_out'])", 'deliveryLog checks for a timeout (needs the real exigrep and log paths, so read, not run)');
t_contains($dl, "'success' => false, 'timed_out' => true", 'and reports it as a failed search, not "nothing found"');

$fw = new Firewall();
$add = $quick(function () use ($fw) {
    return $fw->addRule(['name' => 'sg243', 'direction' => 'INPUT', 'protocol' => 'tcp', 'port' => 2243, 'source_ip' => '192.0.2.7', 'action' => 'DROP']);
}, 'Firewall::addRule');
t_ok(empty($add['success']) && strpos((string) ($add['error'] ?? ''), 'NOT applied') !== false,
     'Firewall::addRule: saved but "NOT applied", not success, when iptables never finished');
