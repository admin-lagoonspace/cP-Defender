<?php
/**
 * An operator's evidence folder is never scanned, by any engine.
 *
 * Prod, 17 Dec 2026: the daily scan quarantined 21,621 files of an operator's
 * incident-response folder, ServerScrub's own quarantine backups among them.
 * The operator had excluded it; the walk that feeds ClamAV ignored every
 * exclusion (fixed with test_logs_never_quarantined.php). Now also: a folder
 * holding a .serverscrub-noscan file is skipped by both walks, whatever its
 * name and wherever it is, and the panel's list of automatic exclusions says so.
 * Changed on purpose, 18 Dec 2026 (Gabbar stopped 4.41.2): the marker counts
 * only when root owns it and everything above it, outside every account. This
 * sandbox lives under the temp folder, which anybody may write to, so here the
 * marker must NOT hide anything; test_noscan_marker_trusted.php proves the
 * root-owned case and the attack.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sb = str_replace('\\', '/', $ctx['sandbox']);
$root = "$sb/home/ir";
foreach (["$root/evidence/2026-12-13/quarantine-copy", "$root/excluded/x", "$root/site"] as $d) { @mkdir($d, 0755, true); }
file_put_contents("$root/evidence/" . Heuristics::NOSCAN_MARKER, '');
file_put_contents("$root/evidence/2026-12-13/quarantine-copy/shell.php", "<?php /* inert evidence copy */\n");
file_put_contents("$root/evidence/2026-12-13/note.txt", "inert\n");
file_put_contents("$root/excluded/x/a.php", "<?php /* inert */\n");
file_put_contents("$root/site/index.php", "<?php echo 1;\n");
Database::setSetting(Heuristics::SETTING, "$root/excluded");

$rel = function (iterable $g) use ($root): array {
    $o = []; foreach ($g as $f) { $o[] = substr(str_replace('\\', '/', (string) $f), strlen($root) + 1); } sort($o); return $o;
};
foreach (['walkFiles' => 'the walk that feeds ClamAV', 'getPhpFiles' => 'the rules\' walk'] as $m => $what) {
    $r = new ReflectionMethod(Scanner::class, $m); $r->setAccessible(true);
    $got = $rel($r->invoke(new Scanner(), $root));
    t_ok(!preg_grep('#^excluded/#', $got) && in_array('site/index.php', $got, true), "$what: the operator's excluded folder is not read");
    t_ok(in_array('evidence/2026-12-13/quarantine-copy/shell.php', $got, true), "$what: a marker in a folder others can write to hides nothing");
}
t_eq(false, Heuristics::markedNoScan("$root/evidence"), 'a marker anybody could have written is not honoured');
t_ok((bool) preg_grep('/' . preg_quote(Heuristics::NOSCAN_MARKER, '/') . '/', Heuristics::builtinExclusions()), 'the panel lists the marker among the automatic exclusions');
Database::setSetting(Heuristics::SETTING, '');
