<?php
/**
 * wp-config.php: code after wp-settings.php is removed (SERV-45 R4).
 *
 * The December 2026 reinfection appended upload stubs (`?bak=`) after
 * `require_once ABSPATH . 'wp-settings.php';`. wp-config.php runs before
 * every plugin on every request, so that is a backdoor on every page; the
 * monitor's sentinel reported "wp-config.php changed" and nothing read what
 * changed. WordPress itself never puts anything after that line.
 *
 * The repair is narrow on purpose: back up, cut what follows the require
 * except comments, prove the result parses, write it atomically keeping the
 * mode (a deliberate 0400 included). A file with the require twice or not at
 * all, a symlink, a file not owned by the account, or a result that would not
 * parse is reported and left exactly as it is.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/WpConfigRepair.php';

$H = str_replace('\\', '/', $ctx['sandbox']) . '/whome';
putenv('SG_HOME_ROOT=' . $H);
$HEAD = "<?php\ndefine('DB_NAME', 'x');\n/* That's all, stop editing! */\nif ( ! defined( 'ABSPATH' ) ) {\n"
      . "\tdefine( 'ABSPATH', __DIR__ . '/' );\n}\n";
$REQ  = "require_once ABSPATH . 'wp-settings.php';\n";
// Five copies of an inert stand-in for the appended uploader.
$STUB = '';
for ($i = 0; $i < 5; $i++) { $STUB .= "if (isset(\$_GET['bak'])) { /* INERT stand-in $i */ }\n"; }
$put = function (string $site, string $c) use ($H): string {
    $p = "$H/acct/$site/wp-config.php";
    @mkdir(dirname($p), 0777, true);
    file_put_contents($p, $c);
    return $p;
};
$last = function (string $p): array {
    return Database::fetchOne('SELECT * FROM prevent_actions WHERE path=? ORDER BY id DESC LIMIT 1', [$p]) ?: [];
};

// ── analyse(): what counts as code ───────────────────────────────────────────
t_eq('clean', WpConfigRepair::analyse($HEAD . $REQ)['state'], 'a stock wp-config.php is clean');
t_eq('clean', WpConfigRepair::analyse($HEAD . $REQ . "// that's all\n?>\n")['state'],
     'a comment and a closing ?> after the line are not code (R4.1)');
t_eq('clean', WpConfigRepair::analyse($HEAD . "require_once(ABSPATH.\"wp-settings.php\");\n")['state'],
     'the spacing and quoting variants of the require are recognised');
t_eq('tail', WpConfigRepair::analyse($HEAD . $REQ . $STUB)['state'], 'the appended uploader is code after the line');
t_eq('tail', WpConfigRepair::analyse($HEAD . $REQ . "?>\n<?php /* INERT */ \$a = 1; ?>")['state'],
     'code re-opened after a closing tag counts too');
t_eq('many_require', WpConfigRepair::analyse($HEAD . $REQ . $REQ)['state'], 'the require twice is not something to guess about');
t_eq('no_require', WpConfigRepair::analyse("<?php\ndefine('A', 1);\n")['state'], 'nor is no require at all');
$keep = WpConfigRepair::analyse($HEAD . $REQ . "// keep me\n" . $STUB)['keep'];
t_contains($keep, '// keep me', 'comments after the line are kept');
t_ok(strpos($keep, 'bak') === false, 'the code is not');
t_ok(strpos($keep, "define('DB_NAME', 'x');") !== false, 'and everything before the require is untouched (R4.5)');

// ── check(): repair ─────────────────────────────────────────────────────────
$p = $put('site1', $HEAD . $REQ . $STUB);
@chmod($p, 0400);
$r = WpConfigRepair::check($p);
t_eq('done', $r['state'], 'the stub is stripped: ' . $r['detail']);
@chmod($p, 0600);
$now = (string) file_get_contents($p);
t_ok(strpos($now, 'bak') === false && strpos($now, "'wp-settings.php'") !== false, 'the file ends at the require');
t_ok(WpConfigRepair::lints($now), 'and php -l passes on it');
$a = $last($p);
t_ok((int) ($a['threat_id'] ?? 0) > 0, 'the previous file is kept as a quarantined backup');
@chmod($p, 0644);
$u = Prevent::undo((int) $a['id'], 'test');
t_ok(!empty($u['success']), 'Undo restores the backup: ' . ($u['error'] ?? ''));
t_eq($HEAD . $REQ . $STUB, (string) file_get_contents($p), 'with the original bytes');

if (DIRECTORY_SEPARATOR === '/') {
    $p3 = $put('site0400', $HEAD . $REQ . $STUB);
    chmod($p3, 0400);
    WpConfigRepair::check($p3);
    clearstatcache();
    t_eq(0400, fileperms($p3) & 0777, 'a deliberate 0400 is kept through the repair (R4.2)');
}

// ── check(): report, never repair ───────────────────────────────────────────
$twice = $put('site2', $HEAD . $REQ . $REQ . $STUB);
t_eq('report', WpConfigRepair::check($twice)['state'], 'the require twice: reported');
t_eq($HEAD . $REQ . $REQ . $STUB, file_get_contents($twice), 'and left exactly as it was');
// The require inside a block: cutting after it would drop the closing brace.
$BLOCK = "<?php\nif (defined('ABSPATH')) {\n" . $REQ . "}\n" . $STUB;
$bad = $put('site3', $BLOCK);
t_eq('tail', WpConfigRepair::analyse($BLOCK)['state'], 'a require inside a block with code after it is a tail');
$st = WpConfigRepair::check($bad);
t_eq('report', $st['state'], 'but stripping it would fail php -l, so it is reported: ' . $st['detail']);
t_eq($BLOCK, file_get_contents($bad), 'and the file is left exactly as it was');
$fine = $put('site4', $HEAD . $REQ . "// that's all\n?>\n");
$before = md5_file($fine);
t_eq('clean', WpConfigRepair::check($fine)['state'], 'a file whose only content after the line is a comment and ?> is clean');
t_eq($before, md5_file($fine), 'and untouched');
putenv('SG_HOME_ROOT');
$out = $ctx['sandbox'] . '/elsewhere/wp-config.php';
@mkdir(dirname($out), 0777, true);
file_put_contents($out, $HEAD . $REQ . $STUB);
t_eq('report', WpConfigRepair::check($out)['state'], 'outside any account home it is reported, never rewritten');
putenv('SG_HOME_ROOT=' . $H);

Database::setSetting('auto_prevent', '0');
$offp = $put('site5', $HEAD . $REQ . $STUB);
t_eq('report', WpConfigRepair::check($offp)['state'], 'with auto_prevent off the tail is reported');
t_eq($HEAD . $REQ . $STUB, file_get_contents($offp), 'and not removed');
Database::setSetting('auto_prevent', '1');
putenv('SG_HOME_ROOT');
