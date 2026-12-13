<?php
/**
 * Two rules excused a file for something the file did not actually do.
 *
 * auth_cookie_from_request steps aside for a one-time login key, because
 * UpdraftCentral's magic link reads a key, deletes it and sets the cookie. The
 * test for "deletes it" was whether delete_user_meta() appeared anywhere in
 * the file, on any key, for any user.
 *
 * self_healing_dropper steps aside when the write target is a literal data
 * name (.css, .json, ...), because such a file is not executed. include
 * executes a file whatever it is called, and the rule did not look.
 *
 * Both engines shared both gaps, up to and including 4.40.1: 14 of the 16
 * shapes in the review probe were found, and these were the other two.
 *
 * The excuses now have to be true: the key deleted is the key looked up, and
 * nothing in the file runs the data file it wrote. The second half of this
 * file is ordinary plugin code that has to stay silent. No rule here looks at
 * a plugin's name.
 *
 * INERT: nothing here is executed, and no token or host is real.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$R = str_replace('\\', '/', $ctx['sandbox']) . '/excuse/home/acct/public_html/wp-content/plugins/zq';
@mkdir($R, 0777, true);

$A = 'auth_cookie_from_request_review';
$D = 'self_healing_dropper_review';

// A login by a stored token, with $extra just before the exit.
$login = function (string $extra): string {
    return <<<PHP
<?php
add_action("init", function () {
  global \$wpdb;
  if (empty(\$_GET["zq"])) return;
  \$t = \$_GET["zq"];
  \$uid = \$wpdb->get_var(\$wpdb->prepare(
    "SELECT user_id FROM {\$wpdb->usermeta} WHERE meta_key=%s AND meta_value=%s", "_zq_token", \$t));
  if (!\$uid) return;
  wp_set_auth_cookie(\$uid, true);
  $extra
  exit;
}, 1);
PHP;
};
$compare = function (string $extra): string {
    return "<?php\nadd_action('init', function () {\n  if (\$_GET['zq'] !== get_user_meta(1, '_zq_token', true)) return;\n"
         . "  $extra\n  wp_set_auth_cookie(1, true);\n});\n";
};
// A stored, encoded value written to $target, then $then in the same function.
$write = function (string $then, string $target = "WP_CONTENT_DIR . '/cache/zq.css'", string $after = ''): string {
    return "<?php\nadd_action('init', function () {\n  \$raw = get_post_meta(1, '_zq_part', true);\n"
         . "  file_put_contents($target, base64_decode(\$raw));\n  $then\n}, 1);\n$after";
};

// [label, rule that must fire or '', content]
$cases = [
    // ── The token stays ─────────────────────────────────────────────────────
    ['a stored login token beside a delete of some other key', $A, $login("delete_user_meta(0, '_zq_x');")],
    ['the same, for the real user', $A, $login("delete_user_meta(\$uid, '_zq_x');")],
    ['the same, reading the other key first', $A, $login("get_user_meta(\$uid, '_zq_x', true); delete_user_meta(\$uid, '_zq_x');")],
    ['the right key, deleted for user 0', $A, $login("delete_user_meta(0, '_zq_token');")],
    ['a delete of a key named like the request parameter', $A, $login("delete_user_meta(\$uid, 'zq');")],
    ['a delete that is only a comment', $A, $login("// delete_user_meta(\$uid, '_zq_token');")],
    ['a compared token beside a delete of some other key', $A, $compare("delete_user_meta(1, '_zq_x');")],
    ['no delete at all', 'auth_cookie_from_request', $login('')],
    ['existing executable target', 'self_healing_dropper', $write('', "WP_CONTENT_DIR . '/cache/zq.php'")],

    // ── The data file is run ────────────────────────────────────────────────
    ['a literal .css written, then included', $D, $write("include WP_CONTENT_DIR . '/cache/zq.css';")],
    ['the same with require_once and parentheses', $D, $write("if (1) { @require_once(WP_CONTENT_DIR . '/cache/zq.css'); }")],
    ['the name split across two literals', $D, $write("include WP_CONTENT_DIR . '/cache/zq' . '.css';")],
    ['the include goes through a variable', $D, $write("\$f = WP_CONTENT_DIR . '/cache/zq.css'; include \$f;")],
    ['the include is in another function', $D,
     $write('zq_b();', "WP_CONTENT_DIR . '/cache/zq.css'", "function zq_p() { return WP_CONTENT_DIR . '/cache/zq.css'; }\nfunction zq_b() { include zq_p(); }\n")],
    ['the included path is a constant', $D, $write('include ZQ_FILE;')],
    ['the included path comes from a directory listing', $D, $write("foreach (glob(WP_CONTENT_DIR . '/cache/*') as \$g) { include \$g; }")],
    ['the written name is interpolated', $D, $write('include "{$d}/z{$n}.css";', '"$d/z$n.css"')],
    ['the data file is renamed to .php', $D, $write("rename(WP_CONTENT_DIR . '/cache/zq.css', WP_CONTENT_DIR . '/zq.php');")],
    ['the data file is read back into eval', $D, $write("\$c = file_get_contents(WP_CONTENT_DIR . '/cache/zq.css'); eval(\$c);")],

    // ── Ordinary code: silent before, silent now ────────────────────────────
    ['a magic link that deletes the key it found the user by', '', $login("delete_user_meta(\$uid, '_zq_token');")],
    ['a magic link that deletes the key it compared', '', $compare("delete_user_meta(1, '_zq_token');")],
    ['a magic link that deletes token and expiry in a loop', '',
     $login("foreach (['_zq_token', '_zq_expires'] as \$k) { delete_user_meta(\$uid, \$k); }")],
    ['a magic link that deletes constant keys in a loop', '',
     "<?php\nclass Zq {\n  function go() {\n    if (get_user_meta(1, self::KEY, true) !== \$_GET['zq']) return;\n"
     . "    foreach (array(self::KEY, self::AGE) as \$k) { delete_user_meta(1, \$k); }\n    wp_set_auth_cookie(1);\n  }\n}\n"],
    ['a magic link whose key is a class constant', '',
     "<?php\nclass Zq {\n  const KEY = 'zq_link';\n  function go() {\n    \$u = get_users(array('meta_key' => self::KEY, 'meta_value' => sanitize_key(\$_GET['zq'])));\n"
     . "    if (!\$u) return;\n    delete_user_meta(\$u[0]->ID, self::KEY);\n    wp_set_auth_cookie(\$u[0]->ID);\n  }\n}\n"],
    ['a magic link in a file that also lists users by a meta value', '',
     $compare("delete_user_meta(1, '_zq_token');") . "function zq_l() { return get_users(array('meta_key' => 'zq_city', 'meta_value' => 'x')); }\n"],
    ['a stored image written out beside a fixed view', '',
     $write("include __DIR__ . '/views/done.php';", "WP_CONTENT_DIR . '/cache/zq.png'")],
    ['the same with the view in a variable', '',
     $write("\$v = __DIR__ . '/views/done.php'; include \$v;", "WP_CONTENT_DIR . '/cache/zq.png'")],
    ['a template loader elsewhere in the class file', '',
     $write('', "WP_CONTENT_DIR . '/cache/zq.png'", "function zq_t(\$t) { include \$t; }\n")],
    ['the word include in a message', '', $write("echo 'could not include the file zq.css here';")],
    ['a data file renamed to another data file', '',
     $write("rename(WP_CONTENT_DIR . '/cache/zq.css', WP_CONTENT_DIR . '/cache/old.css');")],
    ['a data file read back as text', '', $write("echo file_get_contents(WP_CONTENT_DIR . '/cache/zq.css');")],
];

// Both checks are bounded: one crafted file must not hold up a scan or the monitor.
$big = "<?php\n";
for ($i = 0; $i < 1500; $i++) {
    $big .= "function f$i() { \$r = get_option('a'); file_put_contents(D . '/a$i.css', base64_decode(\$r)); include D . '/b$i.php';"
          . " \$k$i = 'x$i'; get_user_meta(\$u, 'a$i'); delete_user_meta(\$u, \$k$i); }\n";
}
$t0 = microtime(true);
t_ok(!Heuristics::storedPayloadToFile($big, true) && !Heuristics::unconsumedLoginToken($big),
     'large inputs skip both advisory analyses');
$took = microtime(true) - $t0;
// The file that held the first version for 10 s and ended a scan on PHP's
// memory limit: nothing but include statements.
$inc = "<?php \$r=get_option('a'); file_put_contents(D.'/a.css',base64_decode(\$r));\n" . str_repeat("include (((((( \n", 25000);
$t0 = microtime(true);
$m0 = memory_get_peak_usage();
Heuristics::evaluate("$R/inc.php", $inc);
$took2 = microtime(true) - $t0;
t_ok($took2 < 3, sprintf('a %d KB file of include statements takes %.1f s, not 10', strlen($inc) >> 10, $took2));
t_ok(memory_get_peak_usage() - $m0 < 96 << 20, 'and stays well inside a 128 MB memory limit');
file_put_contents("$R/inc.php", $inc);
t_ok($took < 15, sprintf('a %d KB file built to be slow is judged in bounded time (%.1f s)', strlen($big) >> 10, $took));

$paths = [];
foreach ($cases as $i => [$label, $want, $c]) {
    $p = "$R/c$i.php";
    file_put_contents($p, $c);
    $paths[] = $p;
    $h = Heuristics::evaluate($p, $c);
    $got = $h ? array_merge([$h['name']], $h['also'] ?? []) : [];
    $hit = array_values(array_intersect($got, [$A, $D, 'auth_cookie_from_request', 'self_healing_dropper']));
    if ($want !== '') {
        $review = in_array($want, [$A, $D], true);
        t_eq($review, !empty($h['report_only']), "scanner action policy: $label");
        foreach (['', '.recurring'] as $suffix) {
            t_eq($review, Scanner::reviewOnlyFinding('SG.WP.' . $want . $suffix) !== null,
                 "stored finding action policy: $label $suffix");
        }
        t_eq(null, Scanner::reportOnlyFinding('SG.WP.' . $want, $p),
             "and an operator who has read the file can still quarantine it: $label");
    }
    t_eq($want === '' ? [] : [$want], $hit, $want === ''
        ? "the scanner leaves ordinary code alone: $label"
        : "the scanner is not talked out of $want: $label");
}

// ── The live monitor must say the same ──────────────────────────────────────
$win  = DIRECTORY_SEPARATOR === '\\';
$py   = getenv('PYTHON_BIN') ?: ($win ? 'python' : 'python3');
$list = $ctx['sandbox'] . '/excuse.json';
file_put_contents($list, json_encode($paths));
$pyf  = $ctx['sandbox'] . '/excuse_mon.py';
file_put_contents($pyf,
    "import importlib.util,json,sys\ns=importlib.util.spec_from_file_location('m',sys.argv[1])\nm=importlib.util.module_from_spec(s)\n"
  . "s.loader.exec_module(m)\nrows=[]\nfor p in json.load(open(sys.argv[2])):\n"
  . "    name=(m.heuristic(p,open(p,'rb').read()) or [''])[0]\n    rows.append([name,name in m.REPORT_RULES])\nimport time\nd=open(sys.argv[2][:-len('excuse.json')]+'inc.tmp','rb').read()\nt=time.time()\nm.heuristic('/x/a.php',d)\n"
  . "rows.append(round(time.time()-t,2))\nprint(json.dumps(rows))\n");
copy("$R/inc.php", $ctx['sandbox'] . '/inc.tmp');
$out = @shell_exec(escapeshellarg($py) . ' ' . escapeshellarg($pyf) . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon/monitor.py')
     . ' ' . escapeshellarg($list) . ' 2>' . ($win ? 'NUL' : '/dev/null'));
$lines  = array_values(array_filter(explode("\n", trim((string) $out))));
$theirs = $lines ? json_decode(end($lines), true) : null;
if (!is_array($theirs) && $win) {
    echo "  (no Python to compare the monitor with: it runs in docker)\n";
} else {
    $slow = array_pop($theirs);
    t_ok(is_numeric($slow) && $slow < 3, "the monitor reads the file of include statements in {$slow} s, not 10");
    t_eq(count($cases), count((array) $theirs), 'the monitor judged every case, so agreement below means something');
    foreach ($cases as $i => [$label, $want]) {
        t_eq([$want, in_array($want, [$A, $D], true)], $theirs[$i] ?? '?', "the monitor agrees with the scanner: $label");
    }
}
