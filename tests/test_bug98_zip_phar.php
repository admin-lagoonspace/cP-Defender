<?php
/**
 * #98 (Shakaal, 4.43.0 NO-GO, major): SERV-219 quarantined a genuine phar.
 *
 * A zip-format phar written by PHP (Phar::convertToExecutable(Phar::ZIP))
 * starts with a zip local header whose first entry is .phar/stub.php, stored,
 * so "<?php" sits at byte 60: inside SERV-219's 64-byte window. Scan and
 * monitor both called it PHP behind an archive header and moved it.
 *
 * Now a zip that holds together as PHP's own phar layout (first entry
 * .phar/stub.php, an end record pointing at a real central directory) is not
 * an archive-header hit; the rest of the rules judge it as before. A zip
 * header glued onto loose PHP, with or without that entry name, and the gzip
 * loader from prod, stay critical. Tar-format and ordinary phars stay silent.
 *
 * The phars are built by PHP itself, in docker. Every sample is inert.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once __DIR__ . '/engines.php';

$cls = '<?php class X{function nginx(){}}';
$bin = '/home/a/public_html/wp-content/plugins/tool/bin';
// A zip local header naming .phar/stub.php, then PHP, and no zip after it.
$fakeName = "PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" . pack('v', 14) . "\x00\x00.phar/stub.php" . $cls;
$cases = [
    ['a zip header glued onto PHP', "$bin/x.php", "PK\x03\x04" . $cls, 'php_behind_media_header', 'critical'],
    ['a zip header naming .phar/stub.php, but no zip behind it', "$bin/y.php", $fakeName, 'php_behind_media_header', 'critical'],
    ['the gzip loader shape from prod', '/home/a/public_html/type.php', "\x1F\x8B\x08" . $cls, 'php_behind_media_header', 'critical'],
    ['an ordinary phar (stub first)', "$bin/plain.phar", "<?php\nPhar::mapPhar('plain.phar');\n__HALT_COMPILER(); ?>\r\n\x00\x00\x00\x01", null, null],
];
t_ok(!Heuristics::zipPhar($fakeName), 'an entry name alone does not make a zip phar');

if (DIRECTORY_SEPARATOR !== '\\') {
    // Real phars, built by PHP (phar.readonly is on by default, so in a child process).
    $d = $ctx['sandbox'] . '/phar98';
    @mkdir($d, 0755, true);
    $build = '$p = new Phar(' . var_export("$d/t.phar", true) . '); $p["src/main.php"] = "<?php echo 1;\n";'
           . ' $p->setStub("<?php Phar::mapPhar(); include \'phar://t.phar/src/main.php\'; __HALT_COMPILER();");'
           . ' foreach (["zip" => Phar::ZIP, "tar" => Phar::TAR] as $k => $f) { $q = $p->convertToExecutable($f, Phar::NONE, ".$k.phar"); echo $q->getPath(), "\n"; unset($q); }';
    exec('php -d phar.readonly=0 -r ' . escapeshellarg($build) . ' 2>&1', $out, $rc);
    t_eq(0, $rc, 'PHP built a zip and a tar phar: ' . implode(' ', $out));
    foreach ($out as $f) {
        if (!is_file($f)) { continue; }
        $c = (string) file_get_contents($f);
        $k = strpos($f, '.zip.') !== false ? 'zip' : 'tar';
        if ($k === 'zip') {
            t_ok(strpos($c, '<?php') <= Heuristics::PREFIX_MAX, 'the genuine zip phar has its tag inside the window (the case #98 found)');
            t_ok(Heuristics::zipPhar($c), 'the genuine zip phar is recognised as one');
        }
        $cases[] = ["a genuine $k-format phar built by PHP", "$bin/" . basename($f), $c, null, null];
    }
    t_eq(2, count($out), 'both formats were built, so both were judged');
} else {
    echo "  (the genuine phars are built in docker)\n";
}
t_engines($ctx, $cases);

// The scan's walk does not open *.phar by name, so t_engines alone would pass
// them trivially. Ask both engines' archive-header check directly, which is
// what #98 reached (evaluate() in the scan, header_hit() in the monitor).
foreach ($cases as [$what, $p, $c, $n]) {
    $h = Heuristics::evaluate($p, $c);
    $hdr = ['php_behind_media_header', 'php_prefix_review', 'php_behind_prefix'];
    t_eq($n === 'php_behind_media_header' ? 'php_behind_media_header' : null, in_array($h['name'] ?? null, $hdr, true) ? $h['name'] : null,
         "$what: the scan's own verdict, asked directly (no header rule at all on a genuine phar)");
}
if (DIRECTORY_SEPARATOR !== '\\') {
    $dir = $ctx['sandbox'] . '/hdr98';
    @mkdir($dir, 0755, true);
    $list = [];
    foreach ($cases as $i => [$what, $p, $c, $n]) { file_put_contents("$dir/$i", $c); $list[] = [$p, "$dir/$i"]; }
    file_put_contents("$dir/in.json", json_encode($list));
    file_put_contents("$dir/ask.py", "import sys, json\nsys.path.insert(0, sys.argv[1])\nimport monitor as m\n"
        . "print(json.dumps([(m.header_hit(p, open(f, 'rb').read()) or [None])[0] for p, f in json.load(open(sys.argv[2]))]))\n");
    $got = json_decode((string) shell_exec('python3 ' . escapeshellarg("$dir/ask.py") . ' ' . escapeshellarg($ctx['repo'] . '/backend/daemon') . ' ' . escapeshellarg("$dir/in.json") . ' 2>&1'), true);
    foreach ($cases as $i => [$what, , , $n]) {
        t_eq($n === 'php_behind_media_header' ? 'php_behind_media_header' : null, is_array($got) && array_key_exists($i, $got) ? $got[$i] : 'no answer', "$what: the monitor's own verdict, asked directly");
    }
}
