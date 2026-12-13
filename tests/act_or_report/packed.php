<?php
/**
 * SERV-69. A 1,560,518-byte web shell, 1,554,791 characters of it on one line,
 * was reported at medium for its file name and left live.
 *
 * The payloads here are seeded random letters: there is no shell inside, and
 * what the fixture "unpacks" is noise.
 */
mt_srand(69);
$abc  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
$blob = function (int $n) use ($abc): string {
    $s = '';
    for ($i = 0; $i < $n; $i++) { $s .= $abc[mt_rand(0, 63)]; }
    return $s;
};
$big  = $blob(1554000);
$cut  = implode("'.'", str_split($blob(200000), 90));     // no run long enough for long_base64
$head = "<?php\n// INERT TEST FIXTURE\n" . str_repeat("// line\n", 148);
$js   = str_repeat('function a(b){return b.c;} var d=eval(e); ', 3000);

return [
    ['a 1.5 MB packed shell', 'wp-qhzkw.php',
     $head . "\$z = '$big'; \$c = gzinflate(str_rot13(base64_decode(\$z))); if (isset(\$_GET['k'])) { eval('?>' . \$c); }\n", 'moved', 'packed_web_shell'],
    ['one whose line is cut into short strings', 'inc/zq.php',
     $head . "\$z = '$cut'; if (!empty(\$_POST['k'])) { @eval('?>' . gzuncompress(base64_decode(\$z))); }\n", 'moved', 'packed_web_shell'],
    // Reported, not moved, since the request has to decide whether the packed code runs.
    ['one that mentions the request only in a comment', 'inc/zr.php',
     $head . "\$z = '$cut'; @eval('?>' . gzuncompress(base64_decode(\$z))); // \$_POST\n", 'left', 'packed_code_review'],
    // A billing system is full of these. There is a statement between the unpacking
    // and eval() here: without one the older base64_decode_exec pattern takes the
    // file when auto-quarantine is on, as 4.40.1 does, and that is not this rule.
    ['an encoded billing module that reads the request', 'modules/addons/zq/zq.php',
     "<?php\nif (!defined('ZQAPP')) die('x');\nfunction zq_output(\$v) { \$a = \$_REQUEST['action']; echo htmlspecialchars(\$a); }\n"
   . "\$enc = '$cut'; \$enc = gzinflate(base64_decode(\$enc));\n\$n = 1;\neval(\$enc);\n", 'left', 'packed_code_review'],
    ['an encoded payment callback', 'modules/gateways/zq.php',
     "<?php\nif (\$_POST['invoiceid']) { \$id = (int) \$_POST['invoiceid']; }\n\$enc = '$cut';\n\$dec = gzuncompress(base64_decode(\$enc));\n\$n = 1;\neval(\$dec);\n", 'left', 'packed_code_review'],
    ['an encoded commercial script that takes no request', 'shop/core.php',
     $head . "\$z = '$cut'; eval('?>' . gzinflate(base64_decode(\$z)));\n", 'left', 'packed_code_review'],
    ['the same packing inside a plugin', 'wp-content/plugins/zq/lib.php',
     $head . "\$z = '$cut'; eval('?>' . gzinflate(base64_decode(\$z))); // \$_GET\n", 'left', 'packed_code_review'],
    ['a page with a large minified script', 'page.php',
     "<?php // gzinflate base64_decode\n\$q = \$_GET['q'] ?? ''; ?>\n<script>$js</script>\n", 'clean', ''],
    ['a file holding a large encoded image, never run', 'img.php',
     "<?php\n\$i = '$cut';\nheader('Content-Type: image/png');\necho gzinflate(base64_decode(\$i)); // \$_GET\n", 'clean', ''],
];
