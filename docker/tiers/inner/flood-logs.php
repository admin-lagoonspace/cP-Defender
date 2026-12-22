<?php
// Log lines for http-flood-editor.sh: php flood-logs.php <editor|flood|admin302|own> <ip>
[, $what, $ip] = $argv;
$t = time();
$l = function (string $m, string $p, int $st, int $ago) use ($ip, $t) {
    echo $ip, ' - - [', gmdate('d/M/Y:H:i:s', $t - $ago), " +0000] \"$m $p HTTP/2.0\" $st 512 \"-\" \"Mozilla/5.0\"\n";
};
if ($what === 'editor') {        // the session blocked on 21 Dec, 14 tabs' worth
    $l('GET', '/wp-admin/post.php?post=12&action=elementor', 200, 200);
    $l('GET', '/wp-admin/upload.php', 200, 195);
    for ($i = 0; $i < 3300; $i++) { $l('POST', '/wp-admin/admin-ajax.php', 200, 120); }
    for ($i = 0; $i < 2500; $i++) { $l('GET', "/wp-content/uploads/p$i-150x150.jpg", 200, 100); }
    for ($i = 0; $i < 2500; $i++) { $l('GET', "/wp-includes/js/f$i.js", 304, 90); }
} else {
    for ($i = 0; $i < 3400; $i++) {
        $what === 'admin302' ? $l('GET', '/wp-admin/post.php?post=1&action=elementor', 302, 60) : $l('GET', "/?s=$i", 200, 60);
    }
}
