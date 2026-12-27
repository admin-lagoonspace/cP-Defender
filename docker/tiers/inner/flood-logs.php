<?php
// Log lines for http-flood-editor.sh: php flood-logs.php <editor|flood|admin302|own|probes|shopper> <ip>
[, $what, $ip] = $argv;
$t = time();
$l = function (string $m, string $p, int $st, int $ago, string $ua = 'Mozilla/5.0') use ($ip, $t) {
    echo $ip, ' - - [', gmdate('d/M/Y:H:i:s', $t - $ago), " +0000] \"$m $p HTTP/2.0\" $st 512 \"-\" \"$ua\"\n";
};
if ($what === 'probes') {         // SERV-217: prod's shape, web-shell names, all 301, no user agent
    $p = ['/wp_filemanager.php', '/abc_hello_world.php', '/222.php', '/wp-content/plugins/x/wso.php', '/alfa-rex.php',
          '/wp-admin/css/up.php', '/xyz_hello_world.php', '/1.php', '/wp-includes/c99.php', '/shell.php', '/mini.php', '/priv8.php'];
    for ($i = 0; $i < 880; $i++) { $l('GET', $p[$i % 12], 301, 120 - ($i % 100), '-'); }
} elseif ($what === 'shopper') {  // SERV-217: WooCommerce and Elementor pages, nothing on the list
    foreach (['/', '/shop/', '/product/mug/', '/?wc-ajax=add_to_cart', '/cart/', '/checkout/', '/?wc-ajax=update_order_review',
              '/?wc-ajax=checkout', '/my-account/', '/wp-json/wc/store/v1/cart', '/wp-json/elementor/v1/globals'] as $u) {
        for ($i = 0; $i < 5; $i++) { $l(strpos($u, 'wc-ajax') !== false ? 'POST' : 'GET', $u, $i ? 200 : 301, 100); }
    }
} elseif ($what === 'editor') {        // the session blocked on 21 Dec, 14 tabs' worth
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
