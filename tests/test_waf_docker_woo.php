<?php
/**
 * The real-module WAF check covers WooCommerce, not only Elementor.
 *
 * Shakaal tested WooCommerce checkout by hand for 4.40.6; docker/waf-pear.sh,
 * the check every WAF rule change is run through, had Elementor saves and no
 * shop traffic. It now sends shop, cart, checkout (an apostrophe in a name,
 * "../" in an order note) and Store API requests, and fails when one of
 * ServerScrub's rules (3011x) refuses any of them. First run, 4.41.0 rules:
 * On 30/30, DetectionOnly 31/31, no CRS refusal either.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';

$sh = (string) file_get_contents($ctx['repo'] . '/docker/waf-pear.sh');
foreach (['wc-ajax=checkout', 'wc-ajax=update_order_review', 'wc-ajax=add_to_cart', '/wp-json/wc/store/v1/checkout',
          '/wp-json/wc/store/v1/cart/add-item', 'woocommerce_get_refreshed_fragments', 'add-to-cart='] as $u) {
    t_contains($sh, $u, "the WAF check sends WooCommerce's $u");
}
t_contains($sh, "O%27Brien", 'a customer name with an apostrophe, which SQL-injection rules like to refuse');
t_contains($sh, '../garage', 'and "../" in an order note, which rule 30113 must leave alone outside template parameters');
t_ok(preg_match('/refused by a ServerScrub rule/', $sh) === 1, 'a refusal by one of our rules fails the check in both modes');
t_ok(preg_match('#echo ok > /var/www/pear/wp-json/wc/store/v1/checkout#', $sh) === 1, 'the Store API paths exist, so a 404 cannot pass for a verdict');
