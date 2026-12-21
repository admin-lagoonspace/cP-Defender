<?php
// Shakaal 4.42.1 #74 retest: request bodies shaped like the real apps' own
// requests (field names from the genuine plugin sources) plus adversarial
// shapes for the field-flood rules 30116/30117/30140. php shk-waf-gen.php <dir>
function je($v) { return json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES); } // as JSON.stringify sends it
$d = $argv[1]; @mkdir($d, 0755, true);
$w = function ($n, $s) use ($d) { file_put_contents("$d/$n", $s); };
$id = function () { return substr(md5(random_bytes(8)), 0, 7); };

// --- Elementor + Elementor Pro save_builder (admin-ajax, urlencoded, actions=JSON)
$widget = function ($i, $extra = null) use ($id) {
    $types = [
      ['heading', ['title' => "Section $i heading", 'header_size' => 'h2', 'align' => 'center', 'title_color' => '#1A1A1A']],
      ['text-editor', ['editor' => "<p>Our <strong>services</strong> &amp; <em>support</em> since 2009. <a href=\"https://example.test/contact/\">Contact us</a> or call (416) 555-0101.</p><ul><li>Fast</li><li>Local</li></ul>"]],
      ['image', ['image' => ['url' => "https://example.test/wp-content/uploads/2026/12/photo-$i.jpg", 'id' => 1000 + $i, 'alt' => 'Team photo'], 'image_size' => 'large', 'link_to' => 'none']],
      ['button', ['text' => 'Book now', 'link' => ['url' => 'https://example.test/book/?ref=home', 'is_external' => '', 'nofollow' => ''], 'size' => 'md']],
      ['form', ['form_name' => 'Contact', 'form_fields' => [['custom_id' => 'name', 'field_type' => 'text', 'field_label' => 'Name', 'placeholder' => 'Your name', 'required' => 'true', '_id' => $id()], ['custom_id' => 'email', 'field_type' => 'email', 'field_label' => 'Email', 'required' => 'true', '_id' => $id()], ['custom_id' => 'message', 'field_type' => 'textarea', 'field_label' => 'Message', '_id' => $id()]], 'email_to' => 'office@example.test', 'email_subject' => 'New message from "Example"', 'success_message' => "Thanks, we'll reply within 1 business day."]],
      ['posts', ['posts_post_type' => 'post', 'posts_per_page' => 6, 'classic_columns' => '3', 'classic_meta_data' => ['author', 'date'], 'pagination_type' => 'numbers']],
      ['slides', ['slides' => [['heading' => 'Winter sale', 'description' => 'Up to 30% off -- this week only', 'button_text' => 'Shop', 'link' => ['url' => '/shop/'], '_id' => $id()], ['heading' => "Don't miss out", 'description' => 'Free shipping over $50 & easy returns', '_id' => $id()]]]],
      ['price-table', ['heading' => 'Pro', 'currency_symbol' => 'dollar', 'price' => '29.99', 'period' => '/mo', 'features_list' => [['item_text' => '10 GB SSD', '_id' => $id()], ['item_text' => 'Free SSL & daily backups', '_id' => $id()]]]],
      ['nav-menu', ['menu' => 'main-menu', 'layout' => 'horizontal', 'pointer' => 'underline', 'dropdown' => 'tablet']],
      ['code-highlight', ['language' => 'javascript', 'code' => "document.querySelectorAll('.faq button').forEach(function (b) {\n  b.addEventListener('click', function () { b.parentNode.classList.toggle('open'); });\n});", 'line_numbers' => 'yes']],
      ['icon-list', ['icon_list' => [['text' => 'Mon-Fri 9-5', 'selected_icon' => ['value' => 'fas fa-clock', 'library' => 'fa-solid'], '_id' => $id()]]]],
      ['testimonial', ['testimonial_content' => "\"Great people -- they fixed our site in a day!\" We'd recommend them 100%.", 'testimonial_name' => "Sean O'Brien", 'testimonial_job' => 'Owner, Café Nord']],
    ];
    [$t, $s] = $extra ?? $types[$i % count($types)];
    $s['_margin'] = ['unit' => 'px', 'top' => '0', 'right' => '0', 'bottom' => '20', 'left' => '0', 'isLinked' => false];
    return ['id' => $id(), 'elType' => 'widget', 'settings' => $s, 'elements' => [], 'widgetType' => $t];
};
$page = function ($n, $extra = null) use ($widget, $id) {
    $sections = [];
    for ($i = 0; $i < $n; $i += 4) {
        $ws = [];
        for ($j = $i; $j < min($n, $i + 4); $j++) { $ws[] = $widget($j); }
        if ($extra && $i === 0) { $ws[] = $widget(0, $extra); }
        $sections[] = ['id' => $id(), 'elType' => 'section', 'settings' => ['layout' => 'boxed', 'gap' => 'default'],
          'elements' => [['id' => $id(), 'elType' => 'column', 'settings' => ['_column_size' => 100], 'elements' => $ws, 'isInner' => false]], 'isInner' => false];
    }
    $actions = ['save_builder' => ['action' => 'save_builder', 'data' => ['status' => 'publish', 'elements' => $sections, 'settings' => ['post_title' => 'Home', 'post_status' => 'publish', 'template' => 'elementor_header_footer']]]];
    return http_build_query(['action' => 'elementor_ajax', '_nonce' => 'a1b2c3d4e5', 'editor_post_id' => 42, 'initial_document_id' => 42, 'actions' => je($actions)]);
};
foreach ([12 => 'el_s', 60 => 'el_m', 600 => 'el_l', 3000 => 'el_xl'] as $n => $name) { $w($name, $page($n)); }
$w('el_iframe', $page(60, ['html', ['html' => '<iframe src="https://www.google.com/maps/embed?pb=!1m18" width="600" height="450" style="border:0;" allowfullscreen="" loading="lazy"></iframe>']]));
$w('el_iframe_s', $page(4, ['html', ['html' => '<iframe src="https://www.google.com/maps/embed?pb=!1m18" width="600" height="450" style="border:0;" allowfullscreen="" loading="lazy"></iframe>']]));
$w('el_codephp', $page(60, ['code-highlight', ['language' => 'php', 'code' => "<?php\nadd_action( 'init', function () { register_post_type( 'book' ); } );"]]));
$w('el_codephp_s', $page(4, ['code-highlight', ['language' => 'php', 'code' => "<?php\nadd_action( 'init', function () { register_post_type( 'book' ); } );"]]));
$w('el_script', $page(60, ['html', ['html' => "<script async src=\"https://www.googletagmanager.com/gtag/js?id=G-ABC123\"></script><script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());</script>"]]));
// Elementor Pro form submission (elementor-pro/modules/forms: form_fields[...])
$w('elpro_form', http_build_query(['post_id' => 42, 'form_id' => $id(), 'referer_title' => 'Home', 'queried_id' => 42,
  'form_fields' => ['name' => "Sean O'Brien", 'email' => 'sean@example.test', 'phone' => '', 'company' => '', 'message' => "Hi -- can you quote 3 sites? Budget ~\$1,500 & we're in no rush.", 'consent' => 'on'], 'action' => 'elementor_pro_forms_send_form', 'referrer' => 'https://example.test/']));

// --- WooCommerce checkout (wc-ajax=checkout): shipping block empty when "ship to different address" is off
$f = ['billing_first_name' => 'Sean', 'billing_last_name' => "O'Brien", 'billing_company' => '', 'billing_country' => 'CA', 'billing_address_1' => '12 King St W, Unit #4', 'billing_address_2' => '', 'billing_city' => 'Toronto', 'billing_state' => 'ON', 'billing_postcode' => 'M5H 1A1', 'billing_phone' => '416-555-0101', 'billing_email' => 'sean@example.test',
  'shipping_first_name' => '', 'shipping_last_name' => '', 'shipping_company' => '', 'shipping_country' => '', 'shipping_address_1' => '', 'shipping_address_2' => '', 'shipping_city' => '', 'shipping_state' => '', 'shipping_postcode' => '', 'order_comments' => "Leave at side door; dog's friendly :)",
  'shipping_method' => ['flat_rate:1'], 'payment_method' => 'stripe', 'woocommerce-process-checkout-nonce' => 'f00ba12345', '_wp_http_referer' => '/?wc-ajax=update_order_review', 'terms' => 'on', 'terms-field' => '1'];
$w('woo_checkout', http_build_query($f));
$w('woo_review', http_build_query(['security' => 'abc123', 'payment_method' => 'stripe', 'country' => 'CA', 'state' => 'ON', 'postcode' => 'M5H 1A1', 'city' => 'Toronto', 'address' => '12 King St W', 'address_2' => '', 's_country' => 'CA', 's_state' => 'ON', 's_postcode' => '', 's_city' => '', 's_address' => '', 's_address_2' => '', 'has_full_address' => 'true', 'post_data' => http_build_query($f)]));
$w('woo_addcart_var', http_build_query(['attribute_pa_color' => 'blue', 'attribute_pa_size' => '', 'quantity' => 1, 'add-to-cart' => 77, 'product_id' => 77, 'variation_id' => 0]));

// --- Gutenberg REST save (JSON). content = serialized blocks
$blocks = function ($n) { $o = ''; for ($i = 0; $i < $n; $i++) { $o .= "<!-- wp:heading -->\n<h2 class=\"wp-block-heading\">Step $i</h2>\n<!-- /wp:heading -->\n<!-- wp:paragraph -->\n<p>Mix 2 cups &amp; stir -- don't over-beat. See <a href=\"/recipes/$i/\">recipe $i</a>.</p>\n<!-- /wp:paragraph -->\n<!-- wp:image {\"id\":$i,\"sizeSlug\":\"large\"} -->\n<figure class=\"wp-block-image size-large\"><img src=\"/wp-content/uploads/$i.jpg\" alt=\"\" class=\"wp-image-$i\"/></figure>\n<!-- /wp:image -->\n"; } return $o; };
foreach ([20 => 'gb_s', 80 => 'gb_m', 9000 => 'gb_xl'] as $n => $name) { $w($name, je(['id' => 42, 'title' => 'Recipes', 'content' => $blocks($n), 'status' => 'publish', 'meta' => ['footnotes' => '']])); }

// --- Classic editor + ACF (post.php): repeaters, many empty sub-fields
$p = ['_wpnonce' => 'abc123', '_wp_http_referer' => '/wp-admin/post.php?post=42&action=edit', 'user_ID' => 1, 'action' => 'editpost', 'originalaction' => 'editpost', 'post_author' => 1, 'post_type' => 'page', 'original_post_status' => 'publish', 'post_ID' => 42, 'post_title' => 'Team', 'content' => str_repeat("<p>We help small businesses &amp; non-profits -- since 2009.</p>\n", 300), 'excerpt' => '', 'trackback_url' => '', 'metakeyinput' => '', 'metavalue' => '', 'comment_status' => 'open', 'ping_status' => 'open', 'post_name' => 'team', 'acf' => []];
for ($r = 0; $r < 60; $r++) { $p['acf']['field_5f1a2b3c4d5e6']["row-$r"] = ['field_5f1a2b3c4d5e7' => "Person $r", 'field_5f1a2b3c4d5e8' => '', 'field_5f1a2b3c4d5e9' => '', 'field_5f1a2b3c4d5ea' => $r % 3 ? '' : '123', 'field_5f1a2b3c4d5eb' => '', 'field_5f1a2b3c4d5ec' => '0']; }
$p['acf']['field_5f1a2b3c4d5f0'] = ['', '']; $p['tax_input'] = ['category' => ['0', '3', '']];
$w('classic_acf', http_build_query($p));
// nav-menus.php: 12 fields per item
$menu = function ($n) { $m = ['action' => 'update', 'menu' => 3, 'menu-name' => 'Main', 'update-nav-menu-nonce' => 'abc', '_wp_http_referer' => '/wp-admin/nav-menus.php']; for ($i = 1; $i <= $n; $i++) { foreach (['menu-item-db-id' => $i, 'menu-item-object-id' => $i, 'menu-item-object' => 'page', 'menu-item-parent-id' => 0, 'menu-item-position' => $i, 'menu-item-type' => 'post_type', 'menu-item-title' => "Page $i", 'menu-item-url' => '', 'menu-item-description' => '', 'menu-item-attr-title' => '', 'menu-item-classes' => '', 'menu-item-xfn' => ''] as $k => $v) { $m[$k][$i] = $v; } } return http_build_query($m); };
$w('menu_300', $menu(300)); $w('menu_900', $menu(900));
// WPForms Lite submission (genuine fixture field names: wpforms[fields][N])
$w('wpforms', http_build_query(['wpforms' => ['fields' => ['0' => ['first' => 'Sean', 'last' => "O'Brien"], '1' => 'sean@example.test', '2' => "Quote for 3 sites -- thanks!", '3' => ''], 'id' => 12, 'author' => 1, 'post_id' => 42, 'token' => 'abc'], 'action' => 'wpforms_submit', 'page_title' => 'Contact', 'page_url' => 'https://example.test/contact/', 'page_id' => 42]));
// cPanel / WP Toolkit / JetBackup shaped requests (through a proxy subdomain)
$w('cpanel_uapi', http_build_query(['cpanel_jsonapi_user' => 'acct1', 'cpanel_jsonapi_apiversion' => 3, 'cpanel_jsonapi_module' => 'Email', 'cpanel_jsonapi_func' => 'add_pop', 'email' => 'info', 'domain' => 'example.test', 'quota' => 0, 'send_welcome_email' => 1, 'password' => 'x']));
$w('cpanel_fm_select', http_build_query(['dir' => '/home/acct1/public_html', 'files' => array_map(function ($i) { return "f$i"; }, range(0, 400)), 'op' => 'copy', 'dest' => '/home/acct1/bak']));
$jb = ['function' => 'addQueueItems', 'type' => 2, 'snapshot_id' => '6577ab12cd', 'items' => []]; for ($i = 0; $i < 200; $i++) { $jb['items'][] = ['_id' => substr(md5("$i"), 0, 24), 'type' => $i % 7, 'path' => "/home/acct1/public_html/f$i", 'exclude' => '']; }
$w('jetbackup_restore', http_build_query($jb));
$wpt = ['instances' => range(1, 150), 'operation' => 'update', 'options' => ['core' => 1, 'plugins' => 1, 'themes' => '', 'restore_point' => 1], 'csrf' => 'x'];
$w('wptoolkit_bulk', http_build_query($wpt));

// --- adversarial
$w('adv_af', str_repeat('a=&', 3495253));                                   // 10 MB of empty one-letter fields
$w('adv_near', str_repeat(str_repeat('a&', 63) . 'bbb&', 10485760 / 130));  // 63 tiny then a 3-char field: never 64 in a row
$w('adv_amps', str_repeat('&', 10485760));
$w('adv_11k', implode('&', array_map(function ($i) { return "field$i=1"; }, range(1, 11000))));
$w('adv_longname', str_repeat('n', 1100) . '=1&b=2');
$w('adv_9k_long', implode('&', array_map(function ($i) { return "f$i=" . str_repeat('v', 1100); }, range(1, 9000))));  // ~10 MB, under every flood bound
$sq = "1' UNION SELECT user_login,user_pass FROM wp_users-- -";
$w('json_sqli_1m', je(['pad' => str_repeat('a', 1000000), 'q' => $sq]));
$w('json_sqli_3m', je(['pad' => str_repeat('a', 3000000), 'q' => $sq]));
$w('json_sqli_s', je(['q' => $sq]));
// 30100: a forged wordpress_logged_in_ cookie name on a >64 KB non-file body
$w('byp_sqli_70k', http_build_query(['action' => 'some_nopriv_action', 'pad' => str_repeat('a', 70000), 'id' => $sq]));
$w('byp_lfi_70k', http_build_query(['action' => 'some_nopriv_action', 'pad' => str_repeat('a', 70000), 'file' => '../../../../wp-config.php', 'cmd' => ';cat /etc/passwd']));
$w('byp_json_70k', je(['pad' => str_repeat('a', 70000), 'q' => $sq, 'f' => '../../../../etc/passwd']));
echo "generated\n";
