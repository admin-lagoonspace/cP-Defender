<?php
// SERV-184: Elementor and Elementor Pro editor saves, built the way the editor
// sends them, for the WAF's critical tier. php elementor-saves.php <dir>
//
// Prod, 21 Dec 2026: our rule 30105 (XSS in a large body, libinjection) fired
// on a genuine logged-in Elementor save to admin-ajax.php. The bodies here
// follow Elementor 4.4.3's own client, assets/js/common.js (sendBatch and
// prepareSend):
//  - one urlencoded form: actions=<JSON of the batch> first, then the request
//    constants in the order they are added -- _nonce, initial_document_id,
//    editor_post_id -- and action=elementor_ajax LAST (jQuery serialises the
//    object in insertion order and prepareSend appends "action" after the
//    constants);
//  - editor_post_id may be null, which jQuery sends as an empty value;
//  - a save is often batched with other editor actions in the same request.
// Widget settings are the shapes Elementor and Elementor Pro store: dynamic
// tags as [elementor-tag ... settings="%7B...%7D"], __globals__ references,
// custom CSS with "selector", custom attributes, motion effects, SVG icons,
// HTML widgets with analytics scripts and iframes, form actions, popups and
// display conditions. They are written to look like real customer pages, not
// to probe the WAF.
//
// These are NOT captured from a browser: no recording of a real editor
// session is in the repository (customer data). See the findings file.
function je($v) { return json_encode($v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES); } // JSON.stringify
$d = $argv[1] ?? '/tmp/elementor-saves'; @mkdir($d, 0755, true);
$n = 0;
$id = function () use (&$n) { $n++; return substr(md5('el' . $n), 0, 7); };
$tag = function (string $name, array $settings = []) use ($id) {
    return '[elementor-tag id="' . $id() . '" name="' . $name . '" settings="' . rawurlencode(je((object) $settings)) . '"]';
};
$w = function (string $type, array $s) use ($id) {
    return ['id' => $id(), 'elType' => 'widget', 'isInner' => false, 'isLocked' => false, 'settings' => $s, 'elements' => [], 'widgetType' => $type];
};
$con = function (array $els, array $s = []) use ($id) {
    return ['id' => $id(), 'elType' => 'container', 'isInner' => false, 'isLocked' => false,
            'settings' => $s + ['content_width' => 'boxed', 'flex_direction' => 'column', 'flex_gap' => ['unit' => 'px', 'size' => 20, 'column' => '20', 'row' => '20', 'isLinked' => true]],
            'elements' => $els];
};
$svg = ['value' => ['url' => 'https://example.test/wp-content/uploads/2026/11/icon-phone.svg', 'id' => 913], 'library' => 'svg'];

// ── The widgets of a real small-business home page ──────────────────────────
$core = [
    $w('heading', ['title' => 'Plumbing & Heating in Toronto — 24/7', 'header_size' => 'h1', '__globals__' => ['title_color' => 'globals/colors?id=primary', 'typography_typography' => 'globals/typography?id=primary']]),
    $w('text-editor', ['editor' => '<p style="text-align: center;"><span style="color: #333333;">Family-run since 1998. We\'re <strong>licensed</strong>, <em>insured</em> &amp; fast.</span></p><p>Call <a href="tel:+14165550101">(416) 555-0101</a> or <a href="https://example.test/contact/" target="_blank" rel="noopener">book online</a>.</p><ul><li>Same-day service</li><li>No call-out fee before 6 pm</li></ul>']),
    $w('image', ['image' => ['url' => 'https://example.test/wp-content/uploads/2026/11/van.jpg', 'id' => 811, 'size' => '', 'alt' => 'Our van', 'source' => 'library'], 'image_size' => 'large', 'link_to' => 'custom', 'link' => ['url' => 'https://example.test/about/', 'is_external' => '', 'nofollow' => '', 'custom_attributes' => '']]),
    $w('button', ['text' => 'Get a free quote', 'link' => ['url' => '#elementor-action%3Aaction%3Dpopup%3Aopen%26settings%3DeyJpZCI6IjEyMyIsInRvZ2dsZSI6ZmFsc2V9', 'is_external' => '', 'nofollow' => '', 'custom_attributes' => ''], 'selected_icon' => ['value' => 'fas fa-arrow-right', 'library' => 'fa-solid'], 'icon_align' => 'row-reverse']),
    $w('icon-list', ['icon_list' => [
        ['text' => 'Call us', 'selected_icon' => $svg, 'link' => ['url' => 'tel:+14165550101'], '_id' => $id()],
        ['text' => 'office@example.test', 'selected_icon' => ['value' => 'far fa-envelope', 'library' => 'fa-regular'], 'link' => ['url' => 'mailto:office@example.test'], '_id' => $id()],
        ['text' => 'Mon–Fri 8–6, Sat 9–2', 'selected_icon' => ['value' => 'fas fa-clock', 'library' => 'fa-solid'], '_id' => $id()]]]),
    $w('html', ['html' => "<!-- Google tag (gtag.js) -->\n<script async src=\"https://www.googletagmanager.com/gtag/js?id=G-8XYZ123ABC\"></script>\n<script>\n  window.dataLayer = window.dataLayer || [];\n  function gtag(){dataLayer.push(arguments);}\n  gtag('js', new Date());\n  gtag('config', 'G-8XYZ123ABC');\n</script>"]),
    $w('html', ['html' => '<iframe src="https://www.google.com/maps/embed?pb=!1m18!1m12!1m3!1d2886.3!2d-79.38!3d43.65!2m3!1f0!2f0!3f0!3m2!1i1024!2i768!4f13.1" width="600" height="450" style="border:0;" allowfullscreen="" loading="lazy" referrerpolicy="no-referrer-when-downgrade"></iframe>']),
    $w('video', ['youtube_url' => 'https://www.youtube.com/watch?v=dQw4w9WgXcQ', 'autoplay' => '', 'mute' => 'yes', 'lazy_load' => 'yes', 'image_overlay' => ['url' => 'https://example.test/wp-content/uploads/2026/11/poster.jpg', 'id' => 812]]),
    $w('testimonial', ['testimonial_content' => '"They came within the hour and fixed a burst pipe at 2 am. Couldn\'t recommend them more!"', 'testimonial_name' => "Sean O'Brien", 'testimonial_job' => 'Homeowner, Leslieville']),
    $w('accordion', ['tabs' => [
        ['tab_title' => 'Do you charge for estimates?', 'tab_content' => '<p>No — estimates are free within the GTA.</p>', '_id' => $id()],
        ['tab_title' => 'What areas do you cover?', 'tab_content' => '<p>Toronto, Etobicoke, North York &amp; Scarborough. <a href="/areas/">See the map</a>.</p>', '_id' => $id()]]]),
    $w('google_maps', ['address' => '12 King St W, Toronto, ON', 'zoom' => ['unit' => 'px', 'size' => 14]]),
    $w('shortcode', ['shortcode' => '[contact-form-7 id="1234" title="Contact form 1"]']),
    $w('spacer', ['space' => ['unit' => 'px', 'size' => 40]]),
];
// ── What Elementor Pro adds ──────────────────────────────────────────────────
$pro = [
    $w('heading', ['title' => 'Latest from the blog', '__dynamic__' => ['title' => $tag('post-title', ['before' => '', 'after' => ''])], 'link' => ['url' => '']]),
    $w('form', ['form_name' => 'Quote request', 'form_fields' => [
        ['custom_id' => 'name', 'field_type' => 'text', 'field_label' => 'Name', 'placeholder' => 'Your name', 'required' => 'true', 'width' => '50', '_id' => $id()],
        ['custom_id' => 'email', 'field_type' => 'email', 'field_label' => 'Email', 'placeholder' => 'you@example.com', 'required' => 'true', 'width' => '50', '_id' => $id()],
        ['custom_id' => 'service', 'field_type' => 'select', 'field_label' => 'Service', 'field_options' => "Drain cleaning|drain\nWater heater|heater\nEmergency|emergency", '_id' => $id()],
        ['custom_id' => 'message', 'field_type' => 'textarea', 'field_label' => 'Message', 'rows' => 4, '_id' => $id()],
        ['custom_id' => 'consent', 'field_type' => 'acceptance', 'acceptance_text' => 'I agree to the <a href="/privacy/">privacy policy</a>.', '_id' => $id()]],
      'submit_actions' => ['email', 'email2', 'redirect', 'webhook'],
      'email_to' => 'office@example.test', 'email_subject' => 'New quote request from "' . 'Example Plumbing' . '"',
      'email_content' => '[all-fields]', 'email_from' => 'noreply@example.test', 'email_from_name' => 'Example Plumbing',
      'email_reply_to' => '[field id="email"]', 'email_to_2' => '[field id="email"]', 'email_subject_2' => 'Thanks, we got your request',
      'email_content_2' => "Hi [field id=\"name\"],\n\nThanks for getting in touch -- we'll call you back within 2 hours.\n\n-- The Example team",
      'redirect_to' => 'https://example.test/thank-you/?src=quote', 'webhooks' => 'https://hooks.zapier.com/hooks/catch/123456/abcdef/',
      'success_message' => "Thanks! We'll be in touch shortly.", 'error_message' => 'Something went wrong. Please call us.']),
    $w('posts', ['posts_post_type' => 'post', 'posts_per_page' => 3, 'classic_meta_data' => ['author', 'date', 'comments'], 'classic_read_more_text' => 'Read More »', 'pagination_type' => 'numbers_and_prev_next']),
    $w('slides', ['slides' => [
        ['heading' => 'Winter tune-up — $89', 'description' => 'Book before Dec 31 & save 20%', 'button_text' => 'Book', 'link' => ['url' => '/book/?promo=winter'], 'background_image' => ['url' => 'https://example.test/wp-content/uploads/2026/11/slide1.jpg', 'id' => 820], '_id' => $id()],
        ['heading' => "Don't wait for a flood", 'description' => 'Sump pump checks from $49', '_id' => $id()]]]),
    $w('price-table', ['heading' => 'Maintenance plan', 'currency_symbol' => 'dollar', 'price' => '14.99', 'period' => '/month', 'features_list' => [['item_text' => 'Annual furnace check', '_id' => $id()], ['item_text' => '10% off repairs & parts', '_id' => $id()]], 'button_text' => 'Sign up', 'ribbon_title' => 'Popular']),
    $w('nav-menu', ['menu' => 'main-menu', 'layout' => 'horizontal', 'pointer' => 'underline', 'dropdown' => 'tablet', 'toggle' => 'burger']),
    $w('call-to-action', ['title' => 'Emergency? Call now', 'description' => 'A real person answers, day or night.', 'button' => 'Call (416) 555-0101', 'link' => ['url' => 'tel:+14165550101'], '__dynamic__' => ['bg_image' => $tag('featured-image', ['fallback' => ['url' => '', 'id' => '']])]]),
    $w('code-highlight', ['language' => 'markup', 'code' => "<div class=\"hours\">\n  <span>Open</span> <time datetime=\"08:00\">8:00</time>\n</div>", 'line_numbers' => 'yes']),
    $w('lottie', ['source' => 'external_url', 'source_external_url' => ['url' => 'https://assets.example.test/anim/wrench.json'], 'loop' => 'yes']),
    $w('share-buttons', ['share_buttons' => [['button' => 'facebook', '_id' => $id()], ['button' => 'x-twitter', '_id' => $id()], ['button' => 'whatsapp', '_id' => $id()]]]),
];
// Pro-only settings that sit on any element.
$proSettings = function (array $el) use ($tag) {
    $el['settings'] += [
        'custom_css' => "selector .elementor-heading-title { letter-spacing: 0.5px; }\nselector:hover a { color: #0a58ca; }\n@media (max-width: 767px) { selector { text-align: left; } }",
        '_attributes' => "data-track|cta-hero\naria-label|Book a free quote",
        'motion_fx_motion_fx_scrolling' => 'yes', 'motion_fx_translateY_effect' => 'yes', 'motion_fx_translateY_speed' => ['unit' => 'px', 'size' => 4],
        'sticky' => 'top', 'sticky_on' => ['desktop', 'tablet'],
        '_element_id' => 'quote', '_css_classes' => 'cta cta--hero',
        '__dynamic__' => ($el['settings']['__dynamic__'] ?? []) + ['_background_image' => $tag('post-featured-image')],
    ];
    return $el;
};

$pageSettings = ['post_title' => 'Home', 'post_status' => 'publish', 'template' => 'elementor_header_footer', 'hide_title' => 'yes',
                 'custom_css' => "body.home .site-header { box-shadow: none; }\n.elementor-widget-form .elementor-button { border-radius: 4px; }"];
$batch = function (array $actions) { return je($actions); };
// Elementor's form body: actions first, constants, action LAST.
$body = function (string $actions, $post = 42, $initial = 42) {
    return 'actions=' . rawurlencode($actions) . '&_nonce=3f9a1c2b7d'
         . '&initial_document_id=' . $initial . '&editor_post_id=' . ($post === null ? '' : $post) . '&action=elementor_ajax';
};
$save = function (array $elements, array $settings, int $post = 42) use ($batch) {
    return ['save_builder' => ['action' => 'save_builder', 'data' => ['status' => 'publish', 'elements' => $elements, 'settings' => $settings]]];
};
$out = [];
// 1. A core page, one container per two widgets.
$els = []; foreach (array_chunk($core, 2) as $c) { $els[] = $con($c); }
$out['el_core_page'] = $body($batch($save($els, $pageSettings)));
// 2. The same page saved as a draft and batched with what the editor sends beside it.
$out['el_core_batch'] = $body($batch($save($els, $pageSettings) + [
    'get_document_config_42' => ['action' => 'get_document_config', 'data' => ['id' => 42]],
    'get_widgets_config' => ['action' => 'get_widgets_config', 'data' => ['exclude' => ['common' => true]]]]));
// 3. A Pro page: core and Pro widgets, Pro settings on the containers.
$els = []; foreach (array_chunk(array_merge($core, $pro), 3) as $c) { $els[] = $proSettings($con($c)); }
$out['elpro_page'] = $body($batch($save($els, $pageSettings)));
// 4. A large Pro page (a long landing page): the same blocks six times.
$big = []; for ($k = 0; $k < 6; $k++) { foreach (array_chunk(array_merge($core, $pro), 3) as $c) { $big[] = $proSettings($con($c)); } }
$out['elpro_page_large'] = $body($batch($save($big, $pageSettings)));
// 5. A Pro theme-builder header and its display conditions, saved together.
$out['elpro_header_conditions'] = $body($batch([
    'save_builder' => ['action' => 'save_builder', 'data' => ['status' => 'publish', 'elements' => [$proSettings($con([$pro[5], $core[3]]))], 'settings' => ['post_title' => 'Site header']]],
    'pro_theme_builder_save_conditions' => ['action' => 'pro_theme_builder_save_conditions', 'data' => ['conditions' => [['type' => 'include', 'name' => 'general', 'sub_name' => '', 'sub_id' => ''], ['type' => 'exclude', 'name' => 'singular', 'sub_name' => 'page', 'sub_id' => '77']]]],
]), 301, 301);
// 6. A Pro popup with its triggers and conditions.
$out['elpro_popup'] = $body($batch([
    'save_builder' => ['action' => 'save_builder', 'data' => ['status' => 'publish', 'elements' => [$con([$pro[1]])], 'settings' => [
        'post_title' => 'Quote popup', 'width' => ['unit' => 'px', 'size' => 640], 'entrance_animation' => 'fadeIn', 'close_button_position' => 'outside',
        'timing' => ['page_views' => 'yes', 'page_views_views' => 2], 'triggers' => ['scrolling' => 'yes', 'scrolling_offset' => 50, 'exit_intent' => 'yes']]]],
    'pro_popup_save_display_settings' => ['action' => 'pro_popup_save_display_settings', 'data' => ['settings' => ['triggers' => ['scrolling' => 'yes', 'scrolling_offset' => 50], 'timing' => ['devices' => 'yes', 'devices_devices' => ['desktop', 'tablet']]]]],
]), 123, 42);
// 7. Site settings (the Kit): global colours, fonts, custom CSS, custom code in the head.
$out['el_kit_settings'] = $body($batch(['save_builder' => ['action' => 'save_builder', 'data' => ['status' => 'publish', 'elements' => [], 'settings' => [
    'system_colors' => [['_id' => 'primary', 'title' => 'Primary', 'color' => '#0B3D91'], ['_id' => 'secondary', 'title' => 'Secondary', 'color' => '#F2A900'], ['_id' => 'text', 'title' => 'Text', 'color' => '#333333'], ['_id' => 'accent', 'title' => 'Accent', 'color' => '#61CE70']],
    'system_typography' => [['_id' => 'primary', 'title' => 'Primary', 'typography_typography' => 'custom', 'typography_font_family' => 'Roboto', 'typography_font_weight' => '600']],
    'site_name' => 'Example Plumbing & Heating', 'site_description' => "Toronto's 24/7 plumbers",
    'custom_css' => ":root { --header-h: 80px; }\n.elementor-location-header { position: sticky; top: 0; z-index: 99; }\na:hover { text-decoration: underline; }",
    'body_background_background' => 'classic', 'container_width' => ['unit' => 'px', 'size' => 1200]]]]]), 7, 42);
// 8. The page saved from the editor of another page (editor_post_id null).
$out['el_core_no_editor_post'] = $body($batch($save([$con([$core[0], $core[1]])], $pageSettings)), null, 42);
foreach ($out as $k => $v) { file_put_contents("$d/$k", $v); }
echo count($out), " saves in $d (", implode(' ', array_map(function ($k) use ($out) { return $k . '=' . strlen($out[$k]); }, array_keys($out))), ")\n";
