<?php
/**
 * SERV-171: six mail-queue tiles answered the mouse only.
 *
 * The Mail Guard page's Queue and Frozen tiles and the Mail Queue page's In
 * queue, Inbound, Outbound and Frozen tiles were <div onclick>: no tab stop,
 * no Enter or Space, nothing a screen reader called a control. Everything
 * else that opens something was made keyboard-usable in 4.42.1; these were
 * left. Now each is a button to assistive technology, takes focus, answers
 * Enter and Space the way it answers a click, and shows where focus is.
 *
 * Any element with onclick that is not a native control must be the same,
 * so the next one added mouse-only fails here.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$html = (string) file_get_contents($ctx['repo'] . '/frontend/index.html');
$css  = (string) file_get_contents($ctx['repo'] . '/frontend/css/app.css');

$doc = new DOMDocument();
libxml_use_internal_errors(true);
$doc->loadHTML($html);
libxml_clear_errors();
$native = ['a', 'button', 'input', 'select', 'textarea', 'label', 'summary', 'option', 'form', 'body', 'dialog'];
$bad = []; $tiles = 0;
foreach ((new DOMXPath($doc))->query('//*[@onclick]') as $el) {
    /** @var DOMElement $el */
    $tag = strtolower($el->tagName);
    // A label is a control only through the input it holds or names: the
    // monitor's profile choices were labels with nothing in them, mouse only.
    $labelOk = $tag === 'label' && ($el->getAttribute('for') !== '' || $el->getElementsByTagName('input')->length > 0);
    if (in_array($tag, $native, true) && ($tag !== 'label' || $labelOk)) { continue; }
    $click = $el->getAttribute('onclick');
    if (strpos($el->getAttribute('class'), 'stat-card') !== false) { $tiles++; }
    // A backdrop that closes a menu or dialog when clicked outside it is a
    // second way to do what Escape and the Close button do, not a control.
    if (strpos($el->getAttribute('class'), 'scrim') !== false
        || preg_match('/^if\s*\(\s*event\.target\s*===\s*this\s*\)/', $click) === 1) { continue; }
    $why = [];
    if ($el->getAttribute('role') !== 'button') { $why[] = 'no role=button'; }
    if ($el->getAttribute('tabindex') !== '0') { $why[] = 'no tab stop'; }
    $key = $el->getAttribute('onkeydown');
    if (strpos($key, "'Enter'") === false || strpos($key, "' '") === false
        || strpos($key, 'preventDefault()') === false
        || (strpos($key, rtrim($click, ';')) === false && strpos($key, 'this.click()') === false)) {
        $why[] = 'Enter/Space do not do what the click does';
    }
    if ($why) { $bad[] = "<$tag onclick=\"$click\">: " . implode(', ', $why); }
}
t_eq(6, $tiles, 'the six mail-queue tiles that open a list are all found (a markup change that hides one from this check fails here)');
t_eq([], $bad, 'every element that answers a click and is not a native control can be reached and used by keyboard');
// The axe-core run (testlinux, 24 Dec) found these: toggles and fields with
// no name, an unfocusable scrolling log, a country grid of mouse-only tiles.
foreach (['svc-autostart-toggle', 'bf-set-enabled', 'bf-set-block', 'set-auto-quar', 'set-auto-prevent', 'set-prevent-report',
          'set-rt-pause-backup', 'set-rt-autostart', 'set-email-alerts', 'set-bot-enabled', 'waf-sb-window',
          'stor-quar-days-range', 'stor-log-days-range', 'stor-mon-mb-range'] as $id) {
    $el = $doc->getElementById($id);
    t_ok($el !== null && $el->getAttribute('aria-label') !== '', "#$id has a name a screen reader can say (axe: label, critical)");
}
t_ok(strpos($html, '<div tabindex="0" role="region" aria-label="Log entries"') !== false, 'the scrolling log list can be focused and scrolled by keyboard (axe: scrollable-region-focusable, serious)');
$js = (string) file_get_contents($ctx['repo'] . '/frontend/js/app.js');
$geo = t_fn_body($js, 'renderGeoGrid');
t_ok(strpos($geo, 'role="button" tabindex="0" aria-pressed=') !== false && strpos($geo, 'this.click()') !== false,
     'each country in the geo-block grid is a toggle button reachable by keyboard, and says whether it is on');
t_ok(strpos(t_fn_body($js, 'toggleGeo'), "setAttribute('aria-pressed'") !== false, 'and the state it says follows a press');
foreach (['event-check' => 'Select event', 'mq-pick' => 'Select message', 'verdict-check' => 'aria-label="Select ', 'toggleRule(' => 'aria-label="Rule '] as $what => $needle) {
    $at = strpos($js, $what === 'toggleRule(' ? 'onchange="toggleRule(' : 'class="' . $what . '"');
    t_ok($at !== false && strpos(substr($js, max(0, $at - 200), 400), $needle) !== false, "the $what checkboxes in generated rows have names too");
}
t_ok(preg_match('/\.stat-card\[role="button"\]:focus-visible\s*\{[^}]*outline:\s*3px/', $css) === 1,
     'a focused tile shows it, with the same 3px ring as every other control');
