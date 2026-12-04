<?php
/**
 * The app is drawn in serverscrub.com's palette, and the palette is readable.
 *
 * Until 4.39.2 the site and the app looked like two companies' products. The
 * site (website/assets/css/site.css) is lavender, navy and mint, set in
 * system fonts, with every colour in :root and its contrast ratio written
 * beside it. The WHM app was dark-only purple-on-charcoal (#7f5af0), pulled
 * Inter from fonts.googleapis.com on every load, and had 171 colour literals
 * spread through index.html (89), app.js (50) and charts.js (32). The cPanel
 * page used three colours sampled from the old shield logo. Every icon was
 * the old shield.
 *
 * A reskin like that rots the same way the old one did: one inline `#f59e0b`
 * at a time, each of which ignores dark mode and has never been checked
 * against the surface it sits on. So this file holds the rules rather than
 * the look:
 *
 *   - the light tokens ARE the site's tokens, by name and value;
 *   - dark mode is one prefers-color-scheme block that redefines every one of
 *     them, so no surface keeps a light-mode colour on a navy page;
 *   - every text/surface pair the app uses is computed, in both schemes, and
 *     fails under 4.5:1 (3:1 for control edges), and the ratio written beside
 *     each token has to be the true one;
 *   - no colour literal outside the token blocks, in CSS, markup or JS;
 *   - mint, the "press this" colour, appears on buttons and nowhere else --
 *     on a security product it must never be mistaken for "you are safe";
 *   - no third-party font host: a security product's admin page should not
 *     tell Google every time it is opened;
 *   - every shipped icon is a real PNG of the size the installer and cPanel
 *     need. The cPanel one is 48x48 or Jupiter silently draws nothing.
 */

require_once __DIR__ . '/assert.php';
$repo = dirname(__DIR__);

$css  = (string) file_get_contents($repo . '/frontend/css/app.css');
$html = (string) file_get_contents($repo . '/frontend/index.html');
$site = (string) file_get_contents($repo . '/website/assets/css/site.css');
$cp   = (string) file_get_contents($repo . '/cpanel/serverscrub/index.live.php');
$js   = [];
foreach (['app.js', 'charts.js', 'api.js'] as $f) {
    $js[$f] = (string) file_get_contents($repo . '/frontend/js/' . $f);
}

// ── helpers ─────────────────────────────────────────────────────────────────

function dt_strip_css_comments(string $s): string {
    return (string) preg_replace('~/\*.*?\*/~s', '', $s);
}

/** The body of the first `{ ... }` that starts at or after $from, braces balanced. */
function dt_block(string $s, int $from): array {
    $open = strpos($s, '{', $from);
    if ($open === false) { return ['', -1, -1]; }
    $depth = 0;
    for ($i = $open, $n = strlen($s); $i < $n; $i++) {
        if ($s[$i] === '{') { $depth++; }
        elseif ($s[$i] === '}') {
            $depth--;
            if ($depth === 0) { return [substr($s, $open + 1, $i - $open - 1), $open, $i]; }
        }
    }
    return ['', -1, -1];
}

/** name => [value, comment] for each `--name: value; /* comment *\/` line. */
function dt_tokens(string $block): array {
    $out = [];
    preg_match_all('~(--[\w-]+)\s*:\s*([^;]+);[ \t]*(?:/\*(.*?)\*/)?~', $block, $m, PREG_SET_ORDER);
    foreach ($m as $t) {
        $out[$t[1]] = [trim($t[2]), isset($t[3]) ? trim($t[3]) : ''];
    }
    return $out;
}

/** Follow var(--x) aliases to a hex value, or '' if it does not end in one. */
function dt_hex(array $tok, string $name, int $depth = 0): string {
    if ($depth > 8 || !isset($tok[$name])) { return ''; }
    $v = $tok[$name][0];
    if (preg_match('~^#[0-9a-fA-F]{6}$~', $v)) { return strtolower($v); }
    if (preg_match('~^var\((--[\w-]+)\)$~', $v, $m)) { return dt_hex($tok, $m[1], $depth + 1); }
    return '';
}

function dt_lum(string $hex): float {
    $c = [];
    foreach ([1, 3, 5] as $i) {
        $x = hexdec(substr($hex, $i, 2)) / 255;
        $c[] = $x <= 0.04045 ? $x / 12.92 : pow(($x + 0.055) / 1.055, 2.4);
    }
    return 0.2126 * $c[0] + 0.7152 * $c[1] + 0.0722 * $c[2];
}

function dt_ratio(string $a, string $b): float {
    $la = dt_lum($a); $lb = dt_lum($b);
    return (max($la, $lb) + 0.05) / (min($la, $lb) + 0.05);
}

/** Every "N:1 on --x" written in a token's comment must be the true ratio. */
function dt_check_notes(array $tok, string $scheme): void {
    $checked = 0;
    foreach ($tok as $name => $t) {
        if (!preg_match_all('~([\d.]+):1 on (--[\w-]+)~', $t[1], $m, PREG_SET_ORDER)) { continue; }
        // A note on an inline remark ("--signal is 7.39:1 on it") names its
        // own subject; skip those, they are covered by the pair table.
        if (preg_match('~--[\w-]+ is [\d.]+:1 on it~', $t[1])) { continue; }
        foreach ($m as $note) {
            $fg = dt_hex($tok, $name); $bg = dt_hex($tok, $note[2]);
            if ($fg === '' || $bg === '') { continue; }
            $real = round(dt_ratio($fg, $bg), 2);
            $checked++;
            t_ok(abs($real - (float) $note[1]) <= 0.02,
                "{$scheme}: the ratio written beside {$name} on {$note[2]} is the real one "
              . "(says {$note[1]}, is {$real}) -- a wrong note is how an unreadable pair gets approved");
        }
    }
    t_ok($checked >= 10, "{$scheme}: the token comments carry their contrast ratios ({$checked} checked)");
}

/** Assert every [fg, bg, min] pair in $pairs. */
function dt_check_pairs(array $tok, array $pairs, string $scheme): void {
    foreach ($pairs as [$fg, $bg, $min, $why]) {
        $a = dt_hex($tok, $fg); $b = dt_hex($tok, $bg);
        if ($a === '' || $b === '') {
            t_ok(false, "{$scheme}: {$fg} on {$bg} resolves to colours ({$why})");
            continue;
        }
        $r = round(dt_ratio($a, $b), 2);
        t_ok($r >= $min, "{$scheme}: {$fg} on {$bg} is {$r}:1, needs {$min}:1 -- {$why}");
    }
}

// ── 1. The light tokens are the site's tokens ───────────────────────────────

$cssCode = dt_strip_css_comments($css);
$rootAt  = strpos($css, ':root {');
[$rootBody, $rootOpen, $rootClose] = dt_block($css, (int) $rootAt);
t_ok($rootAt !== false && $rootBody !== '', 'app.css has a :root token block');
$light = dt_tokens($rootBody);

[$siteRoot] = dt_block($site, (int) strpos($site, ':root {'));
$siteTok = dt_tokens($siteRoot);

$siteNames = ['--alu', '--alu-2', '--plate', '--ink', '--ink-2', '--rule', '--signal',
              '--signal-2', '--ok', '--warn', '--bad', '--ok-bg', '--warn-bg', '--bad-bg',
              '--mint', '--mint-2', '--on-mint', '--mint-edge',
              '--f-display', '--f-body', '--f-mono',
              '--s1', '--s2', '--s3', '--s4', '--s5', '--s6', '--s7', '--s8', '--s9',
              '--r-sm', '--r-md', '--r-plate'];
foreach ($siteNames as $n) {
    $want = isset($siteTok[$n]) ? preg_replace('~\s+~', ' ', $siteTok[$n][0]) : '(missing on the site)';
    $have = isset($light[$n]) ? preg_replace('~\s+~', ' ', $light[$n][0]) : '(missing in app.css)';
    t_eq($want, $have, "light {$n} is the site's own value, so the app and serverscrub.com are one brand");
}

// The site's navy faceplate colours are what the dark scheme is built from.
t_eq(strtolower($siteTok['--ink'][0]), dt_hex($light, '--face'),
    'the faceplate is the site\'s navy --ink');
t_eq(strtolower($siteTok['--on-ink'][0]), dt_hex($light, '--on-face'),
    'with the site\'s --on-ink text on it');
t_eq(strtolower($siteTok['--led'][0]), dt_hex($light, '--face-led'),
    'and its --led for links and lights');

// ── 2. One dark block, redefining every colour ──────────────────────────────

t_eq(1, preg_match_all('~@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)~', $cssCode),
    'dark mode lives in exactly ONE prefers-color-scheme block -- two would let '
  . 'a token be dark in one and light in the other');
t_eq(0, preg_match_all('~prefers-color-scheme\s*:\s*light~', $cssCode),
    'and light is the default, not a second media block: a browser that does not '
  . 'support the query gets light');
$darkAt = strpos($css, '@media (prefers-color-scheme: dark)');
[$darkMedia, $darkOpen] = dt_block($css, (int) $darkAt);
[$darkRootBody] = dt_block($darkMedia, (int) strpos($darkMedia, ':root'));
$darkOwn = dt_tokens($darkRootBody);
t_ok(count($darkOwn) >= 20, 'the dark block redefines the tokens (' . count($darkOwn) . ')');

foreach ($darkOwn as $n => $_) {
    t_ok(isset($light[$n]), "dark {$n} redefines a token that exists in light, not a new name");
}
$missing = [];
foreach ($light as $n => $t) {
    if (preg_match('~^#[0-9a-fA-F]{6}$~', $t[0]) && !isset($darkOwn[$n])) { $missing[] = $n; }
}
t_eq([], $missing,
    'every light colour is redefined for dark: a token that is not keeps its light '
  . 'value on a navy page, which is the "white card in dark mode" defect');

$dark = array_merge($light, $darkOwn);

// Focus: --signal outline in light, the site's --led in dark (R13).
t_ok(preg_match('~:focus-visible\s*\{[^}]*outline:[^;}]*var\(--signal\)~', $cssCode) === 1,
    'focus is a visible --signal outline on every interactive element');
t_eq(strtolower($siteTok['--led'][0]), dt_hex($dark, '--signal'),
    'and in dark --signal is the site\'s --led, so the focus ring is lavender on navy');
t_eq(strtolower($siteTok['--mint-2'][0]), dt_hex($dark, '--mint'),
    'dark buttons use the site\'s on-navy fill --mint-2');

// ── 3. Contrast, both schemes ───────────────────────────────────────────────

$pairs = [];
foreach (['--ink', '--ink-2', '--ink-3', '--signal', '--signal-2', '--ok', '--warn', '--bad'] as $fg) {
    foreach (['--alu', '--alu-2', '--plate'] as $bg) {
        $pairs[] = [$fg, $bg, 4.5, 'text on the page, an inset or a card'];
    }
}
$pairs[] = ['--ok', '--ok-bg', 4.5, 'a status word on its own tint'];
$pairs[] = ['--warn', '--warn-bg', 4.5, 'a status word on its own tint'];
$pairs[] = ['--bad', '--bad-bg', 4.5, 'a status word on its own tint'];
$pairs[] = ['--signal', '--signal-bg', 4.5, 'an accent badge'];
$pairs[] = ['--ink', '--signal-bg', 4.5, 'the active sidebar item'];
$pairs[] = ['--on-mint', '--mint', 4.5, 'a primary button label'];
$pairs[] = ['--on-mint', '--mint-2', 4.5, 'a primary button label on hover'];
$pairs[] = ['--on-bad', '--bad', 4.5, 'a destructive button label'];
foreach (['--alu', '--alu-2', '--plate'] as $bg) {
    $pairs[] = ['--rule-strong', $bg, 3.0, 'an input or ghost-button edge is a UI boundary'];
}
$pairs[] = ['--mint-edge', '--alu', 3.0, 'a primary button\'s edge'];
foreach (['--on-face', '--on-face-2', '--face-led', '--face-ok', '--face-warn', '--face-bad'] as $fg) {
    $pairs[] = [$fg, '--face', 4.5, 'text inside the one faceplate'];
}

dt_check_pairs($light, $pairs, 'light');
dt_check_pairs($dark, $pairs, 'dark');
dt_check_notes($light, 'light');
dt_check_notes($dark, 'dark');

// ── 4. No colour literals outside the token blocks ──────────────────────────

$LIT = '~(?<![&\w])#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(~';

// app.css with both token blocks cut out. Everything else must use a token.
$cssRest = substr($css, 0, $rootOpen) . substr($css, $rootClose + 1);
$d = strpos($cssRest, '@media (prefers-color-scheme: dark)');
[, $dOpen, $dClose] = dt_block($cssRest, (int) $d);
$cssRest = dt_strip_css_comments(substr($cssRest, 0, (int) $d) . substr($cssRest, $dClose + 1));
preg_match_all($LIT, $cssRest, $hits);
t_eq([], $hits[0], 'app.css: no colour literal outside :root and the dark block');

/*
 * Allow-list. Each entry is a literal that may appear outside a token block,
 * with the reason. It is empty: everything that had a literal now uses a
 * token. An entry added here needs its one-line justification.
 */
$allow = [];

// index.html: entities like &#8634; are not colours; HTML comments are prose.
$htmlCode = (string) preg_replace('~<!--.*?-->~s', '', $html);
preg_match_all($LIT, $htmlCode, $hits);
$bad = array_values(array_diff($hits[0], $allow));
t_eq([], $bad, 'index.html: inline styles and its <style> blocks use var(--token), not literals');

foreach ($js as $f => $src) {
    $code = (string) preg_replace(['~/\*.*?\*/~s', '~(?<![:"\'])//[^\n]*~'], '', $src);
    preg_match_all($LIT, $code, $hits);
    $bad = array_values(array_diff($hits[0], $allow));
    t_eq([], $bad, "{$f}: colours are tokens -- a literal ignores dark mode and was never contrast-checked");
}

// cPanel: hex lives only in the .sscrub variable block.
$cpStyleAt = strpos($cp, '<style>');
$cpStyle = substr($cp, $cpStyleAt, (int) strpos($cp, '</style>', $cpStyleAt) - $cpStyleAt);
$varAt = strpos($cpStyle, '.sscrub {');
[$cpVars, $cpVarsOpen, $cpVarsClose] = dt_block($cpStyle, (int) $varAt);
$cpRest = dt_strip_css_comments(substr($cpStyle, 0, $cpVarsOpen) . substr($cpStyle, $cpVarsClose + 1));
preg_match_all($LIT, $cpRest, $hits);
t_eq([], $hits[0], 'cPanel page: no colour literal outside the .sscrub variable block');
$cpBody = substr($cp, (int) strpos($cp, '</style>'));
preg_match_all('~style="[^"]*"~', $cpBody, $styles);
preg_match_all($LIT, implode(' ', $styles[0]), $hits);
t_eq([], $hits[0], 'and none in its inline style attributes');

// ── 5. Mint is for actions only ─────────────────────────────────────────────

$mintUse = function (string $code, string $selectorMust, string $where) {
    preg_match_all('~([^{}]+)\{([^{}]*)\}~', $code, $rules, PREG_SET_ORDER);
    $n = 0;
    foreach ($rules as $r) {
        if (strpos($r[2], 'var(--mint') === false && strpos($r[2], 'var(--on-mint') === false) { continue; }
        $n++;
        $sel = trim(preg_replace('~\s+~', ' ', $r[1]));
        foreach (explode(',', $sel) as $part) {
            t_ok(preg_match($selectorMust, $part) === 1,
                "{$where}: mint is used by '{$part}', which must be a button -- mint means "
              . 'press this, and must never be read as healthy');
        }
        t_ok(preg_match('~(?<![-\w])color\s*:\s*var\(--mint~', $r[2]) === 0,
            "{$where}: '{$sel}' never sets mint as text (2.11:1 on the page)");
    }
    return $n;
};
t_ok($mintUse($cssRest, '~\.btn-primary\b~', 'app.css') >= 2,
    'app.css: the primary button is the one thing filled with mint');
t_ok($mintUse($cpRest, '~^\s*\.sscrub \.btn\b~', 'cPanel page') >= 1,
    'cPanel page: its action button is mint');
t_eq(0, substr_count($htmlCode, '--mint'), 'index.html never reaches for mint directly');
foreach ($js as $f => $src) {
    t_eq(0, substr_count($src, '--mint'), "{$f} never paints anything mint");
}
t_ok(strpos($cssRest, '.status-pill.sp-clean      { color: var(--green2); }') !== false
     && dt_hex($light, '--green2') === dt_hex($light, '--ok'),
    'healthy is --ok: the clean-scan pill is the status green, not mint');

// ── 6. No third-party requests on load ──────────────────────────────────────

$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($repo . '/frontend',
    FilesystemIterator::SKIP_DOTS));
$fontHits = [];
foreach ($it as $file) {
    if (!preg_match('~\.(html|css|js|php)$~', $file->getFilename())) { continue; }
    $body = (string) file_get_contents($file->getPathname());
    foreach (['fonts.googleapis.com', 'fonts.gstatic.com'] as $host) {
        if (strpos($body, $host) !== false) { $fontHits[] = $file->getFilename() . ': ' . $host; }
    }
}
t_eq([], $fontHits, 'nothing under frontend/ names a Google Fonts host: opening the panel '
   . 'must not tell a third party that this admin just looked at their security dashboard');
t_ok(strpos($cp, 'fonts.googleapis.com') === false && strpos($cp, 'fonts.gstatic.com') === false,
    'nor does the cPanel page');
t_eq(0, preg_match_all('~@import\s+url\(\s*[\'"]?https?:~i', $css), 'app.css imports nothing remote');
t_eq(0, preg_match_all('~<(?:link|script)\b[^>]*(?:href|src)="(?:https?:)?//~i', $html),
    'index.html loads no stylesheet or script from another host');
t_ok(strpos($light['--f-body'][0], 'system-ui') === 0, 'body type is the system stack, as on the site');

// ── 7. The cPanel page keeps its 4.22.x rules ───────────────────────────────

t_ok(strpos(dt_strip_css_comments($cpStyle), 'prefers-color-scheme') === false,
    'cPanel page: still NO dark-mode block -- cPanel owns its theme, not the OS');
t_ok(strpos(dt_strip_css_comments($cpStyle), ':root') === false, 'and no :root');
t_ok(strpos(dt_strip_css_comments($cpVars), 'font-family') === false
     && strpos(dt_strip_css_comments($cpVars), 'font:') === false,
    'and the container sets no font, so it inherits cPanel\'s');
t_contains($cpVars, 'background:transparent', 'and paints no background of its own');
$cpCode = dt_strip_css_comments($cpStyle);
preg_match_all('~([^{}]+)\{~', $cpCode, $sels);
$unscoped = [];
foreach ($sels[1] as $s) {
    $s = trim(str_replace('<style>', '', $s));
    if ($s === '' || $s[0] === '@') { continue; }
    foreach (explode(',', $s) as $part) {
        if (strpos(trim($part), '.sscrub') !== 0 && !preg_match('~^(?:from|to|\d+%)$~', trim($part))) {
            $unscoped[] = trim($part);
        }
    }
}
t_eq([], $unscoped, 'every selector on the cPanel page starts with .sscrub, so none of it '
   . 'reaches cPanel\'s own markup (a bare `td` used to pad every table in the control panel)');

$cpTok = dt_tokens($cpVars);
foreach (['--dim', '--navy', '--blue', '--red', '--amber', '--green'] as $fg) {
    foreach (['--paper', '--chip'] as $bg) {
        $r = round(dt_ratio(dt_hex($cpTok, $fg), dt_hex($cpTok, $bg)), 2);
        t_ok($r >= 4.5, "cPanel: {$fg} on {$bg} is {$r}:1 on Jupiter's white panel (needs 4.5)");
    }
}
t_ok(dt_ratio(dt_hex($cpTok, '--on-mint'), dt_hex($cpTok, '--mint')) >= 4.5,
    'cPanel: the action button\'s label is readable on mint');
t_ok(dt_ratio(dt_hex($cpTok, '--mint-edge'), dt_hex($cpTok, '--paper')) >= 3.0,
    'cPanel: and the button has a visible edge on white');
dt_check_notes($cpTok, 'cPanel');

// ── 8. Icons: rendered, real, and the right size ────────────────────────────

$icons = [
    'frontend/images/logo.png'          => [731, 128, 65536],
    'frontend/images/logo-dark.png'     => [731, 128, 65536],
    'frontend/images/icon.png'          => [512, 512, 65536],
    'frontend/images/icon-dark.png'     => [512, 512, 65536],
    'frontend/images/icon-64.png'       => [64, 64, 65536],
    'frontend/images/icon-64-dark.png'  => [64, 64, 65536],
    'frontend/images/icon-32.png'       => [32, 32, 65536],
    'frontend/images/icon-180.png'      => [180, 180, 65536],
    'whm/serverscrub.png'               => [256, 256, 65536],
    // The hard one. Anything but 48x48 and Jupiter draws no icon, says nothing.
    'cpanel/serverscrub/serverscrub.png' => [48, 48, 4096],
];
foreach ($icons as $rel => [$w, $h, $max]) {
    $p = $repo . '/' . $rel;
    $info = is_file($p) ? @getimagesize($p) : false;
    t_ok($info !== false, "{$rel} ships and is an image -- a missing or zero-byte icon must fail here, not on a customer's menu");
    t_eq('image/png', $info['mime'] ?? '', "{$rel} is a PNG");
    t_eq([$w, $h], [$info[0] ?? 0, $info[1] ?? 0], "{$rel} is {$w}x{$h}");
    $sz = is_file($p) ? filesize($p) : 0;
    t_ok($sz > 200 && $sz <= $max, "{$rel} is {$sz} bytes, within {$max}");
}
$onDisk = array_map('basename', glob($repo . '/frontend/images/*.png'));
$known  = array_map('basename', array_filter(array_keys($icons), function ($r) {
    return strpos($r, 'frontend/images/') === 0;
}));
sort($onDisk); sort($known);
t_eq($known, $onDisk, 'every PNG in frontend/images is one the render script makes -- '
   . 'a hand-made PNG beside them is how the old shield survived a rebrand');

$render = (string) file_get_contents($repo . '/scripts/render-app-icons.py');
foreach (array_keys($icons) as $rel) {
    t_contains($render, basename($rel), "scripts/render-app-icons.py writes {$rel}");
}
t_contains($render, 'website", "assets", "img"', 'and renders from the site\'s own SVGs');

// Dark surfaces get the dark rendering (R4): each light logo/mark <img> has an
// on-dark twin, and the light one is hidden in dark.
foreach (['logo' => 'logo-dark', 'icon-64' => 'icon-64-dark', 'icon' => 'icon-dark'] as $l => $d) {
    $nl = preg_match_all('~class="on-light" src="(?:\' \+ assetUrl\(\')?\$?\{?(?:assetUrl\(\')?images/' . preg_quote($l, '~') . '\.png~', $html . implode('', $js));
    $nd = preg_match_all('~class="on-dark" src="(?:\' \+ assetUrl\(\')?\$?\{?(?:assetUrl\(\')?images/' . preg_quote($d, '~') . '\.png~', $html . implode('', $js));
    t_ok($nl >= 1, "images/{$l}.png is shown as the light rendering ({$nl}x)");
    t_eq($nl, $nd, "and every one has a images/{$d}.png twin for the dark scheme: the light "
       . 'mark\'s #3a1fd1 is 1.95:1 on navy');
}
preg_match_all('~<img\b[^>]*images/(?:logo|icon|icon-64)\.png[^>]*>~', $html . implode('', $js), $imgs);
$untwinned = array_values(array_filter($imgs[0], function ($t) { return strpos($t, 'on-light') === false; }));
t_eq([], $untwinned, 'no light logo or mark is shown without its dark twin');
t_ok(preg_match('~@media \(prefers-color-scheme: dark\)\s*\{.*?\.on-light\s*\{\s*display:\s*none~s', $css) === 1,
    'and the dark block is what swaps them');
// Both rules are !important with equal specificity, so source order decides.
// The first build put the default hide AFTER the dark block, and in dark mode
// the topbar showed no logo at all -- found in the browser, not by a test.
$hideAt = strpos($cssCode, '.on-dark { display: none !important; }');
t_ok($hideAt !== false && $hideAt < strpos($cssCode, '@media (prefers-color-scheme: dark)'),
    'the default "hide the dark logo" rule comes before the dark block, or it wins and '
  . 'dark mode shows no logo');

// ── 9. Weight ───────────────────────────────────────────────────────────────

// v4.39.1's app.css was 39,264 bytes; the spec allows 25% growth.
t_ok(strlen($css) <= (int) (39264 * 1.25),
    'app.css is ' . strlen($css) . ' bytes, within 25% of v4.39.1\'s 39,264');

// ── 10. Toggles: a security control's state must be visible ─────────────────
//
// Shakaal, 2026-12-04: on 26018a2 every switched-ON toggle was invisible -- 12
// controls, the firewall rule ENABLED column, Auto-Quarantine and Email Alerts
// among them. `label.toggle` was display:inline, so its 40x22 never applied
// and the track collapsed to ~1.6px (that part since 4.39.1 or earlier). The
// knob then sat on the card itself, and this build painted the "on" knob
// --plate, the card's own colour: 1.00:1, in both schemes.
$toggleRule = '';
if (preg_match('~\n\.toggle\s*\{([^}]*)\}~', $cssCode, $m)) { $toggleRule = $m[1]; }
t_ok(preg_match('~display:\s*inline-block~', $toggleRule) === 1,
    'label.toggle is inline-block, so its width and height apply instead of collapsing to a sliver');
t_ok(preg_match('~width:\s*40px~', $toggleRule) === 1 && preg_match('~height:\s*22px~', $toggleRule) === 1,
    'and it is 40x22');
preg_match_all('~<label class="toggle"[^>]*>~', $html . implode('', $js), $labels);
t_ok(count($labels[0]) >= 10, 'the toggles are found (' . count($labels[0]) . ')');
foreach ($labels[0] as $tag) {
    t_ok(preg_match('~style="[^"]*(?:display:\s*(?:inline|none)\b|width|height)~', $tag) === 0,
        "no toggle overrides its own box inline: {$tag}");
}
t_ok(preg_match('~\.toggle input:checked \+ \.toggle-slider\s*\{[^}]*background:\s*var\(--signal\)~', $cssCode) === 1
     && preg_match('~\.toggle input:checked \+ \.toggle-slider::after\s*\{[^}]*background:\s*var\(--plate\)~', $cssCode) === 1,
    'on: a --plate knob on a --signal track');
t_ok(preg_match('~\.toggle-slider\s*\{[^}]*background:\s*var\(--alu-2\)~', $cssCode) === 1
     && preg_match('~\.toggle-slider::after\s*\{[^}]*background:\s*var\(--ink-3\)~', $cssCode) === 1,
    'off: an --ink-3 knob on an --alu-2 track');
$knob = [['--plate', '--signal', 3.0, 'the ON knob against its track'],
         ['--ink-3', '--alu-2', 3.0, 'the OFF knob against its track'],
         ['--signal', '--plate', 3.0, 'the ON track against the card'],
         ['--rule-strong', '--plate', 3.0, 'the OFF track\'s edge against the card']];
dt_check_pairs($light, $knob, 'light toggle');
dt_check_pairs($dark, $knob, 'dark toggle');

// ── 11. No status light without a status ────────────────────────────────────
//
// 26018a2 turned .stat-card::after into an 8px "LED" coloured by the tile's
// class -- green, red, amber, blue -- which is fixed in index.html and never
// set by app.js. So WAF "Mode: Unknown" and WP Database "Last sweep: Never"
// each had a green light, nine green tiles in all, and the Threats tile was
// red at 0. A light shaped like status must not claim health from markup.
preg_match_all('~([^{}]*\.stat-card[^{}]*::after[^{}]*)\{([^}]*)\}~', $cssRest, $leds, PREG_SET_ORDER);
t_ok(count($leds) >= 1, 'the stat-card corner light is still drawn');
foreach ($leds as $r) {
    t_ok(preg_match('~var\(--(?:ok|bad|warn|signal|green|red|amber|blue|mint)[\w-]*\)~', $r[2]) === 0,
        'the corner light on "' . trim($r[1]) . '" is not a status colour: nothing in app.js '
      . 'sets it from data, so a green one would be green on Unknown and Never');
}
t_ok(preg_match('~\.stat-card::after\s*\{[^}]*background:\s*var\(--rule-strong\)~', $cssRest) === 1,
    'it is the neutral --rule-strong');

// ── 12. Every alias follows the faceplate ───────────────────────────────────
//
// Custom properties resolve where they are declared, so an alias defined on
// :root as var(--signal) keeps the PAGE's --signal inside .face unless .face
// re-points the alias too. var(--blue) in the navy card was #3a1fd1 on
// #16103f, 1.95:1 (Shakaal finding 3, latent).
$faceBody = '';
if (preg_match('~\n\.face\s*\{(.*?)\n\}~s', $cssCode, $m)) { $faceBody = $m[1]; }
$faceTok = dt_tokens($faceBody);
t_ok(count($faceTok) >= 20, 'the faceplate re-points its tokens (' . count($faceTok) . ')');
$stale = [];
foreach ($light as $n => $t) {
    if (preg_match('~^var\((--[\w-]+)\)$~', $t[0], $m) && isset($faceTok[$m[1]]) && !isset($faceTok[$n])) {
        $stale[] = $n . " -> " . $m[1];
    }
}
t_eq('', implode(', ', $stale), 'every alias of a token .face re-points is re-pointed too, or it shows the '
   . 'page colour on navy');
