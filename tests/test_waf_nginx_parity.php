<?php
/**
 * SERV-143 / 4.44.0 blocker: the nginx WAF did not have 4.42.1's Apache fixes
 * (Shakaal 4.42.1 #71-#86), nor SERV-184. The nginx config still had:
 *   - rule 30100: a cookie NAMED wordpress_logged_in_ (its value is never
 *     looked at) switched body inspection off, for anyone (#75);
 *   - bodies cut at 128 KB, or 16 KB on SELinux: whatever came after that
 *     much padding was read by no rule, ServerScrub's own included (#74);
 *   - form fields past the 1000th silently not read;
 *   - none of the size, field and shape limits, and none of the editor
 *     exemptions, so real Elementor and Gutenberg saves were refused.
 *
 * The cause was two hand-written rule sets. Now there is one: the nginx rules
 * are derived from the Apache text (WAFInstaller::nginxOwnRules), so a fix
 * made there arrives here. This test holds that: every Apache rule is in the
 * nginx config, link for link, except the differences listed below, each
 * forced by libmodsecurity 3.0.18 (read in its source).
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
require_once dirname(__DIR__) . '/backend/lib/WAFInstaller.php';

/** id => list of links, whitespace and line continuations folded, comments out. */
function np_rules(string $c): array {
    $c = preg_replace('/\\\\\r?\n\s*/', ' ', $c);
    $out = []; $id = null; $open = false;
    foreach (preg_split('/\r?\n/', $c) as $l) {
        $l = trim($l);
        if (!preg_match('/^Sec(?:Rule|Action)\s/', $l)) { continue; }
        if (!$open) { $id = preg_match('/\bid:(\d+)/', $l, $m) ? $m[1] : '?'; $out[$id] = []; }
        $out[$id][] = $l;
        $open = (bool) preg_match('/[",]chain[",]/', $l);
    }
    return $out;
}

$sb = $ctx['sandbox'];
$mk = function (string $kind) use ($sb): string {
    $r = "$sb/par-$kind";
    foreach (["$r/etc/serverscrub/waf/nginx", "$r/crs/rules", "$r/usr/sbin"] as $d) { @mkdir($d, 0755, true); }
    if ($kind === 'nginx') {
        foreach (["$r/etc/nginx/conf.d", "$r/usr/share/nginx/modules"] as $d) { @mkdir($d, 0755, true); }
        touch("$r/usr/sbin/nginx"); touch("$r/mod.so");
        file_put_contents("$r/etc/nginx/nginx.conf", "events {}\nhttp {\n    include /etc/nginx/conf.d/*.conf;\n}\n");
        file_put_contents("$r/usr/share/nginx/modules/zz-serverscrub-modsecurity.conf", "load_module $r/mod.so;\n");
        file_put_contents("$r/etc/serverscrub/waf/nginx/state.json", json_encode(['state' => 'ok', 'reason' => '',
            'nginx_version' => '1.24.0', 'built_for' => '1.24.0', 'source' => 'built', 'module' => "$r/mod.so", 'at' => time()]));
    } else {
        @mkdir("$r/etc/httpd/conf.d", 0755, true); touch("$r/usr/sbin/httpd");
    }
    file_put_contents("$r/crs/crs-setup.conf", "# OWASP_CRS/4.7.0\n");
    file_put_contents("$r/crs/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf",
        "SecRule ARGS \"@detectXSS\" \\\n    \"id:941100,phase:2,pass,tag:'attack-xss'\"\n"
      . "SecRule ARGS \"@rx x\" \\\n    \"id:941110,phase:2,pass,tag:'attack-xss'\"\n");
    return $r;
};
WAFInstaller::setRunner(function (string $cmd): array { return ['out' => 'Syntax OK', 'code' => 0]; });
$gen = function (string $kind, string $mode) use ($mk): string {
    static $roots = [];
    $r = $roots[$kind] ?? ($roots[$kind] = $mk($kind));
    WAFInstaller::setRoot($r);
    WAFInstaller::setConfDir("$r/etc/serverscrub/waf");
    WAFInstaller::setCrsPath("$r/crs");
    WAFInstaller::setIncludeDir($kind === 'nginx' ? null : "$r/etc/httpd/conf.d");
    // Called directly: this is about what is written, not about the reload.
    WAFInstaller::setServer($kind);
    $m = new ReflectionMethod('WAFInstaller', 'writeConfig');
    if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); }
    $res = $m->invoke(null, $mode, "$r/crs");
    t_ok(!empty($res['success']), "the $kind config is written in $mode: " . ($res['error'] ?? ''));
    return str_replace("\r\n", "\n", (string) file_get_contents("$r/etc/serverscrub/waf/serverscrub-waf.conf"));
};

// Rules nginx does not have, and why nothing is lost.
$notOnNginx = [
    '30101' => 'reads form bodies to 10 MB: ModSecurity 3 has no per-request limit; it reads all of it, to 128 MB',
    '30102' => 'the same for uploads',
    '30139' => 'keeps REQUEST_BODY for large bodies: ModSecurity 3 always has it',
];
// Rules only nginx has.
$onlyNginx = ['30158', '30159'];

foreach (['On', 'DetectionOnly'] as $mode) {
    $apache = $gen('apache', $mode);
    $nginx  = $gen('nginx', $mode);
    $A = np_rules($apache); $N = np_rules($nginx);
    t_ok(count($A) > 40, "$mode: the Apache rules were parsed (" . count($A) . ')');

    // ── The two bypasses W8 read ───────────────────────────────────────────
    t_ok(!isset($N['30100']) && strpos($nginx, 'wordpress_logged_in') === false,
         "$mode: no nginx rule trusts a cookie: a forged wordpress_logged_in_ name switched every body check off (#75)");
    if ($mode === 'On') {
        t_ok(strpos($nginx, 'requestBodyAccess=Off') === false, 'On: nothing switches body inspection off in Blocking');
    }
    t_eq([], array_values(preg_grep('/^\s*SecRule \S+ "[^"]*"$/', explode("\n", $nginx))),
         "$mode: every nginx rule link has an action list: ModSecurity 3 refused 30103's bare last link and nginx -t failed");
    t_ok((bool) preg_match('/^SecRequestBodyLimit 134217728$/m', $nginx),
         "$mode: the whole body is read: cut at 128 KB (16 KB on SELinux), a payload behind padding passed every rule (#74)");
    t_ok((bool) preg_match('/^SecRequestBodyNoFilesLimit 10485760$/m', $nginx),
         "$mode: 10 MB of form text, as on Apache (#71)");
    preg_match('/^SecArgumentsLimit (\d+)$/m', $nginx, $al);
    t_ok(isset($al[1]) && (int) $al[1] > 25000,
         "$mode: the field limit is above 30116's 25000, so too many fields are refused; at 1000, field 1001 was silently never read");
    t_ok(!isset($N['30099']), "$mode: nothing under /serverscrub is exempt: nginx serves no panel there, and WordPress answers any path");

    // ── Every Apache rule, link for link ───────────────────────────────────
    $missing = array_diff(array_map('strval', array_keys($A)), array_map('strval', array_keys($N)), array_map('strval', array_keys($notOnNginx)));
    t_eq([], array_values($missing), "$mode: every Apache rule is in the nginx config, or this gap ships to nginx-only servers");
    $extra = array_diff(array_map('strval', array_keys($N)), array_map('strval', array_keys($A)), $onlyNginx);
    t_eq([], array_values($extra), "$mode: nginx has no rule Apache does not, but the documented ones");
    $norm = function (string $l): string {
        // Differences forced by libmodsecurity 3, undone or removed on both sides.
        $l = str_replace(['initcol:user=', 'setuid:'], 'UCOL:', $l);
        $l = preg_replace('/"setenv:SG_WAF_DENIED=1"|,setenv:SG_WAF_DENIED=1|setenv:SG_WAF_DENIED=1,/', '', $l);
        $l = preg_replace('/,ctl:requestBodyLimit=\d+/', '', $l);
        // nginx needs an action list on every chain link; "t:none" alone changes nothing.
        $l = preg_replace('/^(\s*SecRule \S+ "[^"]*") "t:none"$/', '$1', $l);
        $l = str_replace('ctl:ruleRemoveTargetById=941100;ARGS:actions,ctl:ruleRemoveTargetById=941110;ARGS:actions',
                         'ctl:ruleRemoveTargetByTag=attack-xss;ARGS:actions', $l);
        $l = str_replace('ctl:ruleRemoveTargetById=941100;ARGS:json.content,ctl:ruleRemoveTargetById=941110;ARGS:json.content',
                         'ctl:ruleRemoveTargetById=941000-941999;ARGS:content', $l);
        $l = str_replace('|ARGS:json.pagename|ARGS:json.template|ARGS:json.page_template|ARGS:json.tpl|ARGS:json.layout|ARGS:json.view', '', $l);
        $l = str_replace('ARGS:json.content', 'ARGS:content', $l);
        return trim(preg_replace('/\s+/', ' ', $l));
    };
    foreach ($A as $id => $links) {
        $id = (string) $id;
        if (isset($notOnNginx[$id]) || !isset($N[$id]) || $id === '30151') { continue; }
        t_eq(array_map($norm, $links), array_map($norm, $N[$id]), "$mode: rule $id is the same rule on nginx");
    }

    // ── What libmodsecurity 3 would refuse, or silently do wrong ───────────
    foreach (['ctl:requestBodyLimit', 'initcol:user', 'setenv:', 'IncludeOptional', '<', 'SecDataDir /tmp', 'SecRequestBodyInMemoryLimit'] as $bad) {
        $code = implode("\n", preg_grep('/^\s*(?:#|SecRule|SecAction|"|$)/', explode("\n", $nginx), PREG_GREP_INVERT));
        $rules = implode("\n", array_map(function ($l) { return preg_replace('/"!?@rx .*?"(?= |$)/', '""', $l); }, array_merge(...array_values($N))));
        t_ok(strpos($code . $rules, $bad) === false, "$mode: no '$bad' in the nginx config: ModSecurity 3 refuses it, or it does the wrong thing");
    }
    t_ok(!preg_match('/ruleRemoveTargetById=\d+-\d+/', $nginx),
         "$mode: no id RANGE in ruleRemoveTargetById: ModSecurity 3 reads only the first number, so Gutenberg saves would be refused");
    // ModSecurity 3 names JSON fields json.<name>; Apache's ModSecurity 2 does not.
    t_ok(!preg_match('/ARGS:content\b/', $nginx) && substr_count($nginx, 'ARGS:json.content') >= 6,
         "$mode: Gutenberg's page field is json.content in ModSecurity 3; named 'content', no exemption applies and the save is refused");
    t_contains(implode(' ', $N['30113']), 'ARGS:json.template', "$mode: ../ in a template parameter is refused in a JSON body too, as on Apache");
    $sq = implode("\n", $N['30151'] ?? ['', '', '']);
    t_ok(strpos($sq, 'MATCHED_VAR') === false && substr_count($sq, 'SecRule ARGS:json.content') === 2
         && substr_count($sq, 't:urlDecodeUni') === 2,
         "$mode: 30151 reads the page field in both links: MATCHED_VAR holds only the last match in ModSecurity 3, so a second field could hide the first");

    // ── nginx only ─────────────────────────────────────────────────────────
    $js = implode("\n", $N['30158'] ?? []);
    t_ok(strpos($js, '&REQUEST_HEADERS:Content-Length "@eq 0"') !== false && strpos($js, 'ctl:requestBodyProcessor=JSON') !== false,
         "$mode: JSON sent without a Content-Length (chunked, HTTP/2) is parsed too, or its fields are read by no rule");
    $of = implode("\n", $N['30159'] ?? []);
    t_ok(strpos($of, 'deny,status:413') !== false && strpos($of, '@gt 10485760') !== false
         && strpos($nginx, 'id:30159') < strpos($nginx, 'id:30140'),
         "$mode: a form past 10 MB, whose fields ModSecurity 3 does not read at all, is refused first, not passed unread");

    // Deny only when the whole chain matched; Watching never denies but for the rules forced in every mode.
    foreach ($N as $id => $links) {
        $all = implode("\n", $links);
        if (!preg_match('/\bdeny\b/', $all)) { continue; }
        for ($i = 0; $i < count($links) - 1; $i++) {
            t_ok(strpos($links[$i], 'ctl:ruleEngine') === false, "$mode: rule $id switches blocking on only in its last link");
        }
        if (strpos($all, 'ctl:ruleEngine=On') !== false) {
            t_ok(isset($A[$id]) && strpos(implode('', $A[$id]), 'ctl:ruleEngine=On') !== false,
                 "$mode: rule $id refuses in Watching on nginx only because it does on Apache");
        }
    }
    t_ok(strpos($nginx, 'id:30103') < strpos($nginx, '/rules/*.conf'), "$mode: our rules come before the OWASP rules, so the editor exemptions apply in time");
    t_ok(strpos($nginx, 'SecMarker SERVERSCRUB_PHASE2_END') > strpos($nginx, '/rules/*.conf'),
         "$mode: the flood rules' skip has its marker after the OWASP rules");
}

// SERV-184 comes along: an Elementor save with ?lang=xx is still an editor save.
$el = implode("\n", $N['30145']);
t_ok(strpos($el, 'admin-ajax\.php(?:\?[^#]*)?$') !== false && strpos($el, '&ARGS_GET:actions "@eq 0"') !== false
     && strpos($el, 'ctl:ruleRemoveTargetById=942190;ARGS:actions') !== false && strpos($el, 'ctl:ruleRemoveTargetById=932130;ARGS:actions') !== false,
     'SERV-184: a translated site\'s Elementor save (?lang=xx) keeps its exemption on nginx');

// A rule set whose XSS ids cannot be read falls back to the tag, not to no exemption.
$r = "$sb/par-nginx";
@unlink("$r/crs/rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf");
$n = $gen('nginx', 'On');
t_ok(strpos($n, 'ctl:ruleRemoveTargetByTag=attack-xss;ARGS:json.content') !== false,
     'without readable OWASP XSS ids the exemption goes by tag');

WAFInstaller::setServer(null); WAFInstaller::setRoot(null); WAFInstaller::setCrsPath(null);
WAFInstaller::setIncludeDir(null); WAFInstaller::setRunner(null);
