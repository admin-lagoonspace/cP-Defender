<?php
/**
 * WAFScanBlock — refuse scanners at the WAF (rules 30120-30131, 30132-30135).
 *
 * Production, 16 Dec 2026: a scan spread over 51 addresses of one /24 made 75%
 * of all traffic. Each address stayed under every per-IP limit, and every 404
 * booted WordPress in PHP. Hand rules on the server stopped it; this is their
 * product version:
 *   - more than `limit` missing pages (404) in `window` seconds from one
 *     address, or more than `net_limit` from one /24, refuses it for `block`
 *     seconds. The window starts at the first 404 and does not slide, so a
 *     crawler following dead links at a steady rate never adds up;
 *   - the user agent "Mozilla/5.0 (Windows NT 10.0; Win64; x64)
 *     AppleWebKit/537.36" with nothing after it (no browser sends it);
 *   - probes for secrets and site backups (.env, .git/, shell histories,
 *     cloud keys, www.zip, dump.sql, ...).
 * Refusals are in phase 1, before WordPress runs; they block in Detection only
 * as our PEAR rules do (ctl on the last link of each chain), and they set
 * SG_WAF_DENIED so the 4.40.6 error-page guard keeps PHP out of the 403.
 * Ids are 30120-30131, beside our PEAR rules, not the 39000-39011 of the hand
 * rules: a server that still has the hand file would otherwise hold the same
 * id twice, Apache refuses the whole config, and the WAF update fails.
 * Shakaal, 16 Dec 2026 (NO-GO on the first cut): at these limits one shop
 * page with 70 missing thumbnails, a visitor with 4 dead assets per page, 30
 * people behind one address, Googlebot re-checking 75 dead permalinks, a fresh
 * address of a CDN /24 and this server's own public address were refused for
 * 10 minutes on every site. So:
 *   - a missing image, stylesheet, script, font or media file never counts;
 *     scanners ask for pages and scripts, browsers ask for a page's assets;
 *   - a self-declared search crawler (Googlebot, bingbot, ...) counts only
 *     for scripts (.php and the like): its dead permalinks do not count, and
 *     a scanner that borrows the name still meets the limit for its probes.
 *     The name is not verified (no reverse DNS from inside ModSecurity), so
 *     it buys no exemption beyond that; verified networks go in the allow-list;
 *   - every address of this server (interfaces, cPanel's main and added IPs,
 *     NAT public addresses) is exempt, and so is a request whose source is
 *     the address it was sent to;
 *   - the /24 counter is off by default and, when on, refuses only addresses
 *     of the /24 that made missing-page requests themselves (NET_MIN), never
 *     a fresh address behind the same CDN or NAT.
 * Shakaal, 17 Dec 2026 (4.41.1 re-check), now fixed:
 *   - /cand-N.php/x.css was never counted: the name ends in .css, but Apache
 *     runs cand-N.php with PATH_INFO when it exists, so a scanner hunted for
 *     web shells without limit. A script name followed by "/" (SCRIPT_PI_RX)
 *     always counts, for crawler names too;
 *   - 65 people behind one office or carrier address clicking one dead link
 *     in a minute were refused for 10 minutes: the same missing page asked
 *     again by the same address, straight after, does not count (30136).
 *     A scanner asks for a different page every time;
 *   - AhrefsBot re-checking 75 dead links was refused: the SEO crawlers
 *     (AhrefsBot, SemrushBot, MJ12bot, DotBot, PetalBot, SeznamBot) are
 *     treated as the search crawlers above, scripts still counted.
 * Shakaal, 17 Dec 2026 (4.41.2 gaming run), fixed in 4.41.3:
 *   - Q1: /old-shop/?id=1..70 was one path repeated, so never counted. The
 *     repeat is now the whole request URI, query string included;
 *   - Q2: wpscan-style /wp-content/plugins/<slug>/readme.txt ended in .txt and
 *     never counted. readme/changelog/license files count (README_RX);
 *   - R4: two dead newsletter links clicked alternately refused an office.
 *     The last TWO missing pages of an address are remembered; scripts are
 *     never a repeat, so two shell names alternated (Q4) still count.
 * Every value written into the
 * Apache config is validated here: numbers are clamped, the allow-list keeps
 * IP addresses and CIDR networks only.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/SiteFront.php';
require_once __DIR__ . '/GoodBots.php';

class WAFScanBlock
{
    public const DEFAULTS = ['enabled' => true, 'limit' => 60, 'window' => 60, 'block' => 600, 'net_limit' => 0];
    /** Missing files that never count: a page's own assets. */
    public const STATIC_RX = '\.(?:jpe?g|png|gif|webp|avif|svg|ico|bmp|tiff?|css|js|mjs|map|json|woff2?|ttf|otf|eot|mp4|webm|ogv|mp3|ogg|wav|m4a|mov|pdf|txt|xml)$';
    /** What a self-declared crawler is still counted for. */
    public const SCRIPT_RX = '\.(?:php\d?|phtml|phar|asp|aspx|jsp|cgi|pl|py|sh|env|sql|zip|bak|old|tar|gz|rar|7z)$';
    public const CRAWLER_RX = '(?:googlebot|bingbot|applebot|duckduckbot|yandexbot|baiduspider|google-inspectiontool|adsbot-google|mediapartners-google|ahrefsbot|semrushbot|mj12bot|dotbot|petalbot|seznambot)';
    /** A script name with PATH_INFO after it: /shell.php/x.css runs shell.php. */
    /** Plugin/theme enumeration reads these; a browser never asks for them. */
    public const README_RX = '/(?:readme|changelog|license)\.(?:txt|md|html?)$';
    public const SCRIPT_PI_RX = '\.(?:php\d?|phtml|phar|pht|phps|cgi|pl|py|asp|aspx|jsp)/';
    /** Server addresses written into the config, at most. */
    public const SELF_MAX = 256;
    /** [min, max] of each number. net_limit 0 switches the /24 counter off. */
    public const RANGES = ['limit' => [10, 10000], 'window' => [10, 3600], 'block' => [60, 86400], 'net_limit' => [0, 100000]];
    public const ALLOW_MAX = 200;
    public const CUTOFF_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';
    /** Secrets and backups nobody's site serves on purpose. Matched against the decoded, lowercased path. */
    public const SECRET_RX = '(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)*|\.zsh_history|\.bash_history|\.yarnrc(?:\.yml)?|\.npmrc|\.ds_store'
        . '|(?:www|backup|backups|site|public_html|db|dump|database|wwwroot|htdocs|web|html)\.(?:zip|rar|7z|tar|tgz|tar\.gz|sql|sql\.gz|bak))$'
        . '|(?:^|/)\.(?:git|svn|hg|aws|ssh|docker)(?:/|$)';

    /** @return array{enabled:bool,limit:int,window:int,block:int,net_limit:int,allow:string[]} */
    public static function settings(): array
    {
        $s = ['enabled' => Database::setting('waf_scanblock', '1') !== '0'];
        foreach (self::RANGES as $k => $_) {
            $s[$k] = self::clamp($k, Database::setting('waf_scanblock_' . $k, (string) self::DEFAULTS[$k]));
        }
        $s['allow'] = self::parseAllow((string) Database::setting('waf_scanblock_allow', ''))[0];
        return $s;
    }

    /**
     * Save what the panel sent. Keys not sent keep their value.
     * @return array{success:bool,settings:array,rejected:string[]}
     */
    public static function save(array $in): array
    {
        $rejected = [];
        if (array_key_exists('enabled', $in)) {
            Database::setSetting('waf_scanblock', in_array((string) $in['enabled'], ['1', 'true', 'on'], true) ? '1' : '0');
        }
        foreach (self::RANGES as $k => $_) {
            if (array_key_exists($k, $in)) { Database::setSetting('waf_scanblock_' . $k, (string) self::clamp($k, (string) $in[$k])); }
        }
        if (array_key_exists('allow', $in)) {
            $raw = is_array($in['allow']) ? implode("\n", array_map('strval', $in['allow'])) : (string) $in['allow'];
            [$ok, $rejected] = self::parseAllow($raw);
            Database::setSetting('waf_scanblock_allow', implode("\n", $ok));
        }
        return ['success' => true, 'settings' => self::settings(), 'rejected' => $rejected];
    }

    private static function clamp(string $k, string $v): int
    {
        [$lo, $hi] = self::RANGES[$k];
        if (!preg_match('/^\s*-?\d{1,9}\s*$/', $v)) { return self::DEFAULTS[$k]; }
        return max($lo, min($hi, (int) $v));
    }

    /**
     * IP addresses and CIDR networks, one per line or comma separated.
     * @return array{0:string[],1:string[]} [kept, refused]
     */
    public static function parseAllow(string $raw): array
    {
        $ok = []; $bad = [];
        foreach (preg_split('/[\s,]+/', trim($raw)) ?: [] as $t) {
            if ($t === '') { continue; }
            $ip = $t; $bits = null;
            if (strpos($t, '/') !== false) { [$ip, $bits] = explode('/', $t, 2); }
            $v4 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
            $v6 = !$v4 && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
            $bitsOk = $bits === null || (ctype_digit($bits) && (int) $bits >= ($v4 ? 8 : 16) && (int) $bits <= ($v4 ? 32 : 128));
            if (($v4 || $v6) && $bitsOk && count($ok) < self::ALLOW_MAX) {
                $n = strtolower($ip) . ($bits !== null ? '/' . (int) $bits : '');
                if (!in_array($n, $ok, true)) { $ok[] = $n; }
            } else {
                $bad[] = mb_substr($t, 0, 60);
            }
        }
        return [$ok, $bad];
    }

    /**
     * Every address of this server: interfaces (/proc), cPanel's main IP,
     * added IPs and NAT public addresses. Validated, loopback first, bounded.
     * Paths overridable for tests (SG_SELF_IP_FILES: name=path,...).
     * @return string[]
     */
    public static function serverAddresses(): array
    {
        $f = ['fib' => '/proc/net/fib_trie', 'inet6' => '/proc/net/if_inet6', 'mainip' => '/var/cpanel/mainip',
              'ips' => '/etc/ips', 'cpnat' => '/var/cpanel/cpnat'];
        foreach (array_filter(explode(',', (string) getenv('SG_SELF_IP_FILES'))) as $kv) {
            $p = explode('=', $kv, 2);
            if (count($p) === 2 && isset($f[$p[0]])) { $f[$p[0]] = $p[1]; }
        }
        $c = [];
        $read = function (string $p): string { return is_file($p) && is_readable($p) ? (string) @file_get_contents($p, false, null, 0, 1048576) : ''; };
        // fib_trie: "|-- 203.0.113.5" followed by "/32 host LOCAL".
        $prev = '';
        foreach (explode("\n", $read($f['fib'])) as $l) {
            if (preg_match('#/32 host LOCAL#', $l) && preg_match('#([0-9.]+)\s*$#', $prev, $m)) { $c[] = $m[1]; }
            $prev = $l;
        }
        foreach (explode("\n", $read($f['inet6'])) as $l) {
            if (preg_match('/^([0-9a-f]{32})\s/i', $l, $m)) { $c[] = implode(':', str_split(strtolower($m[1]), 4)); }
        }
        $c[] = trim($read($f['mainip']));
        foreach (explode("\n", $read($f['ips'])) as $l) { $c[] = trim(explode(':', $l)[0]); }
        foreach (explode("\n", $read($f['cpnat'])) as $l) { foreach (preg_split('/\s+/', trim($l)) ?: [] as $t) { $c[] = $t; } }
        $out = [];
        foreach ($c as $ip) {
            if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) { continue; }
            $ip = strtolower((string) inet_ntop((string) inet_pton($ip)));
            if (in_array($ip, ['127.0.0.1', '::1', '0.0.0.0', '::'], true) || in_array($ip, $out, true)) { continue; }
            $out[] = $ip;
            if (count($out) >= self::SELF_MAX) { break; }
        }
        return $out;
    }

    /** Addresses of a /24 must have made this many counted misses themselves to share its refusal. */
    public static function netMin(int $limit): int
    {
        return max(2, intdiv($limit, 6));
    }

    /** The rules, for WAFInstaller::writeConfig(). '' when switched off. */
    public static function render(): string
    {
        $s = self::settings();
        if (!$s['enabled']) {
            return "    # Scanner blocking (30120-30131) is switched off in the panel.\n";
        }
        $allow = implode(',', array_merge(['127.0.0.1', '::1'], self::serverAddresses(), $s['allow']));
        $L = (int) $s['limit']; $W = (int) $s['window']; $B = (int) $s['block']; $N = (int) $s['net_limit'];
        // SERV-192: a proxy in front of a hosted site carries every visitor of
        // it, so what it asks of THAT site is not counted and not refused for
        // the count. Probes for secrets are refused one by one as before, and
        // on every other site it is an ordinary address.
        try { $pairs = SiteFront::pairs(); } catch (Throwable $e) {
            $pairs = [];
            Logger::error('Scanner rule: written without the site proxies, which could not be read: ' . $e->getMessage());
        }
        $deny = 'phase:1,deny,status:403,log,auditlog,t:none';
        $r = [];
        $r[] = '    # Scanner blocking (30120-30131): 404 bursts per address and per /24, the cut-off';
        $r[] = '    # user agent and secret-file probes. Refused in phase 1, before WordPress; the';
        $r[] = '    # engine is switched on in the LAST link of each chain, so Detection only still';
        $r[] = '    # refuses these and nothing else. Change the numbers in the panel, not here.';
        $r[] = '    SecRule REMOTE_ADDR "@ipMatch ' . $allow . '" "id:30120,phase:1,pass,nolog,t:none,setvar:tx.sg_sb_allow=1"';
        $r[] = '    SecRule REMOTE_ADDR "@streq %{SERVER_ADDR}" "id:30133,phase:1,pass,nolog,t:none,setvar:tx.sg_sb_allow=1"';
        // SERV-196: crawlers verified by their published ranges (Googlebot,
        // Bingbot, GPTBot, ClaudeBot), by address, never by name: the flood
        // guard refused them on cleaned sites' dead spam links.
        $r[] = '    SecRule REMOTE_ADDR "@ipMatch ' . implode(',', GoodBots::publishedRanges()) . '" "id:30175,phase:1,pass,nolog,t:none,setvar:tx.sg_sb_allow=1"';
        $r[] = '    SecAction "id:30121,phase:1,pass,nolog,initcol:user=sgip_%{REMOTE_ADDR}"';
        $r[] = '    SecRule REMOTE_ADDR "@rx ^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$" "id:30122,phase:1,pass,nolog,t:none,capture,initcol:resource=sgnet_%{TX.1}"';
        if ($pairs) {
            $r[] = '    # Proxies in front of hosted sites, each for its own site (from public DNS).';
            $r[] = '    SecAction "id:30158,phase:1,pass,nolog,setvar:\'tx.sg_sb_pair=%{REMOTE_ADDR} %{SERVER_NAME}\'"';
            $r[] = '    SecRule TX:SG_SB_PAIR "@rx ^(?:' . implode('|', array_map(function ($p) { return preg_quote($p); }, $pairs))
                 . ')$" "id:30159,phase:1,pass,nolog,t:none,t:lowercase,setvar:tx.sg_sb_front=1,setvar:tx.sg_sb_nocount=1"';
        }
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30123,' . $deny . ',msg:\'ServerScrub: scanner refused (too many missing pages from this address)\',chain"';
        if ($pairs) { $r[] = '        SecRule &TX:SG_SB_FRONT "@eq 0" "chain"'; }
        $r[] = '        SecRule USER:BLOCK "@eq 1" "setenv:SG_WAF_DENIED=1,ctl:ruleEngine=On"';
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30124,' . $deny . ',msg:\'ServerScrub: scanner refused (too many missing pages from this /24)\',chain"';
        if ($pairs) { $r[] = '        SecRule &TX:SG_SB_FRONT "@eq 0" "chain"'; }
        $r[] = '        SecRule RESOURCE:BLOCK "@eq 1" "chain"';
        $r[] = '        SecRule USER:N404NET "@ge ' . self::netMin($L) . '" "setenv:SG_WAF_DENIED=1,ctl:ruleEngine=On"';
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30125,' . $deny . ',msg:\'ServerScrub: scanner refused (cut-off browser name used by secret-file hunters)\',chain"';
        $r[] = '        SecRule REQUEST_HEADERS:User-Agent "@streq ' . self::CUTOFF_UA . '" "setenv:SG_WAF_DENIED=1,ctl:ruleEngine=On"';
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30126,' . $deny . ',msg:\'ServerScrub: scanner refused (probe for secrets or a site backup)\',chain"';
        $r[] = '        SecRule REQUEST_FILENAME "@rx ' . self::SECRET_RX . '" "t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,setenv:SG_WAF_DENIED=1,ctl:ruleEngine=On"';
        // 30132: public scanners probe this back-door family at X/X/cache.php
        // (images/images, cgi-bin/cgi-bin, wp-admin/css/colors/<s>/<s>,
        // wp-includes/blocks/<b>/<b>); no gated plugin or core release has a
        // cache.php in such a folder (prod, 16 Dec 2026).
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30132,' . $deny . ',msg:\'ServerScrub: scanner refused (probe for a back door: cache.php in a doubled folder)\',chain"';
        $r[] = '        SecRule REQUEST_FILENAME "@rx (?:^|/)([^/]+)/\\1/cache\\.php$" "t:none,t:urlDecodeUni,t:normalizePath,t:lowercase,setenv:SG_WAF_DENIED=1,ctl:ruleEngine=On"';
        $r[] = '    # What does not count, decided on the request as sent (phase 1; after WordPress\'s';
        $r[] = '    # rewrite the file name is index.php): a missing image, stylesheet, script file,';
        $r[] = '    # font or media file never; for a self-declared search crawler, anything but scripts.';
        $r[] = '    # A script name with a path after it (/shell.php/x.css runs shell.php) always counts.';
        $r[] = '    SecRule REQUEST_FILENAME "@rx ' . self::STATIC_RX . '" "id:30134,phase:1,pass,nolog,t:none,t:urlDecodeUni,t:lowercase,chain"';
        $r[] = '        SecRule REQUEST_FILENAME "!@rx ' . self::SCRIPT_PI_RX . '" "t:none,t:urlDecodeUni,t:lowercase,chain"';
        $r[] = '        SecRule REQUEST_FILENAME "!@rx ' . self::README_RX . '" "t:none,t:urlDecodeUni,t:lowercase,setvar:tx.sg_sb_nocount=1"';
        $r[] = '    SecRule REQUEST_HEADERS:User-Agent "@rx ' . self::CRAWLER_RX . '" "id:30135,phase:1,pass,nolog,t:none,t:lowercase,chain"';
        $r[] = '        SecRule REQUEST_FILENAME "!@rx ' . self::SCRIPT_RX . '" "t:none,t:urlDecodeUni,t:lowercase,chain"';
        $r[] = '        SecRule REQUEST_FILENAME "!@rx ' . self::SCRIPT_PI_RX . '" "t:none,t:urlDecodeUni,t:lowercase,setvar:tx.sg_sb_nocount=1"';
        $r[] = '    # The same missing page again from the same address, straight after: people behind';
        $r[] = '    # one office or carrier address following one dead link. A scanner never repeats.';
        // Kept from phase 1: by phase 5 WordPress's rewrite has made it index.php.
        // The whole URI: /old-shop/?id=N is a different page every time (Q1).
        $r[] = '    SecAction "id:30137,phase:1,pass,nolog,setvar:tx.sg_sb_path=%{REQUEST_URI}"';
        // One of the last two missing pages again, never a script (R4 vs Q4).
        foreach (['30136' => 'LAST404', '30138' => 'PREV404'] as $id => $var) {
            $r[] = '    SecRule USER:' . $var . ' "@streq %{TX.SG_SB_PATH}" "id:' . $id . ',phase:1,pass,nolog,t:none,chain"';
            $r[] = '        SecRule REQUEST_FILENAME "!@rx ' . self::SCRIPT_RX . '" "t:none,t:urlDecodeUni,t:lowercase,chain"';
            $r[] = '        SecRule REQUEST_FILENAME "!@rx ' . self::SCRIPT_PI_RX . '" "t:none,t:urlDecodeUni,t:lowercase,setvar:tx.sg_sb_nocount=1"';
        }
        $r[] = '    # Counting, after the response (phase 5). The window is set when a counter is';
        $r[] = '    # created and never renewed: it does not slide.';
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30127,phase:5,pass,nolog,t:none,chain"';
        $r[] = '        SecRule &TX:SG_SB_NOCOUNT "@eq 0" "chain"';
        $r[] = '        SecRule RESPONSE_STATUS "@streq 404" "chain"';
        $r[] = '        SecRule &USER:N404 "@eq 0" "setvar:user.n404=0,expirevar:user.n404=' . $W . '"';
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30129,phase:5,pass,nolog,t:none,chain"';
        $r[] = '        SecRule &TX:SG_SB_NOCOUNT "@eq 0" "chain"';
        $r[] = '        SecRule RESPONSE_STATUS "@streq 404" "chain"';
        $r[] = '        SecRule &RESOURCE:N404 "@eq 0" "setvar:resource.n404=0,expirevar:resource.n404=' . $W . '"';
        $r[] = '    SecRule &TX:SG_SB_ALLOW "@eq 0" "id:30128,phase:5,pass,nolog,t:none,chain"';
        $r[] = '        SecRule &TX:SG_SB_NOCOUNT "@eq 0" "chain"';
        $r[] = '        SecRule RESPONSE_STATUS "@streq 404" "setvar:user.n404=+1,setvar:resource.n404=+1,setvar:user.n404net=+1,expirevar:user.n404net=' . $W
             . ',setvar:user.prev404=%{USER.LAST404},expirevar:user.prev404=' . $W
             . ',setvar:user.last404=%{TX.SG_SB_PATH},expirevar:user.last404=' . $W . '"';
        $r[] = '    SecRule USER:N404 "@gt ' . $L . '" "id:30130,phase:5,pass,log,auditlog,t:none,msg:\'ServerScrub: more than ' . $L
             . ' missing pages in ' . $W . ' s from one address; refused for ' . $B . ' s\',setvar:user.block=1,expirevar:user.block=' . $B . ',setvar:user.n404=0"';
        if ($N > 0) {
            $r[] = '    SecRule RESOURCE:N404 "@gt ' . $N . '" "id:30131,phase:5,pass,log,auditlog,t:none,msg:\'ServerScrub: more than ' . $N
                 . ' missing pages in ' . $W . ' s from one /24; refused for ' . $B . ' s\',setvar:resource.block=1,expirevar:resource.block=' . $B . ',setvar:resource.n404=0"';
        } else {
            $r[] = '    # 30131, the /24 counter, is switched off (limit 0).';
        }
        return implode("\n", $r) . "\n";
    }
}
