<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/PhpFlow.php';
require_once __DIR__ . '/WeakPatterns.php';
require_once __DIR__ . '/CoreReleaseData.php';
require_once __DIR__ . '/GenuineFiles.php';
require_once __DIR__ . '/CronDaemon.php';
require_once __DIR__ . '/CoreRewriter.php';
require_once __DIR__ . '/TwoSigns.php';
require_once __DIR__ . '/SiteInventory.php';
// Only inside the product: it pulls in libraries that refuse to load without
// SG_ROOT, and the monitor parity tests load Heuristics alone. Without it the
// twin-folder rule's package question is "unknown" (rule 1.5d).
if (defined('SG_ROOT')) { require_once __DIR__ . '/OfficialChecksums.php'; }

/**
 * ServerScrub — Heuristic rule engine
 *
 * WHY THIS EXISTS
 * ---------------
 * The flat pattern list in Scanner.php asks one question per rule: "does this
 * regex appear?" Every genuinely dangerous file found during the October 2026
 * incident response on a live 118-account server answered "no" to all of them.
 *
 * Three findings drove this module:
 *
 *   1. An arbitrary-file-upload backdoor authenticated with
 *      hash_equals('<32 hex>', $_POST['api_key']) and called move_uploaded_file.
 *      Each of those three things alone is ordinary. Together they are a shell.
 *      Eight live copies, two of them on accounts a previous sweep had declared
 *      clean.
 *
 *   2. A 456-byte mu-plugin called health-monitor.php that read ?_wplogin=,
 *      matched a token in usermeta and called wp_set_auth_cookie(). No
 *      obfuscation, no eval, no base64 — textbook WordPress API use. No
 *      signature will ever match it. What condemns it is WHERE it sits and
 *      WHAT it does together: nothing in mu-plugins has any business logging a
 *      user in from a query string.
 *
 *   3. A self-healing persistence framework spread over 22 files, including
 *      wp-content/db.php and object-cache.php — WordPress drop-ins, which load
 *      before every plugin and which the old scanner skipped, because
 *      wp-content was on the "user data, leave alone" list. That is exactly
 *      where the worst of it lived.
 *
 * So a rule here is a CONJUNCTION, optionally scoped to a path, and it can
 * match files that are not .php at all (the framework stashed an encrypted
 * payload in wp-content/uploads/.<hash>.cache, invisible to every scan we ran).
 *
 * RULE SHAPE
 * ----------
 *   name      stable identifier; becomes SG.WP.<name> or SG.HEUR.<name>
 *   severity  low | medium | high | critical
 *   why       one line shown to the operator — what the combination means
 *   all       every regex must match                        (required)
 *   any       at least one must match, if present
 *   none      none may match — the false-positive brake
 *   path      regex the file path must match, if present
 *   not_path  regex the file path must NOT match, if present
 *   min_hits  for 'any': how many must match (default 1)
 *
 * FALSE POSITIVES
 * ---------------
 * `none` is not decoration. The hash-key rule was validated against 19,666
 * legitimate WordPress core and plugin files and matched none of them, and it
 * only stayed that way because the brakes are there. A rule that fires on a
 * customer's live site costs more than the malware it was looking for: high
 * and critical severities delete without a copy by default.
 *
 * Keep rules narrow. If a rule needs a wide `none` list to behave, it is the
 * wrong rule.
 */

class Heuristics
{
    /* NO MARKER IN ONE PIECE, in any file that ships: a letter in brackets in a
     * regex, two halves in a string. This file, monitor.py and ToolkitFolder.php
     * carried the very words they look for, and a copy of the package in an
     * account lost them to the quarantine while it was being installed
     * (2026-12-14). tests/test_own_files.php runs every rule over every file. */
    /**
     * Paths never examined, built in.
     *
     * WHY OTHER SECURITY TOOLS ARE ON THIS LIST.
     *
     * On a live server this product reported five HIGH threats against
     * ai-bolit — Imunify360's own malware scanner, shipped by CloudLinux. Every
     * one was `SG.RT.eval_base64`, and every one was correct in the narrow
     * sense: those files really do contain eval of a base64 text, because
     * a malware scanner carries the patterns it hunts for.
     *
     * A scanner that flags other scanners is not merely noisy. It teaches the
     * operator that HIGH findings are usually wrong, and the next one that
     * matters gets the same shrug. The signature was right and the product was
     * still wrong.
     *
     * These are vendor-installed trees owned by root, outside any customer's
     * home directory. If one of them is compromised the machine is already
     * lost in ways this module cannot help with, so excluding them costs no
     * real coverage.
     *
     * Customer paths are NOT on this list and never will be by default -- that
     * is what the operator's own exclusions are for.
     */
    private const BUILTIN_SKIP = [
        // cPanel's per-user jail mirrors of system folders. Kept in step with
        // monitor.py: a quarantine through a mirror moves the real file.
        '#^/home\d*/virtfs(?:/|$)#',

        // Our own evidence. Re-judging quarantined malware finds it again.
        '#/(?:malscan_quarantine|malscan_backup)/#',
        '#/serverscrub[_-]?quarantine/#',
        '#/quarantine/\d{4}-\d{2}-\d{2}/#',

        // Imunify360 / CloudLinux, and the ai-bolit engine it ships.
        '#(?:^|/)ai-bolit(?:/|$)#',
        '#^/opt/alt/#',
        '#^/(?:usr/share|var|opt)/imunify360(?:/|$)#',
        '#^/usr/share/av-defender(?:/|$)#',
        '#^/var/imunify360-webshield(?:/|$)#',

        // Other scanners, for exactly the same reason.
        '#^/usr/local/maldetect(?:/|$)#',
        '#^/usr/local/cpguard(?:/|$)#',
        '#^/var/lib/(?:clamav|rkhunter)(?:/|$)#',
        '#^/usr/share/clamav(?:/|$)#',

        // cPanel's own vendored third-party code, which it manages and
        // replaces on every update.
        '#^/usr/local/cpanel/3rdparty/#',

        // An account's logs and statistics: see STATS_RX and statsData().
    ];

    /**
     * An account's logs and statistics: data, outside the web root, and full
     * of attack strings because they record attacks. The daily scan
     * quarantined logs/modsec2_*.gz, tmp/awstats/*.txt and tmp/analog/<n>/cache
     * (prod, 16 Dec 2026), so they were excluded outright -- and a PHP shell
     * or an ELF dropped in ~/tmp/awstats/ was then never examined by anything
     * (SERV-129). Their data is still skipped; a file shaped like a program is
     * scanned, and a hit there is only reported (Scanner::placeLeftInPlace).
     * The monitor still skips these folders outright (monitor.py BUILTIN_SKIP).
     */
    public const STATS_RX = '#^/home\d*/[^/]+/(?:logs|access-logs|tmp/(?:awstats|analog|webalizer|webalizerftp))/#';
    /** The same folders relative to a home the caller names (an account under any root). */
    public const STATS_REL = '#^(?:logs|access-logs|tmp/(?:awstats|analog|webalizer|webalizerftp))/#';

    /** Names that are programs wherever they are (SERV-129): scanned even in logs/stats folders. */
    public const RUNNABLE_EXT = ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'phps',
                                 'sh', 'bash', 'pl', 'py', 'cgi', 'so'];

    /** A program by its name, or by its first bytes: an ELF header or a #! line. Reads 4 bytes of an extension-less file. */
    public static function runnableShape(string $path): bool
    {
        $b = basename(str_replace('\\', '/', $path));
        $dot = strrpos($b, '.');
        if ($dot !== false && $dot > 0) {
            $ext = strtolower(substr($b, $dot + 1));
            if (in_array($ext, self::RUNNABLE_EXT, true) || preg_match('/^php\d*$/', $ext)) { return true; }
            return false;
        }
        if (!@is_file($path) || @is_link($path)) { return false; }
        $h = (string) @file_get_contents($path, false, null, 0, 4);
        return $h === "\x7fELF" || strncmp($h, '#!', 2) === 0;
    }

    /** Is this under an account's logs or stats folders? $home: the account home, when the caller knows it. */
    public static function inStats(string $path, string $home = ''): bool
    {
        $p = str_replace('\\', '/', $path);
        $h = rtrim(str_replace('\\', '/', $home), '/');
        if ($h !== '' && strpos($p, $h . '/') === 0) { return preg_match(self::STATS_REL, substr($p, strlen($h) + 1)) === 1; }
        return preg_match(self::STATS_RX, $p) === 1;
    }

    /** Ordinary log or stats data, skipped by every scan. A folder is never: it is walked for programs. */
    public static function statsData(string $path, string $home = ''): bool
    {
        $p = str_replace('\\', '/', $path);
        if (substr($p, -1) === '/' || !self::inStats($p, $home)) { return false; }
        return !self::runnableShape($p);
    }

    /**
     * A folder holding this file is never walked, by any engine (17 Dec 2026:
     * the daily scan took 21,621 files of an operator's incident-response
     * folder, ServerScrub's own quarantine backups among them).
     */
    public const NOSCAN_MARKER = '.serverscrub-noscan';

    /**
     * Is this folder marked never to be scanned?
     *
     * Gabbar, 18 Dec 2026 (stopped 4.41.2): the first cut honoured the file
     * wherever it was, so anybody who could write to a site could drop it in
     * public_html and hide the site from every scan. It counts only when
     *   - the marker is a regular file, not a link, owned by root and not
     *     group- or other-writable;
     *   - the folder and every folder above it, up to /, are owned by root
     *     and not group- or other-writable;
     *   - the folder is not inside, and does not contain, any account's home
     *     (/etc/passwd, uid > 0) or any web root cPanel knows
     *     (every site's document root, from SiteInventory).
     * Not on Windows (no owners to check). Answers are cached per folder.
     */
    public static function markedNoScan(string $dir): bool
    {
        if (PHP_OS_FAMILY === 'Windows' || !function_exists('posix_getuid')) { return false; }
        $d = @realpath($dir);
        if ($d === false) { return false; }
        // SERV-128 (finding 22): asked by a path that is, or passes through, a
        // link -- a folder an account swaps for a link into the evidence
        // folder -- the answer is no. Only the folder's own path counts.
        if ($d !== '/' . trim(str_replace('\\', '/', $dir), '/')) { return false; }
        if (isset(self::$noscan[$d])) { return self::$noscan[$d]; }
        $ok = self::noScanTrusted($d);
        if (count(self::$noscan) > 2000) { self::$noscan = []; }
        return self::$noscan[$d] = $ok;
    }

    /** @var array<string,bool> */
    private static array $noscan = [];
    /** @var string[]|null account homes and web roots */
    private static ?array $accountRoots = null;

    private static function noScanTrusted(string $d): bool
    {
        $m = $d . '/' . self::NOSCAN_MARKER;
        clearstatcache(true, $m);
        if (!file_exists($m) || is_link($m) || !is_file($m)) { return false; }
        $rootOnly = function (string $p): bool {
            $o = @fileowner($p); $mode = @fileperms($p);
            return $o === 0 && $mode !== false && ($mode & 0022) === 0;
        };
        if (!$rootOnly($m)) { return false; }
        for ($p = $d; ; $p = dirname($p)) {
            if (is_link($p) || !$rootOnly($p)) { return false; }
            if ($p === '/' || dirname($p) === $p) { break; }
        }
        // rtrim: for '/' the old test compared against '//' and passed (finding 23).
        $dd = rtrim($d, '/') . '/';
        foreach (self::accountRoots() as $r) {
            if (strpos($dd, $r . '/') === 0 || strpos($r . '/', $dd) === 0) { return false; }
        }
        return true;
    }

    /** Every account home (/etc/passwd, uid > 0) and cPanel document root. Read once. */
    public static function accountRoots(): array
    {
        if (self::$accountRoots !== null) { return self::$accountRoots; }
        $out = [];
        foreach ((array) @file(getenv('SG_NOSCAN_PASSWD') ?: '/etc/passwd', FILE_IGNORE_NEW_LINES) as $l) {
            $f = explode(':', (string) $l);
            if (count($f) >= 6 && (int) $f[2] > 0 && strlen($f[5]) > 1 && $f[5][0] === '/') { $out[] = rtrim($f[5], '/'); }
        }
        // Every site's document root: cPanel userdata or the vhosts (SERV-137).
        foreach (array_keys(SiteInventory::docroots()) as $d) { $out[] = rtrim((string) $d, '/'); }
        // A home that is / would refuse everything: never a root here. Nor is
        // /root (Shakaal 1, finding 24): EL8's `operator` (uid 11) has /root as
        // its home, so /root counted as an account and evidence kept under it
        // was never honoured. /root is root's; whoever can write there is root.
        return self::$accountRoots = array_values(array_unique(array_filter($out, function ($r) { return $r !== '' && $r !== '/' && $r !== '/root'; })));
    }

    /** Tests only: forget cached answers. */
    public static function resetNoScan(): void { self::$noscan = []; self::$accountRoots = null; }

    /** Settings key holding the operator's own exclusions. */
    public const SETTING = 'scan_exclusions';

    /**
     * WordPress drop-ins. These three filenames are loaded by WordPress itself
     * before any plugin, from wp-content/ directly. Legitimate ones exist
     * (Redis and Memcached object caches, Query Monitor's db.php), so presence
     * alone is not a finding — but their contents are held to a much harder
     * standard than a normal plugin file, because whatever is in them runs on
     * every single request including wp-login.php.
     */
    public const DROPINS = ['db.php', 'object-cache.php', 'advanced-cache.php'];

    /** Path fragment matching the three drop-ins at their only valid location. */
    private const DROPIN_PATH = '#/wp-content/(?:db|object-cache|advanced-cache)\.php$#';

    /** mu-plugins: auto-loaded, cannot be deactivated from the admin UI. */
    private const MU_PATH = '#/wp-content/mu-plugins/#';

    /** Anywhere the attacker's code was found to hide, for path-scoped rules. */
    private const WP_EXEC_PATH = '#/wp-content/(?:mu-plugins|plugins|themes)/|'
                               . '/wp-content/(?:db|object-cache|advanced-cache)\.php$#';

    /**
     * WordPress core and bundled third-party libraries. The behaviour rules
     * that use it (creating an admin, setting an auth cookie, writing
     * usermeta, reading session cookies) describe what core and the libraries
     * plugins bundle do every day: a production dry run of SERV-46 found 1,392
     * such hits on files byte-identical to wordpress.org releases. Core is
     * covered by the core integrity check, and fingerprints still apply.
     * Case-sensitive on purpose: Dokan's includes/Vendor/ is its own code.
     */
    private const CORE_OR_LIBRARY = '#/wp-(?:includes|admin)/|/(?:vendor|vendor_prefixed|vendor-prefixed|jetpack_vendor|node_modules)/#';

    /** A request-controlled value arriving from the client. */
    private const REQ = '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/';

    /** Any way of reaching the network to post stolen data out. */
    private const EXFIL = '/curl_exec\s*\(|curl_init\s*\(|fsockopen\s*\(|'
                        . 'stream_socket_client\s*\(|wp_remote_(?:post|get)\s*\(|'
                        . 'file_get_contents\s*\(\s*[\'"]https?:/i';

    private static ?array $rules = null;

    // ── Rule set ────────────────────────────────────────────────────────────

    /**
     * @return array<int,array<string,mixed>>
     */
    public static function rules(): array
    {
        if (self::$rules !== null) return self::$rules;

        self::$rules = [

            // -- One-line command shells --------------------------------------
            // A system() call on a request value was dropped into the server's default web
            // root in the December 2026 compromise: 30 bytes, too small to learn
            // a fingerprint from, and missed by every existing rule.
            [
                'name'     => 'request_to_exec_oneliner',
                'severity' => 'critical',
                'why'      => 'Passes a value from the web request straight to a system command - '
                            . 'anyone who knows the URL can run commands on the server',
                'all'      => ['/(?:system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[/i'],
                'pre'      => ['$_'],
            ],

            // -- Injected gambling SEO -----------------------------------------
            // Legitimate SEO stays on the site's own topic, in its own language,
            // written through its CMS. Injected spam is a gambling doorway page
            // titled with slot/togel terms, usually Indonesian, on a site that has
            // nothing to do with gambling. Medium: quarantined with a copy, never
            // deleted, because the file is a customer's page.
            [
                'name'     => 'seo_gambling_doorway',
                'pre'      => ['<titl' . 'e>'],
                'severity' => 'medium',
                'report_only' => true,
                'why'      => 'A page titled as an online-gambling doorway - injected SEO spam '
                            . 'that ranks the attacker\'s gambling site on this domain',
                'all'      => ['/<titl[e]>[^<]{0,300}(?:gaco[r]|slot\s*online|situs\s*slot|togel|judi\s*online|maxwi[n]|rtp\s*slot|scatter\s*hitam|sbobe[t]|bandar\s*(?:togel|judi|slot)|slot8[8]|casino\s*online)/i', '/daftar/i', '/login|masuk/i'],
                'any'      => ['/(?:gaco[r]|maxwi[n]|rtp|slot8[8]|scatter|bonus\s*new\s*member)/i'],
            ],
            // 5 Dec 2026: 24 static pages titled "NAGAWIN Game Online x ..."
            // whose gambling links sat in a display:none block. A hidden block
            // with two or more gambling links is spam; one alone, visible
            // lottery links, or hidden tabs saying "slot" are not.
            [
                'name'     => 'seo_gambling_hidden_links',
                'pre'      => ['display', 'visibility', 'font-size', 'left', 'top', 'text-indent'],
                'severity' => 'medium',
                'report_only' => true,
                'why'      => 'A hidden block (display:none or off-screen) holding links to online-gambling sites - '
                            . 'injected SEO spam that search engines read and visitors do not see',
                'all'      => [self::HIDDEN_GAMBLING],
            ],
            [
                'name'     => 'seo_gambling_stuffed',
                'severity' => 'medium',
                'report_only' => true,
                'why'      => 'Three or more commercial online-gambling terms (slot and lottery words) in one page - '
                            . 'keyword stuffing typical of injected SEO spam',
                'any'      => ['/gaco[r]/i', '/maxwi[n]/i', '/scatter\s*hitam/i', '/rtp\s*slot/i', '/slot8[8]/i', '/situs\s*slot/i', '/sbobe[t]/i', '/bocoran\s*(?:rtp|slot)/i'],
                'min_hits' => 3,
                // Three hits need at least one term other than "rtp slot" and
                // "situs slot", so one of these six literals must be present.
                'pre'      => ['gaco' . 'r', 'maxwi' . 'n', 'hitam', 'slot8' . '8', 'sbobe' . 't', 'bocoran'],
            ],
            [
                'name'     => 'seo_cloaking',
                'pre'      => ['http_user_agent'],
                'severity' => 'medium',
                'why'      => 'Shows search engines different content from visitors, fetched from '
                            . 'another server - SEO cloaking, which legitimate code never does',
                'all'      => ['/HTTP_USER_AGENT/', '/googlebot|bingbot|google\.com\/bot/i'],
                'any'      => ['/file_get_contents\s*\(\s*[\'"]https?:/i', '/curl_exec\s*\(/i',
                               '/readfile\s*\(\s*[\'"]https?:/i'],
                'none'     => ['/prerender|rendertron|seo4ajax|ostr\.io/i'],
            ],

            // ── December 2026 server compromise ─────────────────────────────
            //
            // Five shapes taken from files removed from a production server
            // after a root compromise: 117 self-decompressing shells dropped
            // into every account at once, a remote-code loader, goto-flattened
            // droppers, an xNcrypt-packed shell and the escaped close-tag eval they share.
            [
                'name'     => 'shell_self_tail_decompress',
                'pre'      => ['__file__'],
                'severity' => 'critical',
                'why'      => 'Reads the compressed tail of its own file and evals it - '
                            . 'a packed web shell hiding its code after the PHP',
                'all'      => [
                    '/\(\s*\$\w+\s*\(\s*__FILE__\s*\)\s*,\s*-\d+\s*\)/i',
                    '/eval\s*\(/i',
                ],
            ],
            [
                'name'     => 'remote_code_loader',
                'pre'      => ['eval'],
                'severity' => 'critical',
                'why'      => 'Runs PHP code it fetches from another server or takes from the request - '
                            . 'the attacker can change what this file does at any time',
                // SERV-64: also eval of a variable that holds a download (1.6 KB
                // loader pages dropped at site roots, 9-10 Dec 2026). SERV-179 /
                // Shakaal 4.42.1 #83: read with comments blanked (flow
                // code_loader). CodeIgniter's core and HMVC loaders eval a local
                // view file, and their only web address is in a docblock; a URL
                // in an array or built with sprintf still counts, as in 4.42.0.
                'all'      => [self::REMOTE_ALL],
                'any'      => self::REMOTE_ANY,
                'flow'     => 'code_loader',
            ],
            [
                // SERV-71: replaced index.php pages (8 and 22 KB, Dec 2026)
                // that showed visitors an empty page and search engines a
                // full one: goto-scrambled control flow, a remote fetch,
                // decoding and the request in one file. Five gotos at least:
                // hand-written PHP almost never has one.
                'name'     => 'goto_cloaker',
                'pre'      => ['goto'],
                'severity' => 'critical',
                'why'      => 'Scrambled with goto jumps, fetches a page from another server and decides by the '
                            . 'request what to show: search-engine cloaking that replaced this page',
                'all'      => ['/\bgoto\s+[A-Za-z_]\w*\s*;(?:[\s\S]{0,20000}?\bgoto\s+[A-Za-z_]\w*\s*;){4}/', '/(?:curl_exec|file_get_contents)\s*\(/i', '/base64_decode\s*\(/i', '/\$_(?:GET|REQUEST)\b|\$_SERVER\s*\[\s*[\'\"](?:QUERY_STRING|REQUEST_URI|HTTP_USER_AGENT|HTTP_REFERER)/i'],
            ],
            [
                'name'     => 'eval_encoded_close_tag',
                'pre'      => ['eval'],
                'severity' => 'critical',
                'why'      => 'Evals code behind an escaped "?>" - written so the eval '
                            . 'and its payload never appear in plain text',
                'all'      => ['/eval\s*\(\s*"(?:\\\\77\\\\x3e|\\\\x3f\\\\76|\\\\x3f\\\\x3e|\\\\77\\\\76)"/i'],
            ],
            [
                'name'     => 'goto_flattened_dropper',
                'pre'      => ['goto'],
                'severity' => 'critical',
                'why'      => 'Opens with a chain of goto jumps between random labels - '
                            . 'control flow scrambled to defeat reading and signatures',
                'all'      => ['/\bgoto\s+\w/'],
                'flow'     => 'goto_scrambled',
            ],
            [
                'name'     => 'xncrypt_packed',
                'pre'      => ['xncrypt'],
                'severity' => 'critical',
                'why'      => 'Packed with xNcrypt, a tool used to hide web shells',
                'all'      => ['/Protection by xNcryp[t]/i'],
            ],

            // ── The random-directory web-shell kit (December 2026) ───────────
            //
            // ~11,600 files across 64+ accounts, every one missed by 4.39.x and
            // removed by hand. Two of its parts are rules here; the php.ini, the
            // .htaccess files and the random directory chain need more than a
            // regex and live in kitConfig() and randomDirChain() below.
            //
            // fake_well_known is not a rule here: a directory name alone is not
            // evidence (Elementor ships one). See fakeWellKnown().
            //
            // The kit's 324-byte uploader: a query-string password, then the
            // uploaded file written one directory up under the name the client
            // chose. WordPress's own upload handlers never build a destination
            // from '../' and the client's file name.
            [
                'name'     => 'kit_upload_stub',
                'pre'      => ['move_uploaded_file'],
                'severity' => 'high',
                'why'      => 'Writes an uploaded file one directory up under the name the uploader '
                            . 'chose, behind a query-string password - the web-shell kit\'s uploader',
                'all'      => [
                    '/move_uploaded_file\s*\(/i',
                    '/\$_GET\s*\[[^\]]{1,64}\]\s*\)*\s*[!=]==?\s*[\'"]'
                    . '|[\'"][^\'"\r\n]{0,64}[\'"]\s*[!=]==?\s*(?:[a-z_]\w*\s*\(\s*)*\$_GET\s*\[/i',
                ],
                'any'      => [
                    // '../' . $_FILES[...]['name']
                    '/[\'"]\.\.\/[\'"]\s*\.\s*\$_FILES\s*\[[^\]]{1,64}\]\s*\[\s*[\'"]name[\'"]\s*\]/i',
                    // $n = $_FILES[...]['name']; ... '../' . $n
                    '/(\$[A-Za-z_]\w*)\s*=\s*\$_FILES\s*\[[^\]]{1,64}\]\s*\[\s*[\'"]name[\'"]\s*\]\s*;'
                    . '[\s\S]{0,4000}?[\'"]\.\.\/[\'"]\s*\.\s*\1(?!\w)/i',
                ],
            ],

            // ── Upload backdoors ────────────────────────────────────────────
            //
            // The family that was live on eight accounts. A hex constant
            // compared with hash_equals() is a password; combined with a file
            // write whose destination or contents come from the request, it is
            // an upload shell. Real code comparing a hash against a hex
            // constant does not then write the uploaded file somewhere.
            [
                'name'     => 'upload_backdoor_hashkey',
                'pre'      => ['hash_equals'],
                'severity' => 'critical',
                'why'      => 'A 32-hex password checked with hash_equals() guarding a file write — '
                            . 'this is an authenticated arbitrary-file-upload shell',
                'all'      => [
                    '/hash_equals\s*\(/i',
                    '/[\'"][0-9a-fA-F]{32}[\'"]/',
                ],
                'any'      => [
                    '/move_uploaded_file\s*\(/i',
                    '/file_put_contents\s*\(.{0,120}base64_decode/is',
                    '/fwrite\s*\(.{0,80}base64_decode/is',
                ],
                // WordPress core and well-behaved plugins do use hash_equals
                // on nonces and tokens. What they do not do is pair it with a
                // raw upload. The brake is for signed-download and licence
                // code that legitimately verifies a hex digest near a write.
                'none'     => [
                    '/wp_verify_nonce\s*\(|check_admin_referer\s*\(/i',
                    '/current_user_can\s*\(/i',
                ],
            ],

            // A small uploader behind a key in the address: /.Nx_l574di.php
            // (3 Dec 2026, 1,281 bytes) compared $_REQUEST['k'] with a key in
            // the file and saved whatever $_FILES brought. 4.40.3 missed it
            // for 12 days. keyGatedUpload() reads the details.
            [
                'name'     => 'key_gated_uploader',
                'pre'      => ['move_uploaded_file'],
                'severity' => 'critical',
                'why'      => 'A small file that saves any uploaded file once the visitor gives a key written in it. '
                            . 'Nothing asks who is signed in: whoever knows the key can put files, such as web shells, on the site',
                'all'      => ['/(?<![\w$>:])move_uploaded_file\s*\(/i', '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/'],
                'none'     => ['/(?<![\w$>:])(?:wp_verify_nonce|check_admin_referer|check_ajax_referer|current_user_can)\s*\(/i'],
                'flow'     => 'key_gated_upload',
            ],

            // GIF89a emitted from PHP as an escape sequence. A real image is
            // never produced this way; this is camouflage so a request for the
            // backdoor returns something that looks like a picture.
            [
                'name'     => 'upload_backdoor_gifmask',
                'pre'      => ['\\x47\\x49\\x46'],
                'severity' => 'critical',
                'why'      => 'PHP emitting a hand-built GIF89a header — camouflage so the '
                            . 'backdoor returns a fake image to anything that probes it',
                // Sent out, not compared: an image library tests for the
                // same bytes (Smart Slider's TypeGif.php).
                'all'      => [
                    '/\\\\x47\\\\x49\\\\x46\\\\x38\\\\x39\\\\x61/',
                    '/(?:echo|print|die|exit)\s*\(?\s*["\']\\\\x47\\\\x49\\\\x46\\\\x38\\\\x39\\\\x61/i',
                ],
            ],

            // ── Authentication bypass ───────────────────────────────────────
            //
            // The health-monitor.php family: clean code, no obfuscation, and
            // undetectable by signature. Caught on behaviour and location.
            [
                'name'     => 'auth_cookie_from_request',
                'pre'      => ['wp_set_auth_cookie'],
                'severity' => 'critical',
                'why'      => 'Logs a user in from a request parameter via a usermeta token — '
                            . 'a password-free admin backdoor',
                'all'      => [
                    '/wp_set_auth_cookie\s*\(/i',
                    self::REQ,
                    '/usermeta|get_user_meta\s*\(|update_user_meta\s*\(/i',
                ],
                // Legitimate SSO and social-login plugins do set auth cookies
                // from a request. They also check a nonce or verify against
                // the provider first.
                'not_path' => self::CORE_OR_LIBRARY,
                'none'     => [
                    '/wp_verify_nonce\s*\(|check_admin_referer\s*\(|check_ajax_referer\s*\(/i',
                    // Signed or password-checked logins (UpdraftCentral, SSO,
                    // login forms) verify before they set the cookie.
                    '/openssl_verify\s*\(|hash_hmac\s*\(|wp_signon\s*\(|wp_check_password\s*\(|wp_authenticate\s*\(/i',
                ],
                // A one-time login key is consumed (UpdraftCentral's magic
                // link); a planted backdoor token is the persistence and is
                // never removed. The key deleted must be the key looked up:
                // until 4.40.1 any delete_user_meta() in the file was enough.
                'flow'     => 'unconsumed_login_token',
            ],

            // Narrower but unconditional: a drop-in or mu-plugin has no reason
            // to authenticate anyone, nonce or not.
            [
                'name'     => 'auth_cookie_in_dropin',
                'pre'      => ['wp_set_auth_cookie', 'wp_set_current_user'],
                'severity' => 'critical',
                'why'      => 'A WordPress drop-in or mu-plugin that sets an auth cookie — '
                            . 'these load before every plugin and must never log anyone in',
                'path'     => '#/wp-content/mu-plugins/|'
                            . '/wp-content/(?:db|object-cache|advanced-cache)\.php$#',
                'all'      => [
                    '/wp_set_auth_cookie\s*\(|wp_set_current_user\s*\(/i',
                ],
            ],

            // A drop-in that decrypts code and runs it. Production, 15 Dec
            // 2026: wp-content/db.php, loaded on every request, a class
            // "Secure" (AES-256-CBC, PBKDF2, HMAC) decrypting a 4 KB literal
            // into a closure that called eVaL. 4.40.3 only reported it as
            // eval_decoded_payload. No database or cache drop-in (W3TC, Query
            // Monitor, HyperDB, LudicrousDB...) decrypts anything or evals.
            [
                'name'     => 'dropin_decrypt_eval',
                'pre'      => ['openssl_decrypt'],
                'severity' => 'critical',
                'why'      => 'A WordPress drop-in (db.php, object-cache.php or advanced-cache.php) that decrypts code '
                            . 'and runs it with eval. Drop-ins load on every request; none that is genuine does this',
                'path'     => '#/wp-content/(?:db|object-cache|advanced-cache)\.php$#',
                'all'      => [
                    '/(?<![\w$>:])openssl_decrypt\s*\(/i',
                    '/(?<![\w$>:])eval\s*\(/i',
                ],
            ],

            // Code kept on a blockchain ("EtherHiding") or handed out by a
            // cloaking service, fetched and run. The fake plugin HSEO (Dec
            // 2026) asked a BSC test-net node and ran the answer with eval();
            // 4.40.3 only reported it. Genuine web3 plugins ask the same nodes
            // but never run the answer: none of 7,767 PHP files in 30 of them.
            [
                'name'     => 'blockchain_payload_eval',
                'pre'      => self::CHAIN_PRE,
                'severity' => 'critical',
                'why'      => 'Fetches code from a blockchain node or a cloaking service and runs it. The code is kept '
                            . 'where no file holds it, so it can be changed at any time; no genuine plugin runs what such a service returns',
                'all'      => [self::CHAIN_HOST],
                'any'      => [self::CHAIN_EVAL, self::CHAIN_INCLUDE],
                'flow'     => 'chain_run',
            ],

            // ── Rogue administrators ────────────────────────────────────────
            [
                'name'     => 'admin_creator',
                'pre'      => ['wp_insert_user', 'wp_create_user'],
                'severity' => 'critical',
                'why'      => 'Creates an administrator account in code',
                // With the login or password written into the code: an
                // installer, a migration or a user screen passes variables.
                'all'      => [
                    '/wp_insert_user\s*\(|wp_create_user\s*\(/i',
                    '/[\'"]administrator[\'"]/i',
                    '/wp_create_user\s*\(\s*[\'"][^\'"]{1,60}[\'"]|[\'"]user_(?:login|pass)[\'"]\s*=>\s*[\'"][^\'"]{1,100}[\'"]/i',
                ],
                'not_path' => self::CORE_OR_LIBRARY,
                'none'     => [
                    // The installer and user-management screens legitimately do
                    // this behind a capability check.
                    '/current_user_can\s*\(\s*[\'"](?:create_users|promote_users|manage_options)/i',
                ],
            ],

            // A fabricated role is a better detector than any password-hash
            // check. The framework registered 'internal_cache_sync' with
            // administrator capabilities; the accounts themselves had proper
            // bcrypt hashes and backdated registration dates, so every
            // hash-format and date-window test missed them.
            //
            // NARROWED ON PURPOSE. "add_role() with edit_users" is not enough:
            // WooCommerce's shop_manager holds edit_users legitimately, and so
            // do several LMS and membership plugins. A file-content rule
            // cannot know which roles a server's plugins are entitled to
            // register, so this one only fires when the role NAME reads like
            // infrastructure rather than a job — cache, sync, backup, system.
            // That is exactly the shape the attacker chose, and it is the
            // shape no real plugin uses for a user-facing role.
            //
            // WPDatabaseScanner::checkRoles() is the authoritative detector:
            // it reads the roles actually registered on the site, diffs them
            // against a maintained allowlist, and can say how many accounts
            // hold each one. This rule catches the file before the role is
            // ever created; that one catches it afterwards.
            [
                'name'     => 'role_injection',
                'pre'      => ['add_role'],
                'severity' => 'high',
                'why'      => 'Registers a role named like infrastructure that carries '
                            . 'administrator capabilities — how backdoor accounts hide '
                            . 'from a scan that only looks for administrators',
                'all'      => [
                    '/add_role\s*\(\s*[\'"][a-z0-9_\-]*'
                    . '(?:cache|sync|backup|system|internal|helper|monitor|cron|daemon)'
                    . '[a-z0-9_\-]*[\'"]/i',
                ],
                'any'      => [
                    '/[\'"]edit_users[\'"]/i',
                    '/[\'"]manage_options[\'"]\s*=>\s*(?:true|1)/i',
                    '/[\'"]promote_users[\'"]/i',
                    '/[\'"]unfiltered_upload[\'"]/i',
                ],
                'path'     => self::WP_EXEC_PATH,
            ],

            // ── Credential theft ────────────────────────────────────────────
            //
            // The 143 KB stealer on 39 copies of one reseller's sites, dated
            // June-July 2025 — a separate and much older compromise than the
            // one we were called in for. It harvested payment-processor keys.
            [
                'name'     => 'payment_key_harvest',
                'severity' => 'critical',
                'why'      => 'Reads payment-processor secrets and has a way to send them out',
                'all'      => [ self::EXFIL ],
                'any'      => [
                    '/STRIPE_(?:SECRET|KEY|API)/i',
                    '/AWS_SECRET_ACCESS_KEY/i',
                    '/BRAINTREE_PRIVATE_KEY/i',
                    '/AUTHORIZE_NET_TRANSACTION_KEY/i',
                    '/PAYPAL_CLIENT_SECRET/i',
                ],
                'min_hits' => 2,
                'pre'      => ['stripe_', 'aws_secret_access_key', 'braintree_private_key',
                               'authorize_net_transaction_key', 'paypal_client_secret'],
            ],

            [
                'name'     => 'session_cookie_harvest',
                'severity' => 'critical',
                'why'      => 'Reads WordPress authentication cookies or session tokens and '
                            . 'has a way to send them out — account takeover without a password',
                // Reading the cookie's VALUE, not naming the constant (page
                // caches name it to decide whom to serve from cache).
                'all'      => [ self::EXFIL ],
                'any'      => [
                    '/\$_COOKIE\s*\[\s*(?:SECURE_AUTH_COOKIE|LOGGED_IN_COOKIE|AUTH_COOKIE)\s*\]/',
                    '/[\'"]session_tokens[\'"]/',
                ],
                'pre'      => ['$_cookie', 'session_tokens'],
                'not_path' => self::CORE_OR_LIBRARY,
                'none'     => [
                    // Core's own cookie handling, and security plugins that
                    // legitimately report sessions, run from wp-includes.
                    '#/wp-includes/pluggable\.php#',
                ],
            ],

            // Hooking the login form to capture the plaintext password. The
            // hash in the database is useless to an attacker who already has
            // database access; the plaintext is what gets reused elsewhere.
            [
                'name'     => 'login_password_capture',
                'pre'      => ['add_action'],
                'severity' => 'critical',
                'why'      => 'Hooks the login flow and ships the submitted password somewhere',
                'all'      => [
                    '/add_action\s*\(\s*[\'"](?:wp_login|wp_authenticate|login_form)/i',
                    '/\$_POST\s*\[\s*[\'"](?:pwd|password|user_pass)[\'"]\s*\]/i',
                    self::EXFIL,
                ],
            ],

            // ── Persistence and self-healing ────────────────────────────────
            //
            // The locale-cache framework. 22 executor files, any one of which
            // rebuilt the other 21, plus eight storage layers including a
            // draft post and two dotfiles with no .php extension. We deleted
            // the mu-plugin and declared it stopped; it came back twice,
            // because wp-config.php, db.php and object-cache.php all load
            // earlier than mu-plugins and each one was an executor.
            //
            // Until v4.39.2 this was four independent whole-file regexes: a
            // database read, a file write, and a decode or a '<?php' string,
            // anywhere in the file. Any large plugin class has all three, so
            // Elementor's uploads-manager.php and template-library local.php,
            // WooCommerce's class-wc-admin-settings.php and class-wc-email.php
            // and four Wordfence files (13 file-instances across 3 plugins)
            // matched, and the monitor would quarantine them on every install
            // or update. The regexes are now only a cheap pre-gate; the
            // verdict is storedPayloadToFile(), which requires the value read
            // from the database to be what gets written.
            [
                'name'     => 'self_healing_dropper',
                'severity' => 'critical',
                'pre'      => ['file_put_contents', 'fwrite', 'fputs'],
                'why'      => 'Writes a value read from the database to a file, decoded '
                            . 'or as PHP — a self-healing loader that rebuilds itself after deletion',
                // Write first: about 1 file in 190 writes a file, so the
                // longer read pattern is tried on almost nothing.
                'all'      => [
                    '/file_put_contents\s*\(|fwrite\s*\(|fputs\s*\(/i',
                    '/get_(?:option|site_option|network_option|transient|site_transient|post_meta|theme_mod)\s*\('
                    . '|\$wpdb\s*->\s*get_/i',
                ],
                'flow'     => 'stored_payload_to_file',
                'path'     => self::WP_EXEC_PATH,
                'none'     => [
                    // Caching and minification plugins write generated PHP.
                    // They do it from a known plugin directory, under a
                    // plugin header, and they do not decrypt it first.
                    '#/wp-content/plugins/(?:w3-total-cache|wp-super-cache|'
                    . 'litespeed-cache|wp-rocket|autoptimize|wp-optimize|'
                    // A backup plugin writing its own index.php guard and a
                    // translator writing its config.php from its settings:
                    // official files in the SERV-46 gate (a stopgap until the
                    // flow can tell a settings file from a payload).
                    . 'backuply|gtranslate)/#',
                ],
            ],

            // A script that removes itself after running. The droppers that
            // planted login tokens did this — 118 of them across 56 accounts,
            // every one gone by the time any scheduled scan would have run.
            // Near-zero legitimate use outside of installers.
            [
                'name'     => 'self_deleting_script',
                'pre'      => ['unlink'],
                'severity' => 'critical',
                'why'      => 'Deletes itself after executing — a dropper covering its tracks',
                'all'      => [
                    '/@?unlink\s*\(\s*__FILE__\s*\)/i',
                ],
                // Not a plugin or theme's own subfolders: backup and
                // management plugins ship one-shot helpers that remove
                // themselves (Backup Migration's .autologin.php, ManageWP).
                'not_path' => '#/(?:wp-admin/includes/upgrade|wp-admin/install)\.php$'
                            . '|/wp-content/(?:plugins|themes)/[^/]+/[^/]+/#',
            ],

            // Planting the login token the auth-bypass loader looks for.
            [
                'name'     => 'login_token_plant',
                'pre'      => ['_user_meta'],
                'severity' => 'critical',
                'why'      => 'Writes a long secret into usermeta against an administrator — '
                            . 'planting the key for a password-free login backdoor',
                // The secret is written AS the value: a random-looking literal
                // (letters and digits, no underscores, so not a meta key)
                // inside the update_user_meta() call. "A 20-character literal
                // anywhere in the file" matched every plugin with a long meta
                // key: 203 official files on production.
                'all'      => [
                    '/(?:update|add)_user_meta\s*\([^;]{0,300}?[\'"](?=[A-Za-z0-9]{24,}[\'"])(?=[A-Za-z]*\d)(?=\d*[A-Za-z])[A-Za-z0-9]{24,}[\'"]/i',
                ],
                'any'      => [
                    '/[\'"]administrator[\'"]/i',
                    '/WHERE\s+meta_key|usermeta/i',
                ],
                'path'     => self::WP_EXEC_PATH,
                'not_path' => self::CORE_OR_LIBRARY,
                'none'     => [
                    '/current_user_can\s*\(/i',
                    '/wp_verify_nonce\s*\(/i',
                ],
            ],

            // wp-config.php is not a place for code. It defines constants and
            // includes wp-settings.php. Anything that pulls in a file from
            // wp-content, or defines a function, was put there by someone.
            [
                'name'     => 'wpconfig_injection',
                'severity' => 'critical',
                'why'      => 'wp-config.php pulling in code or defining functions — '
                            . 'the earliest-loading injection point there is',
                'path'     => '#/wp-config\.php$#',
                'any'      => [
                    '/(?:include|require)(?:_once)?\s*[\(\s][^;]{0,200}wp-content/i',
                    '/function\s+[a-z_][a-z0-9_]*\s*\(/i',
                    '/eval\s*\(|base64_decode\s*\(|gzinflate\s*\(/i',
                    '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/',
                ],
            ],

            // ── Obfuscation the flat patterns miss ──────────────────────────
            //
            // The stealer used neither base64 nor gzinflate. It carried a long
            // literal and a character-substitution table, then called the
            // decoded name as a variable function — which defeats every
            // eval regex in the old list.
            [
                'name'     => 'charmap_obfuscation',
                'pre'      => ['strtr', 'str_replace'],
                'severity' => 'high',
                'why'      => 'A long literal decoded through a substitution table and called '
                            . 'as a variable function — obfuscation built to miss eval() rules',
                // One literal of 2,000+ characters on one line. The old
                // [^'"]{2000,} also matched 2,000 characters of ordinary code
                // between two quotes: 845 official files on production.
                'all'      => [
                    '/\'[^\'\\\\\n]{2000,}\'|"[^"\\\\\n]{2000,}"/',
                    '/strtr\s*\(|str_replace\s*\(\s*(?:array|\[)/i',
                    '/\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(\s*\$/',
                ],
                // And the three must be one chain: a theme setup wizard had
                // all three, unrelated, 1,000 lines apart (charmapBound()).
                'flow'     => 'charmap_bound',
            ],

            // ── Location-only rules ─────────────────────────────────────────
            //
            // Executable PHP in the uploads directory. WordPress never puts it
            // there. A handful of plugins drop an index.php stub, which is why
            // the rule wants actual code.
            [
                'name'     => 'php_in_uploads',
                'severity' => 'high',
                'why'      => 'Executable PHP inside wp-content/uploads — WordPress never '
                            . 'puts code there, and the directory is web-reachable',
                'path'     => '#/wp-content/uploads/#',
                // WP-Optimize (htaccess-capability-tester, before 3.2.17) left
                // uploads/wpo/server-signature/{on,off}/test.php: this whole
                // file, nothing else (17 Dec 2026).
                'none'     => [self::WPO_SIGNATURE_TEST],
                'any'      => [
                    '/\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\s*\[/',
                    '/\b(?:eval|assert|system|exec|passthru|shell_exec|popen|proc_open)\s*\(/i',
                    '/base64_decode\s*\(/i',
                    '/move_uploaded_file\s*\(/i',
                ],
            ],

            // The encrypted payload stash: a dotfile with a hex name and no
            // .php extension, under uploads or upgrade. Nothing we ran looked
            // at files like this, which is precisely why it was chosen.
            [
                'name'     => 'hidden_payload_stash',
                'severity' => 'high',
                'why'      => 'A hidden, hex-named blob stashed under wp-content — '
                            . 'offline storage for a loader that rebuilds itself',
                'path'     => '#/wp-content/(?:uploads|upgrade|cache)/.*/?\.[0-9a-f]{16,}'
                            . '(?:\.(?:cache|tmp|dat|bin))?$#',
                'any'      => [
                    '/^<\?php/',
                    '/^[A-Za-z0-9+\/]{512,}={0,2}$/m',
                    '/[\x00-\x08\x0e-\x1f]{32,}/s',   // high-entropy binary body
                ],
            ],

            // Core directories duplicated under a different name stay
            // web-reachable and keep serving whatever version they were copied
            // from, long after the site itself is updated.
            [
                'name'     => 'duplicated_core_dir',
                'severity' => 'medium',
                'why'      => 'A renamed copy of a WordPress core directory, still reachable '
                            . 'over HTTP and frozen at whatever version it was copied from',
                'path'     => '#/wp-(?:admin|includes)[0-9_][^/]*/#',
                'all'      => [ '/<\?php/' ],
            ],

            // SERV-73: a 5.7 KB cache.php and a 71 KB file in a web root, both
            // eval + base64_decode, were in no finding of a finished scan. The
            // flat patterns know the plainest spelling but do not run beside
            // ClamAV. Report only: some commercial code is sold this way.
            // Stands aside for any other rule: see evaluate().
            [
                'name'     => 'eval_decoded_payload',
                'pre'      => ['eval', 'assert', 'create_function'],
                'severity' => 'high',
                'report_only' => true,
                'why'      => 'Suspected: decodes hidden code and runs it, or runs what a visitor sends. '
                            . 'Web shells do this; so does some commercial code, so it is left for review',
                'all'      => ['/<\?/'],
                'flow'     => 'eval_hidden',
            ],
        ];

        // Keep the released action boundary. The extended checks create
        // separate findings so their review policy survives database storage.
        foreach (self::$rules as $i => $rule) {
            $name = $rule['name'];
            if (!isset(self::REVIEW_REASONS[$name . '_review'])) continue;
            if ($name === 'auth_cookie_from_request') {
                unset(self::$rules[$i]['flow']);
                self::$rules[$i]['none'][] = '/delete_user_meta\s*\(/i';
                $rule['all'][] = '/delete_user_meta\s*\(/i';
            } else {
                $rule['flow'] = 'stored_data_target';
            }
            $rule['name'] .= '_review';
            $rule['severity'] = 'low';
            $rule['report_only'] = true;
            $rule['why'] = self::REVIEW_REASONS[$rule['name']];
            self::$rules[] = $rule;
        }
        return self::$rules;
    }

    // ── Matching ────────────────────────────────────────────────────────────

    /**
     * Should this file be read at all?
     *
     * Called before the file is opened, so the decision is made on the path
     * alone. This is where the cost control lives: the scanner walks a lot of
     * files and most of them must be rejected without a read.
     *
     * Returns true for PHP by extension, for the three drop-in names wherever
     * they appear, and for the hidden hex-named stash files — which have no
     * PHP extension and would otherwise never be examined.
     */
    public static function shouldInspect(string $path, int $size): bool
    {
        if ($size <= 0 || $size > SCAN_MAX_SIZE) return false;
        // The name first: the ClamAV walk asks this about every image and
        // stylesheet on the server, and the exclusions are the dearer half.
        return self::inspectableName($path, $size) && !self::isExcluded($path);
    }

    private static function inspectableName(string $path, int $size): bool
    {

        // The kit's php.ini and .htaccess. Read for the kit rules and the
        // learned exact match only (see evaluate()), and never above 1 MiB:
        // the 6,088 copies of the kit's php.ini were the one part of it no
        // scan ever opened.
        if (self::kitConfigName($path) !== null) {
            return $size <= self::KIT_CONFIG_MAX;
        }

        if (self::isPhpName($path)) return true;
        $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));

        // HTML, for injected SEO doorway pages: whole static sites were
        // overwritten with 430 KB gambling pages no PHP rule could see.
        if (in_array($ext, ['html', 'htm'], true)) {
            // Not page caches: thousands of copies of the site's own pages.
            return !preg_match('#/wp-content/(?:cache|litespeed|wpo-cache|et-cache|w3tc-cache)/|/cache/page_enhanced/#', $path);
        }

        // Extensionless payloads in the random folders this attacker makes:
        // wp-content/im<hex>/ (e.g. "b03", "027") and five-hex folders at a
        // site root. Real sites keep nothing executable without an extension
        // in either place.
        if (preg_match('#/wp-content/im[0-9a-f]{6,}/[^/.]+$#', $path)
            || preg_match('#/public_html/(?:[^/]+/)?[0-9a-f]{5}/[^/.]+$#', $path)) {
            return true;
        }

        // Hidden hex-named payloads under wp-content. Bounded by extension so
        // this does not turn into "read every file in uploads".
        if (preg_match('#/wp-content/(?:uploads|upgrade|cache)/#', $path)
            && preg_match('#/\.[0-9a-f]{16,}(?:\.(?:cache|tmp|dat|bin))?$#', $path)) {
            return true;
        }

        // Extensionless files are NOT inspected by the rules; the walk admits
        // them separately, for the learned exact match only (exactOnlyName,
        // SERV-45 R1.1).
        return false;
    }

    /**
     * Is this path excluded, by a built-in rule or by the operator?
     *
     * Checked before the file is opened, so it costs a string comparison.
     */
    public static function isExcluded(string $path): bool
    {
        $p = str_replace('\\', '/', $path);

        foreach (self::BUILTIN_SKIP as $re) {
            if (preg_match($re, $p)) return true;
        }
        if (self::statsData($p)) { return true; }
        foreach (self::userExclusions() as $rule) {
            if (self::pathMatches($p, $rule)) return true;
        }
        return false;
    }

    /**
     * Which rule excluded it, for explaining a decision to the operator.
     * Null when nothing did.
     */
    public static function excludedBy(string $path): ?string
    {
        $p = str_replace('\\', '/', $path);
        foreach (self::BUILTIN_SKIP as $re) {
            if (preg_match($re, $p)) return 'built-in';
        }
        if (self::statsData($p)) { return 'built-in'; }
        foreach (self::userExclusions() as $rule) {
            if (self::pathMatches($p, $rule)) return $rule;
        }
        return null;
    }

    /**
     * The operator's exclusions.
     *
     * Plain paths and `*` globs, one per line. Deliberately NOT regular
     * expressions: an operator typing a path should not be able to write
     * something that excludes the entire filesystem by accident, and `.` in a
     * path is a literal dot to everyone except a regex engine.
     *
     * @return array<int,string>
     */
    public static function userExclusions(): array
    {
        $raw = (string)(Database::setting(self::SETTING, '') ?? '');
        $out = [];
        foreach (preg_split('/[\r\n,]+/', $raw) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') continue;
            // A bare "/" or "*" would exclude everything and silently turn the
            // scanner off. Refused rather than honoured.
            if (in_array($line, ['/', '*', '/*', '**'], true)) continue;
            $out[] = str_replace('\\', '/', $line);
        }
        return $out;
    }

    /** Glob-ish match: `*` spans anything but a slash, `**` spans slashes. */
    public static function pathMatches(string $path, string $rule): bool
    {
        if ($rule === '') return false;

        // A rule with no wildcard is a prefix: naming a directory excludes
        // everything under it, which is what an operator means by it.
        if (strpos($rule, '*') === false) {
            $r = rtrim($rule, '/');
            return $path === $r || (strpos($path, $r . '/') === 0);
        }

        $re = preg_quote($rule, '#');
        $re = str_replace('\\*\\*', '\x00', $re);   // ** placeholder
        $re = str_replace('\\*', '[^/]*', $re);
        $re = str_replace('\x00', '.*', $re);
        return (bool)preg_match('#^' . $re . '#', $path);
    }

    /** Add a path to the operator's exclusions. Returns the new list. */
    public static function addExclusion(string $path): array
    {
        $path = trim(str_replace('\\', '/', $path));
        if ($path === '' || in_array($path, ['/', '*', '/*', '**'], true)) {
            return self::userExclusions();
        }
        $list = self::userExclusions();
        if (!in_array($path, $list, true)) {
            $list[] = $path;
            Database::setSetting(self::SETTING, implode("\n", $list));
            Logger::info('Scan exclusion added: ' . $path);
        }
        return $list;
    }

    /** Replace the operator's exclusions wholesale. */
    public static function setExclusions(string $raw): array
    {
        Database::setSetting(self::SETTING, $raw);
        $list = self::userExclusions();
        Logger::info('Scan exclusions set: ' . count($list) . ' rule(s)');
        return $list;
    }

    /** The built-in list, so the panel can show what is already covered. */
    public static function builtinExclusions(): array
    {
        /* THE PRUNES THIS LIST USED TO LEAVE OUT.
         *
         * Scanner::SCAN_SKIP_DIRS prunes these by NAME AT EVERY DEPTH, in both
         * walkers, for every scan type -- and none of them appeared here, so
         * the panel showed a server as covered while four whole categories of
         * directory were never opened. The spec rule is that a scan which
         * skipped directories must not report clean coverage.
         *
         * `.cache` is the one that cost something. The hidden PHP droppers on
         * this server lived in /home/accto/.cache/, re-executed
         * every minute from a user crontab, and were invisible to a FULL scan
         * for that reason. (`.cpanel/caches/` was reachable only because
         * `caches` is not `cache`, which is how arbitrary the prune is.)
         * Removing the prune needs the per-account depth and file-count bounds
         * that do not exist yet -- an unpruned walk of npm/composer caches
         * across 132 accounts, with /home/virtfs multiplying it by 118, is the
         * scan that ran for 59 hours. Until then the hole is at least
         * DISCLOSED, in the panel, where the operator chooses what to scan. */
        return [
            'Our own quarantine and backup trees',
            'Imunify360, ai-bolit and CloudLinux (/opt/alt, /usr/share/imunify360)',
            'Other scanners: maldet, cPGuard, ClamAV and rkhunter databases',
            "cPanel's own bundled third-party code (/usr/local/cpanel/3rdparty)",
            '/home/virtfs and other bind-mounted copies (.snapshot, .zfs, '
          . '.cagefs), which would otherwise be walked once per account',
            "The data in an account's logs and statistics (logs, access-logs, tmp/awstats, "
          . 'tmp/analog, tmp/webalizer): they record attacks. Programs there (PHP, scripts, ELF) '
          . 'are scanned and only reported',
            "A folder named .trash anywhere but the top of an account home. The account's own "
          . '~/.trash is scanned and only reported',
            'Quick scan: mail messages without an attachment that can run code, and messages over '
          . '25 MB (counted). Full scan reads mail as before (scan_mail_storage)',
            'A folder outside every account and web root holding a file named ' . self::NOSCAN_MARKER
          . ' that root owns (an incident-response or evidence folder: the file, the folder and every '
          . 'folder above it owned by root and writable by root alone; nothing below it is scanned, by any engine)',
        ];
    }

    private const SEVERITY = ['low' => 0, 'medium' => 1, 'high' => 2, 'critical' => 3];

    /**
     * Evaluate every rule against one file.
     *
     * Returns the highest-severity match, or null. One finding per file is
     * enough — the operator acts on the file, not on each rule it tripped —
     * but the rest are returned in 'also' so a report can show why.
     *
     * $clamWalk: a scan that uses ClamAV. Same rules, same names and severities;
     * rows outside CLAM_ACTING come back report only.
     *
     * @return array{name:string,severity:string,why:string,also:array<int,string>}|null
     */
    public static function evaluate(string $path, string $content, bool $clamWalk = false): ?array
    {
        $hits  = [];
        self::$unchecked = [];
        // SERV-85: what stands behind an exit and __halt_compiler() cannot run.
        $whole = $content;
        $content = WeakPatterns::code($content);
        // One rule that fails costs that rule and nothing else.
        $try = function (string $name, callable $run) {
            PhpFlow::$cut = false;
            try { $r = $run(); } catch (\Throwable $e) { self::$unchecked[] = $name . ': ' . $e->getMessage(); return null; }
            // What was found stands; a "no" from a rule that stopped reading is not one.
            if (!$r && PhpFlow::$cut) { self::$unchecked[] = $name . ': the file repeats more than the rule reads'; }
            return $r;
        };

        // A php.ini or .htaccess is judged by the kit rules and nothing else.
        // Admitting these files must not let forty PHP-shaped regexes loose on
        // every site's rewrite rules.
        if (self::kitConfigName($path) !== null) {
            $hits = $try('the kit rules', function () use ($path, $content) { return self::kitConfig($path, $content); }) ?? [];
        } elseif (self::disguiseName($path)) {
            $i = $try('php_disguised', function () use ($path, $content) { return self::disguiseHit($path, $content); });
            if ($i !== null) { $hits[] = $i; }
        } else {
            $lower = strtolower($content);
            $sha = null;
            foreach (self::rules() as $rule) {
                if ($try($rule['name'], function () use ($rule, $path, $content, $lower) {
                    return self::matches($rule, $path, $content, $lower);
                })) {
                    if ($clamWalk && empty($rule['report_only']) && !in_array($rule['name'], self::CLAM_ACTING, true)
                        && !in_array($rule['name'], TwoSigns::RULES, true)) {
                        $rule['report_only'] = true;
                        $rule['why'] .= '. Scans that use ClamAV only report this rule for now';
                    }
                    // A product's own file at its own place, byte for byte
                    // (GenuineFiles): WPForms' 404 stub, WP Toolkit's sign-in.
                    // Never by folder or shape: those let shells through.
                    $sha = $sha ?? hash('sha256', $content);
                    if (($g = GenuineFiles::forRule($rule['name'], $path, $sha)) !== null) {
                        if ($g['exempt'] === 'none') { continue; }
                        $rule['report_only'] = true;
                        $rule['why'] .= '. The product\'s own file, byte for byte, so it is left in place: ' . $g['why'];
                    }
                    $hits[] = $rule;
                }
            }
            // Installers remove themselves too, and so does the sign-on file a
            // hosting panel writes (SERV-77). By itself it is worth a look.
            foreach ($hits as $i => $x) {
                if ($x['name'] !== 'self_deleting_script') { continue; }
                $s = $try('self_deleting_script', function () use ($path, $content) { return self::signs($path, $content); }) ?? [];
                if ($s) {
                    $hits[$i]['why'] .= '. It also ' . implode(', and ', $s);
                } elseif (self::softaculousSignon($path, $content)) {
                    // SERV-204: Softaculous's own file, as it writes it, is no
                    // finding while it can still be the sign-on in progress (prod:
                    // 31 rows on 9 paths, every one a real sign-on that deleted
                    // itself). Still there an hour later it is reported.
                    if (self::signonFresh($path)) { unset($hits[$i]); continue; }
                    $hits[$i] = ['name' => 'softaculous_signon_review', 'severity' => 'medium', 'report_only' => true,
                                 'why'  => 'The one-time sign-on file Softaculous writes when someone signs in to WordPress from '
                                         . 'cPanel, still here more than an hour after it was written; it deletes itself when it is '
                                         . 'opened. Left in place: if nobody signed in from cPanel, read it'];
                } else {
                    $hits[$i] = ['name' => 'self_deleting_script_review', 'severity' => 'medium', 'report_only' => true,
                                 'why'  => 'Suspected: deletes itself after it has run. Droppers do, and so do installers and the '
                                         . 'sign-on files of hosting panels. Nothing else in it is known to be malware, so it is left for review'];
                }
            }
            $hits = array_values($hits);
            if (self::fakeWellKnown($path, $content)) {
                $hits[] = [
                    'name'     => 'fake_well_known',
                    'severity' => 'high',
                    'why'      => 'PHP inside a "well-known" directory without the leading dot, '
                                . 'beside the kit\'s own marks - a copy of the ACME validation '
                                . 'folder made to hide a web shell',
                ];
            }
            if (self::isPhpName($path) && self::randomDirChain($path)) {
                $hits[] = [
                    'name'     => 'random_dir_chain',
                    'severity' => 'high',
                    'why'      => 'PHP two or three levels down a chain of random seven-character '
                                . 'directories that also holds the kit\'s php.ini or .htaccess',
                ];
            }
            // The December 10 reinfection rules (SERV-45). Code, not table
            // rows, because most of them need the file name as well as the
            // content. They act in the ClamAV walk too.
            foreach ($try('the December rules', function () use ($path, $content, $lower) {
                return self::preventHits($path, $content, $lower);
            }) ?? [] as $ph) { $hits[] = $ph; }
            // images/images/images/cache.php: the kit nests a folder in itself.
            // The folder alone proves nothing; with hidden code it does.
            if (self::isPhpName($path) && preg_match('#/([^/]+)/\\1/\\1/(?:[^/]+/)*[^/]+$#i', str_replace('\\', '/', $path))
                && strpos($lower, '<?') !== false
                && $try('eval_in_repeated_dir', function () use ($content) { return self::evalHidden($content); })) {
                $hits[] = ['name' => 'eval_in_repeated_dir', 'severity' => 'critical',
                           'why'  => 'Decodes hidden code and runs it, in a folder nested three times inside itself '
                                   . '(images/images/images) - where a web-shell kit puts its copies'];
            } elseif (self::isPhpName($path) && preg_match('#/([^/]+)/\\1/(?:[^/]+/)*[^/]+$#i', str_replace('\\', '/', $path))
                && strpos($lower, '<?') !== false
                && $try('eval_in_twin_dir', function () use ($content) { return self::evalHidden($content); })) {
                // SERV-86: x/x once is a place sign only; TwoSigns decides.
                $hits[] = ['name' => 'eval_in_twin_dir', 'severity' => 'high',
                           'why'  => 'Decodes hidden code and runs it, in a folder nested inside itself (x/x)'];
            }
            // SERV-126: the cron daemon's shape in a PHP-named file, nothing else
            // known about it: reported. Under a hidden hex name, or run by a
            // crontab line, the scanner's own hook acts on it (CronDaemon).
            if (strlen($content) >= CronDaemon::SHAPE_MIN && self::isPhpName($path) && CronDaemon::shape($content)) {
                $hits[] = ['name' => 'cron_php_daemon_review', 'severity' => 'high', 'report_only' => true,
                           'why'  => 'Suspected: a PHP daemon on one line that forks, detaches and runs commands. Left for review'];
            }
            // SERV-63: what keeps rewriting index.php after every repair.
            $cw = !self::isPhpName($path) ? null : $try('timed_core_rewriter', function () use ($path, $content, $lower) {
                return CoreRewriter::find($path, $content, $lower);
            });
            if ($cw !== null) {
                $hits[] = ['name' => 'timed_core_rewriter', 'severity' => 'critical', 'report_only' => true,
                           'why'  => 'Suspected: this code writes the site\'s ' . $cw['target'] . ($cw['timed'] ? ' from a timed WordPress job' : ' every time the site loads')
                                   . '. Malware does that so that an infection comes back after every repair. Left in place, because a tool the owner '
                                   . 'installed could do it on purpose. If nobody knows this file, remove it before ' . $cw['target'] . ' is repaired'];
            }
            // A shell stash in a random folder at the top of a site (17 Dec 2026):
            // reported for three days as eval_decoded_payload, never moved.
            if (self::isPhpName($path) && strpos($lower, '<?') !== false
                && $try('shell_stash_dir', function () use ($path, $content) { return self::shellStash($path, $content); })) {
                $hits[] = ['name' => 'shell_stash_dir', 'severity' => 'critical',
                           'why'  => 'A shell stash in a folder at the top of the site: hex-named PHP that decodes hidden code '
                                   . '(base64 or rot13) and runs it with what a visitor sends, or the uploader beside them'];
            }
            $up = !self::isPhpName($path) ? null : $try('open_upload_page', function () use ($path, $content, $lower) {
                return self::openUploadPage($path, $content, $lower);
            });
            // ProjectSend's own helpers: only a report is withdrawn, never an act.
            if ($up === 'report' && self::projectSendFile($path)) { $up = null; }
            if ($up === 'act') {
                $hits[] = ['name' => 'open_upload_page', 'severity' => 'high',
                           'why'  => 'An upload page with no login or password check: anybody who opens it can save a '
                                   . 'file on this site under a name they choose, a web shell included'];
            } elseif ($up === 'report') {
                $hits[] = ['name' => 'open_upload_page_review', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'Suspected: an upload page with no login or password check in it. It loads other '
                                   . 'code, checks the file type or is written in a way that could not be followed, so '
                                   . 'the check may be elsewhere; it is left for review'];
            }
            $lp = !self::isPhpName($path) ? null : $try('login_password_stealer', function () use ($path, $content, $lower) {
                return self::passwordStealer($path, $content, $lower);
            });
            if ($lp === 'act') {
                $hits[] = ['name' => 'login_password_stealer', 'severity' => 'critical',
                           'why'  => self::STEALER_WHY];
            } elseif ($lp === 'report') {
                $hits[] = ['name' => 'login_password_stealer_review', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'Suspected: passes the user name and password of a sign-in on, outside WordPress\'s own files. '
                                   . 'Password stealers do, and so do plugins that sign people in through another service; it is left for review'];
            }
            $fm = !self::isPhpName($path) ? null : $try('standalone_file_manager', function () use ($path, $content, $lower) {
                return self::fileManager($path, $content, $lower);
            });
            if ($fm === 'report' && self::projectSendFile($path)) { $fm = null; }
            $en = !self::isPhpName($path) ? null : $try('eval_by_variable_name', function () use ($content, $lower, $path) {
                return self::evalByName($content, $lower, $path);
            });
            if (self::isPhpName($path) && preg_match('/eval|assert|create_function|exec|system|passthru|popen|proc_open/', $lower)) {
                $mk = strlen($content) <= self::UPL_MAX ? PhpFlow::masks($content) : null;
                if ($mk !== null && $try('shell_behind_login', function () use ($mk, $lower) { return self::shellBehindLogin($lower, $mk[0]); })) {
                    $hits[] = ['name' => 'shell_behind_login', 'severity' => 'critical',
                               'why'  => 'A control panel of an attacker: it checks a password against a hash written in the file itself, '
                                       . 'and then runs code it is sent, downloads or decodes. The login is the attacker\'s own'];
                }
                $pl = $mk === null ? null : $try('packed_loader', function () use ($path, $mk, $content) { return self::packedLoader($path, $mk[0], $mk[1], $content); });
                if ($pl === 'act') {
                    $hits[] = ['name' => 'packed_loader', 'severity' => 'critical',
                               'why'  => 'Nothing but a block of encoded data and the code that runs it, with no sign of the software it '
                                       . 'would belong to. Web shells are packed like this'
                                       . (self::falseFront(str_replace('\\', '/', $path), $content) ? '. It names WordPress\'s front file, and there is no WordPress here' : '')];
                } elseif ($pl !== null) {
                    $hits[] = ['name' => 'packed_loader_review', 'severity' => $pl === 'marked' ? 'medium' : 'critical', 'report_only' => true,
                               'why'  => 'Suspected: mostly a block of encoded data and the code that runs it. '
                                       . ($pl === 'marked' ? 'It has the marks of software that is sold encoded' : 'Web shells and spam pages are packed like this, and so is some sold software')
                                       . ', so it is left for review'];
                }
            }
            // SERV-200: a script that starts as a picture, or behind a few bytes of something else.
            $hd = $try('php_behind_media_header', function () use ($path, $whole) { return self::headerHit($path, $whole); });
            if ($hd !== null) { $hits[] = $hd; }
            // SERV-201: PHP where a front-end library keeps only static files.
            $sf = $try('php_in_static_folder', function () use ($path, $content) { return self::staticFolderHit($path, $content); });
            if ($sf !== null) { $hits[] = $sf; }
            if ($en !== null) {
                $hits[] = $en === 'act'
                    ? ['name' => 'eval_by_variable_name', 'severity' => 'critical',
                       'why'  => 'Runs a long encoded string through functions whose names it puts together in variables. '
                               . 'That hides what it does from everybody, and nothing marks it as software sold encoded']
                    : ['name' => 'eval_by_variable_name_review', 'severity' => 'medium', 'report_only' => true,
                       'why'  => 'Suspected: runs a long encoded string through functions with made-up names, but it has the '
                               . 'marks of software that is sold encoded, so it is left for review'];
            }
            $ca = !self::isPhpName($path) ? null : $try('php_in_core_assets', function () use ($path, $content) {
                return self::coreAssetPhp($path, $content);
            });
            if ($ca !== null) {
                $hits[] = $ca === 'act'
                    ? ['name' => 'php_in_core_assets', 'severity' => 'high',
                       'why'  => 'A working PHP script in a WordPress folder for stylesheets, pictures or scripts, where no '
                               . 'WordPress release has a file of this name']
                    : ['name' => 'php_in_core_assets_review', 'severity' => 'medium', 'report_only' => true,
                       'why'  => 'Suspected: PHP in a WordPress folder for stylesheets, pictures or scripts, at a place no release '
                               . 'we know has one. The release of this site is not known to us, or the file only prints something'];
            }
            if ($fm === 'act') {
                $hits[] = ['name' => 'standalone_file_manager', 'severity' => 'critical',
                           'why'  => 'A complete file manager in one file: whoever opens it can list, upload, change and delete '
                                   . 'files. It belongs to no plugin or framework, and it is open to anybody, scrambled, or in a '
                                   . 'folder only WordPress writes to'];
            } elseif ($fm === 'report') {
                $hits[] = ['name' => 'standalone_file_manager_review', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'Suspected: a complete file manager in one file, with a login of its own, other code it '
                                   . 'loads, or a check by the site\'s software. It may be a tool the site owner installed, so it is left for review. If nobody '
                                   . 'knows it, remove it'];
            }
        }
        if ($content !== $whole && $try('hidden_code_in_data', function () use ($path, $whole) { return WeakPatterns::hidesCode($path, $whole); })) {
            $hits[] = ['name' => 'hidden_code_in_data', 'severity' => 'medium', 'report_only' => true,
                       'why'  => 'Suspected: a data file that cannot run by itself, with PHP code encoded in its data. Look for '
                               . 'the script that reads it; it is left for review'];
        }
        if (!$hits) return null;

        // SERV-86: these rules act only with two independent signs, one of
        // them about what the code does; every engine, the same answer.
        foreach ($hits as $i => $h) {
            if (!in_array($h['name'], TwoSigns::RULES, true)) { continue; }
            $d = TwoSigns::decide($path, $whole);
            $hits[$i]['report_only'] = !$d['act'];
            $hits[$i]['why'] = rtrim($h['why'], '. ') . '. ' . ($d['act'] ? 'Acted on: ' : 'Left for review: ') . $d['why'];
        }
        // A rule that acts beats one that only reports, so a report-only match
        // never hides an actionable one; then the highest severity.
        // The broadest rule there is: it speaks only for a file no other rule names.
        // packed_loader_review says less than any other finding, that one included.
        if (count($hits) > 1) {
            $hits = array_values(array_filter($hits, fn($h) => $h['name'] !== 'packed_loader_review'));
        }
        if (count($hits) > 1) {
            $hits = array_values(array_filter($hits, fn($h) => $h['name'] !== 'eval_decoded_payload'));
            // Nor does this one when another rule that acts knows what the file is.
            // And not on one enormous line: sold modules look like that (SERV-69).
            if (count(array_filter($hits, fn($h) => (empty($h['report_only']) && $h['name'] !== 'packed_loader') || $h['name'] === 'packed_code_review')) > 0) {
                $hits = array_values(array_filter($hits, fn($h) => $h['name'] !== 'packed_loader'));
            }
            // The one that acts whatever auto_quarantine says speaks for both.
            if (in_array('one_time_admin_creator', array_column($hits, 'name'), true)) {
                $hits = array_values(array_filter($hits, fn($h) => strpos($h['name'], 'self_deleting_script') !== 0));
            } elseif (in_array('one_time_admin_creator_review', array_column($hits, 'name'), true)) {
                $hits = array_values(array_filter($hits, fn($h) => $h['name'] !== 'self_deleting_script_review'));
            }
        }
        // Of two that act at one severity, the one that says more: a rule that
        // genuine software meets too must not answer for one that does not.
        $says = function (array $h): array {
            return [empty($h['report_only']), self::SEVERITY[$h['severity']], $h['name'] === 'shell_behind_login' ? 2
                    : ($h['name'] === 'login_password_stealer' ? 1 : (isset(WeakPatterns::singles()[$h['name']]) ? -1 : 0))];
        };
        usort($hits, fn($a, $b) => $says($b) <=> $says($a));
        // That a script makes an administrator is what the owner has to know;
        // that it also removes itself says less. Both stay listed.
        $i = array_search('admin_creator', array_column($hits, 'name'), true);
        if ($i !== false && $hits[0]['name'] === 'self_deleting_script') { array_unshift($hits, array_splice($hits, $i, 1)[0]); }
        $best = $hits[0];

        return [
            'name'     => $best['name'],
            'severity' => $best['severity'],
            'why'      => $best['why'],
            'also'     => array_column(array_slice($hits, 1), 'name'),
            // Alert only: the finding is recorded and raised, nothing is moved.
            'report_only' => !empty($best['report_only']),
        ];
    }

    // ── The random-directory web-shell kit ──────────────────────────────────
    //
    // December 2026: ~11,600 files across 64+ accounts, none of them found by
    // 4.39.x, removed by hand over a day. The kit's php.ini (the most common
    // file in it, 6,088 copies) and its .htaccess files were never opened by
    // the pattern engine at all; nothing looked at its random directories.

    /**
     * The rows of rules() that may act on a file in a scan that uses ClamAV.
     *
     * Until SERV-73 such a scan ran only kit_upload_stub: every other row was
     * skipped on every server with ClamAV, so a goto downloader the product
     * knew was never reported. All of them run now, but 26 rules starting to
     * quarantine on every server on the same night is how 154,323 customer
     * files were moved in November, so the rest only report there, for now.
     * Findings that do not come from rules() act as they always have.
     */
    public const CLAM_ACTING = ['kit_upload_stub', 'goto_flattened_dropper', 'dropin_decrypt_eval', 'blockchain_payload_eval', 'key_gated_uploader'];

    /** Rules whose files are quarantined with a copy, never deleted, whatever policy_high_action says. */
    public const QUARANTINE_ONLY = ['goto_flattened_dropper', 'pear_installer_write', 'standalone_file_manager', 'key_gated_uploader', 'eval_by_variable_name', 'php_in_core_assets',
                                    'one_time_admin_creator', 'open_upload_page', 'php_disguised', 'eval_in_repeated_dir',
                                    'attack_toolkit_file', 'copied_site_config', 'shell_behind_login', 'packed_loader', 'login_password_stealer',
                                    'php_in_core_twin_dir', 'vault_kit_manifest', 'vault_kit_file', 'vault_kit_payload', 'vault_kit_snapshot',
                                    'php_in_twin_dir', 'eval_layered_decode', 'one_variable_obfuscation',
                                    'entry_registry', 'entry_registry_shell', 'entry_registry_file', 'shell_stash_dir',
                                    'cron_php_daemon', 'php_behind_media_header', 'php_behind_prefix', 'php_in_static_folder'];

    /**
     * Acted on for WHERE they are, so their bytes must never become a
     * fingerprint: a copied settings file is byte for byte the customer's own
     * live one, and a toolkit's index.php may be WordPress's empty one. A
     * changed login page must come back under its own rule, which knows what
     * to do with a file the site needs.
     */
    public const NEVER_LEARN = ['attack_toolkit_file', 'copied_site_config', 'login_password_stealer',
                                // A vault-kit snapshot is a copy of the customer's site; its LATEST
                                // and manifest are data. Acted on for where they are, never learned.
                                'vault_kit_manifest', 'vault_kit_file', 'vault_kit_payload', 'vault_kit_snapshot',
                                // The registry is data; the backups beside it are the customer's files.
                                'entry_registry', 'entry_registry_file'];

    /** php.ini and .htaccess are read for the kit rules only, never above this. */
    public const KIT_CONFIG_MAX = 1048576;

    /** The six directives the kit's php.ini holds, and the values it gives them. */
    private const KIT_INI = [
        'safe_mode'         => ['off'],
        'disable_functions' => ['none'],
        'safe_mode_gid'     => ['off'],
        'open_basedir'      => ['off', 'none'],
        'exec'              => ['on', '1'],
        'shell_exec'        => ['on', '1'],
    ];

    /** Directories whose kit php.ini/.htaccess was already read this job: dir => bool. */
    private static array $kitDirs = [];

    /** Bound on that memory. Cleared, not grown, when it fills. */
    private const KIT_DIR_CACHE_MAX = 4096;

    /** Forget what was read about directories. Called at the start of every scan job. */
    public static function resetKitCache(): void
    {
        self::$kitDirs = [];
    }

    /** 'php.ini' or '.htaccess' when the kit's config rules own this file, else null. */
    public static function kitConfigName(string $path): ?string
    {
        $p     = str_replace('\\', '/', $path);
        $slash = strrpos($p, '/');
        $name  = $slash === false ? $p : substr($p, $slash + 1);
        if ($name === 'php.ini') return 'php.ini';
        // As HtaccessGuard::covers(): the whole name, any case.
        if (strcasecmp($name, '.htaccess') === 0) return '.htaccess';
        return null;
    }

    /**
     * Names web servers are commonly set up to run as PHP: .php with up to two
     * digits, .pht, .phtml, .phps and .phar. index.php0, .php8 and .pht were opened by
     * neither engine (SERV-73), nor .phar until SERV-226. Kept in step with monitor.py _PHP_NAME.
     */
    public const PHP_NAME = '/\.(?:php\d{0,2}|pht|phtml|phps|phar)$/iD';

    public static function isPhpName(string $path): bool
    {
        return preg_match(self::PHP_NAME, $path) === 1;
    }

    /** The kit's config rules against a php.ini or .htaccess. @return array<int,array> hits */
    private static function kitConfig(string $path, string $content): array
    {
        if (strlen($content) > self::KIT_CONFIG_MAX) return [];
        if (self::kitConfigName($path) === 'php.ini') {
            $ini = self::kitPhpIni($content);
            if ($ini === null) return [];
            self::noteKitDir($path);
            return [[
                'name'     => 'kit_php_ini',
                'severity' => 'high',
                'why'      => 'php.ini switching exec/shell_exec on or lifting disable_functions and '
                            . 'open_basedir - written by a web-shell kit so its shell can run commands',
                // Whether it may be removed is decided at policy time, on the
                // file as it is then: see Scanner::applyThreatPolicy().
            ]];
        }
        $h = self::kitHtaccess($content, $path);
        if ($h === 'kit_htaccess' || $h === 'lock_htaccess') { self::noteKitDir($path); }
        if ($h === 'kit_htaccess') {
            return [[
                'name'     => 'kit_htaccess',
                'severity' => 'high',
                'why'      => '.htaccess granting access to PHP and to shell and Perl scripts - '
                            . 'written by a web-shell kit so its files can be run from the web',
            ]];
        }
        if ($h === 'lock_htaccess') {
            return [[
                'name'     => 'lock_htaccess',
                'severity' => 'high',
                'why'      => '.htaccess denying PHP and the ".suspected" names other scanners give '
                            . 'web shells - a lock written to stop a shell beside it being replaced or cleaned',
            ]];
        }
        $away = self::siteRedirectAway($path, $content);
        if ($away !== null) {
            return [[
                'name'     => 'site_redirect_away',
                'severity' => $away['severity'],
                'report_only' => true,
                'why'      => '.htaccess sending every visitor to ' . $away['host'] . ' while wp-admin, wp-login.php and the '
                            . 'other WordPress paths still work, so the owner sees nothing wrong - how sites are turned into '
                            . 'gambling doorways. ' . $away['note'] . ' Left in place: an owner may move a site on purpose',
            ]];
        }
        if (self::opensScripts($content, $path)) {
            return [[
                'name'     => 'htaccess_opens_scripts',
                'severity' => 'high',
                'report_only' => true,
                'why'      => '.htaccess giving visitors access to PHP and Perl or shell scripts in a folder for pictures '
                            . 'or uploads - attackers leave one so that a page dropped beside it runs. Left in place: look '
                            . 'for scripts in this folder and below it',
            ]];
        }
        return [];
    }

    /**
     * An .htaccess under wp-content, uploads or a picture folder that opens PHP
     * together with a script type no site needs there (SERV-88; 19 copies of one
     * on a single server). Only an allow counts, so "no PHP in uploads" is not
     * one, nor a plugin that opens its own ajax.php. opens_scripts() in monitor.py.
     */
    public static function opensScripts(string $content, string $path): bool
    {
        if (!preg_match('#/(?:wp-content|uploads?|images?|img|media|gallery)/#i', str_replace('\\', '/', $path))
            || !preg_match_all('/^[ \t]*<Files(?:Match|[ \t]*~)\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))\s*>(.*?)<\/Files(?:Match)?\s*>/ims',
                               $content, $m, PREG_SET_ORDER)) { return false; }
        foreach ($m as $b) {
            $body = (string) $b[4];
            if (!preg_match('/^\s*(?:Allow\s+from\s+all|Require\s+all\s+granted)\b/im', $body)
                || preg_match('/^\s*(?:Deny\s+from\s+all|Require\s+all\s+denied)\b/im', $body)) { continue; }
            $ext = preg_split('/[^a-z0-9]+/', strtolower($b[1] . $b[2] . $b[3]), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            if (in_array('php', $ext, true) && array_intersect($ext, ['pl', 'perl', 'sh', 'bash', 'cgi', 'py', 'suspected'])) { return true; }
        }
        return false;
    }

    private static ?string $cpUsersDir = null;

    /** Tests point this at a sandbox; null is cPanel's own (SiteInventory). */
    public static function setCpanelUsersDir(?string $dir): void
    {
        self::$cpUsersDir = $dir;
        SiteInventory::setCpanelUsersDir($dir);
    }

    /** WordPress paths a hijacking .htaccess passes through so the owner can still sign in. */
    private const WP_EXEMPT = ['wp-admin', 'wp-login', 'wp-content', 'wp-includes', 'wp-json'];
    private const WP_EXEMPT_MIN = 3;

    /**
     * The account's domains (SiteInventory: cPanel's DNS= lines, or the
     * names of the vhosts it owns), or null when unknown. The account is the
     * /home/<user>/ of the path, or the owner of the site holding it.
     * @return string[]|null
     */
    private static function accountDomains(string $path): ?array
    {
        $p = str_replace('\\', '/', $path);
        $user = preg_match('#^/home\d*/([a-z0-9][a-z0-9_.-]{0,31})/#', $p, $m) ? $m[1] : null;
        if ($user === null) {
            $site = SiteInventory::siteForPath($p);
            if ($site === null || $site['owner'] === 'server') { return null; }
            $user = (string) $site['owner'];
        }
        $d = SiteInventory::domainsFor($user);
        return $d ? array_slice($d, 0, 200) : null;
    }

    /**
     * An .htaccess that passes at least three WordPress paths through, then
     * sends everything else to an absolute URL with [R]. Null when not, or when
     * the target is one of the account's domains (or a subdomain of one, or the
     * parent of one). site_redirect_away() in monitor.py.
     * @return array{severity:string,host:string,note:string}|null
     */
    public static function siteRedirectAway(string $path, string $content): ?array
    {
        if (strlen($content) > self::KIT_CONFIG_MAX || stripos($content, 'rewriterule') === false) { return null; }
        $seen = [];
        foreach (preg_split('/\r?\n/', $content) ?: [] as $line) {
            $l = trim($line);
            if ($l === '' || $l[0] === '#') { continue; }
            if (preg_match('/^RewriteRule\s+(\S+)\s+https?:\/\/([a-z0-9.-]+)(?::\d+)?(?:[\/?]\S*)?\s+\[([^\]]*)\]/i', $l, $r)) {
                $all = in_array($r[1], self::CATCH_ALL, true);
                if (!$all || !preg_match('/(?:^|,)\s*R(?:=30[1278])?\s*(?:,|$)/i', $r[3]) || count($seen) < self::WP_EXEMPT_MIN) { continue; }
                $host = strtolower(rtrim($r[2], '.'));
                $doms = self::accountDomains($path);
                if ($doms === null) {
                    return ['severity' => 'medium', 'host' => $host, 'note' => 'The account\'s domains could not be read, so whether ' . $host . ' is the owner\'s was not checked.'];
                }
                foreach ($doms as $d) {
                    if ($host === $d || substr($host, -strlen($d) - 1) === '.' . $d || substr($d, -strlen($host) - 1) === '.' . $host) { return null; }
                }
                return ['severity' => 'high', 'host' => $host, 'note' => $host . ' is none of the account\'s ' . count($doms) . ' domains.'];
            }
            if (preg_match('/^Rewrite(?:Rule|Cond)\b/i', $l)) {
                foreach (self::WP_EXEMPT as $w) { if (stripos($l, $w) !== false) { $seen[$w] = true; } }
            }
        }
        return null;
    }

    private const GAMBLING_WORD = '(?:\\btoto\\b|\\btogel|gaco[r]|\\bjudi\\b|slot\\s*(?:online|gaco[r]|8[8])|maxwi[n]|sbobe[t]|casino\\s*online)';
    private const HIDDEN_GAMBLING = '/<(?:div|span|p|section|ul|ol|li|font|small)\\b[^>]{0,200}style\\s*=\\s*["\'][^"\']{0,200}'
        . '(?:display\\s*:\\s*none|visibility\\s*:\\s*hidden|font-size\\s*:\\s*0(?:px)?\\s*[;"\']|(?:left|top|text-indent)\\s*:\\s*-\\d{3,})'
        . '[^>]{0,200}>(?:[^<]++|<(?!\\/(?:div|section|ul|ol)>))*?<a\\s[^>]{0,300}>[^<]{0,80}' . self::GAMBLING_WORD
        . '(?:[^<]++|<(?!\\/(?:div|section|ul|ol)>))*?<a\\s[^>]{0,300}>[^<]{0,80}' . self::GAMBLING_WORD . '/i';

    /** RewriteRule patterns that match every request. */
    private const CATCH_ALL = ['^', '.', '.*', '^.*', '^.*$', '(.*)', '^(.*)', '(.*)$', '^(.*)$', '^/?(.*)$', '^/(.*)$', '/', '^/?'];

    /** action_taken reason for a kit php.ini that also holds other settings. */
    public const KIT_INI_MIXED = 'it also holds settings that are not the kit\'s; removing it would '
                               . 'remove those too, so review it and remove the kit lines by hand';

    /**
     * Does this php.ini carry the kit's settings? Null when not; otherwise
     * ['whole' => true] when every uncommented, non-blank line is one of the
     * kit's six directives with the kit's value.
     *
     * Fires on exec or shell_exec On/1 (neither is a PHP directive: only a kit
     * writes them), or on disable_functions = NONE together with open_basedir
     * Off/none. An empty "disable_functions =" or a commented ";open_basedir"
     * is the stock file, and does not.
     *
     * @return array{whole:bool}|null
     */
    public static function kitPhpIni(string $content): ?array
    {
        $exec = $dfNone = $obOff = false;
        $whole = true;
        foreach (preg_split('/\r\n|\r|\n/', $content) ?: [] as $line) {
            $l = trim($line);
            if ($l === '' || $l[0] === ';' || $l[0] === '#') continue;
            if (!preg_match('/^([A-Za-z0-9_.\-]+)\s*=\s*(.*)$/', $l, $m)) { $whole = false; continue; }
            $key = strtolower($m[1]);
            $val = self::iniValue($m[2]);
            if (($key === 'exec' || $key === 'shell_exec') && ($val === 'on' || $val === '1')) $exec = true;
            if ($key === 'disable_functions' && $val === 'none') $dfNone = true;
            if ($key === 'open_basedir' && ($val === 'off' || $val === 'none')) $obOff = true;
            if (!isset(self::KIT_INI[$key]) || !in_array($val, self::KIT_INI[$key], true)) $whole = false;
        }
        if (!$exec && !($dfNone && $obOff)) return null;
        return ['whole' => $whole];
    }

    /**
     * Why a kit_php_ini finding must stay where it is, or null when policy may
     * remove it: only a file that is the kit's lines and nothing else.
     *
     * Read again at policy time rather than trusted from detection, and
     * anything uncertain keeps the file: flag and report, do not delete.
     */
    public static function kitPhpIniKeep(string $path): ?string
    {
        if (is_link($path))  return 'it is a symbolic link';
        if (!is_file($path)) return 'it is not a regular file';
        $size = @filesize($path);
        if ($size === false || $size > self::KIT_CONFIG_MAX) return 'it is too large to check';
        $c = AccountRead::contents($path);
        if ($c === false) return 'it could not be read to check what else it holds';
        $ini = self::kitPhpIni($c);
        if ($ini === null) return 'it no longer holds the kit\'s settings';
        return $ini['whole'] ? null : self::KIT_INI_MIXED;
    }

    /** An ini value with its quotes or trailing ;comment removed, lower-cased. */
    private static function iniValue(string $v): string
    {
        $v = trim($v);
        if ($v !== '' && ($v[0] === '"' || $v[0] === "'")) {
            $end = strpos($v, $v[0], 1);
            $v   = $end === false ? substr($v, 1) : substr($v, 1, $end - 1);
        } elseif (($semi = strpos($v, ';')) !== false) {
            $v = substr($v, 0, $semi);
        }
        return strtolower(trim($v));
    }

    /**
     * 'kit_htaccess', 'lock_htaccess' or null.
     *
     * kit_htaccess: a FilesMatch on php that says Require all granted, AND a
     * FilesMatch whose extension list has php plus sh/pl/bash/perl that says
     * Allow from all.
     *
     * lock_htaccess: a FilesMatch denying a list holding both php and
     * "suspected". "suspected" is the suffix other scanners rename shells to;
     * only a lock written to keep one running lists it. A security plugin's
     * "no PHP in uploads" does not.
     *
     * SERV-39 also required an allow of only ^(index.php)$. The December 10
     * variant (1,511 copies, `php|suspected|php7|php8`) allows `.*` instead,
     * so that requirement let every copy of it through. Whether a match may be
     * moved is a separate question: lockHtaccessWhole().
     */
    public static function kitHtaccess(string $content, string $path = ''): ?string
    {
        $codeDir = $path !== '' && self::phpCodeDir($path);
        if (!preg_match_all('/<FilesMatch\s+(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))\s*>(.*?)<\/FilesMatch\s*>/is',
                            $content, $m, PREG_SET_ORDER)) {
            return null;
        }
        $phpGranted = $scriptsAllowed = $lockDeny = $indexOnly = false;
        foreach ($m as $b) {
            $pat  = ($b[1] ?? '') . ($b[2] ?? '') . ($b[3] ?? '');
            $body = (string) ($b[4] ?? '');
            $ext  = array_flip(preg_split('/[^a-z0-9]+/', strtolower($pat), -1, PREG_SPLIT_NO_EMPTY) ?: []);
            $allowAll = (bool) preg_match('/\bAllow\s+from\s+all\b/i', $body);
            $granted  = (bool) preg_match('/\bRequire\s+all\s+granted\b/i', $body);
            $denied   = (bool) preg_match('/\bDeny\s+from\s+all\b|\bRequire\s+all\s+denied\b/i', $body);

            if (isset($ext['php']) && $granted) $phpGranted = true;
            if (isset($ext['php']) && $allowAll
                && (isset($ext['sh']) || isset($ext['pl']) || isset($ext['bash']) || isset($ext['perl']))) {
                $scriptsAllowed = true;
            }
            if (isset($ext['php']) && isset($ext['suspected']) && $denied) $lockDeny = true;
            // The same lock without "suspected": php spelt three or more ways
            // (php|PHP|Php...) is written to beat a case-sensitive match, which
            // no plugin's own rule needs, and it denies PHP where the site runs
            // PHP. Only there: a data folder's deny is the customer's.
            // SERV-49: and only with a sign of the kit beside it -- py or exe
            // in the same list. php|PHP|Php|pHp|phtml alone is ordinary
            // hardening a plugin ships (4.40.0 quarantined it in a plugin
            // folder); it locks nothing in, since no PHP there can run.
            if ($codeDir && $denied && self::phpCaseForms($pat) >= 3
                && (isset($ext['py']) || isset($ext['exe']))) {
                $lockDeny = true;
            }
            if (strtolower(preg_replace('/[\s^$()\\\\]/', '', $pat)) === 'index.php' && ($allowAll || $granted)) {
                $indexOnly = true;
            }
        }
        if ($phpGranted && $scriptsAllowed) return 'kit_htaccess';
        if ($lockDeny)                      return 'lock_htaccess';
        return null;
    }

    /** How many different spellings of "php" (php, PHP, Php...) an extension list holds. */
    private static function phpCaseForms(string $pat): int
    {
        preg_match_all('/(?<![A-Za-z])[Pp][Hh][Pp](?![A-Za-z0-9])/', $pat, $m);
        return count(array_unique($m[0]));
    }

    /**
     * Is $path's folder one whose PHP the site runs: a plugin or theme, core's
     * wp-includes or wp-admin, or a WordPress root? Uploads, caches, logs and
     * backups are not, and a deny on PHP there is ordinary hardening.
     */
    public static function phpCodeDir(string $path): bool
    {
        $p = str_replace('\\', '/', $path);
        if (preg_match('#/wp-content/(?:uploads|cache|upgrade|backup[^/]*|updraft|wflogs|ai1wm-backups|wpvividbackups)/#i', $p)) {
            return false;
        }
        if (preg_match('#/wp-content/(?:plugins|themes|mu-plugins)/|/wp-(?:includes|admin)/#', $p)) return true;
        $d = dirname($p);
        return @is_file($d . '/wp-load.php') && @is_dir($d . '/wp-includes');
    }

    /**
     * Is this .htaccess the lock kit and nothing else? (SERV-45 R1.7a)
     *
     * True only when every directive belongs to the lock: FilesMatch/Files
     * blocks, Order/Allow/Deny/Require, Options, the rewrite lines, IfModule
     * wrappers, comments and blank lines. Anything else -- `# BEGIN WordPress`,
     * cPanel Directory Privacy's AuthType, a cache or security plugin's
     * section, a php_value, a Header -- and the file holds something the
     * customer needs, so it is reported and left where it is.
     */
    public static function lockHtaccessWhole(string $content, string $path = ''): bool
    {
        if (self::kitHtaccess($content, $path) !== 'lock_htaccess') return false;
        foreach (preg_split('/\r\n|\r|\n/', $content) ?: [] as $line) {
            $l = trim($line);
            if ($l === '') continue;
            if ($l[0] === '#') {
                // A section marker is a plugin's or WordPress's own block.
                if (preg_match('/^#\s*(?:BEGIN|END)\b/i', $l)) return false;
                continue;
            }
            if (!preg_match('/^<\/?(?:FilesMatch|Files|IfModule)\b[^>]*>$'
                          . '|^(?:Order|Allow|Deny|Require|Satisfy)\s'
                          . '|^Options\s+[-+]?(?:Indexes|FollowSymLinks|SymLinksIfOwnerMatch|ExecCGI|MultiViews|All|None)'
                          . '(?:\s+[-+]?(?:Indexes|FollowSymLinks|SymLinksIfOwnerMatch|ExecCGI|MultiViews|All|None))*$'
                          . '|^Rewrite(?:Engine|Base|Cond|Rule)\s/i', $l)) {
                return false;
            }
            // Require valid-user / user / group is Directory Privacy, not the kit.
            if (preg_match('/^Require\s+(?:valid-user|user|group|ip|host|env)\b/i', $l)) return false;
            // SERV-81: the kit's access lines say "all" and its rewrites are
            // its own three. An address limit (an owner's on wp-login.php),
            // WordPress's rewrites without markers or an owner's 410 rule
            // make the file the owner's too: it stays.
            if (preg_match('/^(?:Allow|Deny)\s+from\s+(?!all\s*$)/i', $l)) return false;
            if (preg_match('/^Rewrite/i', $l)
                && !preg_match('/^(?:RewriteEngine\s+On|RewriteBase\s+\/|RewriteRule\s+\^index\\\.php\$\s+-\s+\[L\])\s*$/i', $l)) return false;
        }
        return true;
    }

    // ── The December 10 reinfection (SERV-45) ───────────────────────────────
    //
    // The day after the December 2026 clean-up the attacker came back through
    // files it had missed: an ALFA shell under .well-known, a fake "WP Super
    // Cache" plugin, hidden fifteen-digit PHP mailers in site roots, droppers
    // in br<hex>/x<hex> folders under wp-content and wp-includes, a link
    // injector in mu-plugins, a typosquatted wp-conffg.php beside wp-config,
    // and 1,511 copies of a lock .htaccess. None of these is a file name rule
    // on its own: edit.php, my-sites.php, link-parse-opml.php and admin.php
    // were all used, and every one of them is also a real WordPress file.

    /** Rules that act. Kept in step with monitor.py PREVENT_RULES. */
    public const PREVENT_RULES = ['alfa_web_shell', 'file_manager_shell', 'fake_plugin_dropper',
                                  'hidden_numeric_mailer', 'hex_dropper_dir', 'mu_link_injector',
                                  'sql_admin_creator', 'packed_web_shell', 'open_upload_page', 'php_disguised',
                                  'eval_in_repeated_dir', 'attack_toolkit_file', 'copied_site_config', 'standalone_file_manager',
                                  'eval_by_variable_name', 'php_in_core_assets', 'one_time_admin_creator', 'shell_behind_login', 'packed_loader',
                                  'login_password_stealer', 'php_in_core_twin_dir',
                                  'vault_kit_manifest', 'vault_kit_file', 'vault_kit_payload', 'vault_kit_snapshot',
                                  'php_in_twin_dir', 'eval_layered_decode', 'one_variable_obfuscation',
                                  'entry_registry', 'entry_registry_shell', 'entry_registry_file', 'shell_stash_dir',
                                  'cron_php_daemon', 'php_behind_media_header', 'php_behind_prefix', 'php_in_static_folder'];

    /** Rules that only report. Kept in step with monitor.py REPORT_ONLY. */
    public const PREVENT_REPORT = ['php_in_twin_dir_review', 'php_in_twin_dir_leftover', 'product_file_changed', 'htaccess_opens_scripts', 'link_out_of_account', 'link_unclear_review', 'self_deleting_script_review', 'softaculous_signon_review', 'hidden_numeric_php', 'hex_dir_php', 'wp_root_typosquat', 'site_redirect_away', 'seo_gambling_hidden_links',
                                   'sql_admin_creator_review', 'one_time_admin_creator_review', 'packed_code_review', 'packed_loader_review', 'foreign_owner_php',
                                   'open_upload_page_review', 'php_disguised_review', 'attack_toolkit_dir', 'login_password_stealer_review',
                                   'standalone_file_manager_review', 'hidden_code_in_data',
                                   'eval_by_variable_name_review', 'php_in_core_assets_review',
                                   'entry_registry_target', 'entry_registry_log',
                                   'cron_php_daemon_review', 'cron_php_daemon_cron', 'cron_php_daemon_process',
                                   'timed_core_rewriter', 'media_header_php_name', 'php_prefix_review', 'php_in_static_folder_review'];

    /** @return string[] every rule whose findings a person must judge, whichever table it is in */
    public static function reportOnlyRules(): array
    {
        $out = self::PREVENT_REPORT;
        foreach (self::rules() as $r) { if (!empty($r['report_only'])) { $out[] = $r['name']; } }
        return $out;
    }

    /**
     * What an excuse from a 4.40.1 rule still owes the operator. These shapes
     * were excused up to 4.40.1; the checks behind them also describe a genuine
     * LMS registration and 16 of 26 ordinary login idioms, so they are separate
     * rules that only report.
     */
    public const REVIEW_REASONS = [
        'auth_cookie_from_request_review' => 'Review how the login consumes its user metadata token.',
        'self_healing_dropper_review' => 'Review how this code uses a data file written from stored content.',
    ];

    // Extra flow analysis is advisory. Skip it on large or dense inputs.
    // A crafted 400 KB file of include statements held the first version of it
    // for 10 s in the monitor and ended a scan on PHP's memory limit. Mirrors
    // within_review_budget() in monitor.py.
    private const REVIEW_BYTES = 131072;
    private static function withinReviewBudget(string $content): bool
    {
        return strlen($content) <= self::REVIEW_BYTES && substr_count($content, '(') <= 2048
            && substr_count($content, '$') <= 4096;
    }

    /** Every file name WordPress 6.0 to 7.2 ships in a site root that starts with "wp". */
    /** The file names WordPress ships at a site root. */
    public static function rootCoreNames(): array { return self::WP_ROOT_CORE; }

    public const WP_ROOT_CORE = ['wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php',
        'wp-config-sample.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php',
        'wp-mail.php', 'wp-settings.php', 'wp-signup.php', 'wp-trackback.php', 'wp-config.php'];

    /** The ALFA shell's own markers: nobody else writes these down. */
    private const ALFA_MARK = '/__ALF[A]_(?:SHELL_CODE|VERSION__|UPDATE__|SAFEMODE__|SECURE_LOGIN__)/';
    /** Names of it that a block list or a clean-up tool holds, too. */
    private const ALFA_NAME = '(?:\bALF[A]_DATA\b|(?<!\\\\\/)alfacgiap[i]|\bAlfaTea[m]\b)';
    private const ALFA_DOES = '(?<![\w$])(?<!->|::)(?:(?:mkdir|chdir|file_put_contents|symlink)\s*\([^;,]{0,120}?'
                            . '|(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^;]{0,200}?)';

    /**
     * The shell, and not a file that only names it: a marker, or one of the
     * names where the code makes, enters, writes or runs something by it, or in
     * a file that runs what a visitor sends or what it hides. alfa_shell() in
     * monitor.py.
     */
    private static function alfaShell(string $path, string $content): bool
    {
        if (self::rx(self::ALFA_MARK, $content)) { return true; }
        if (!self::rx('/' . self::ALFA_NAME . '/', $content)) { return false; }
        $mk = PhpFlow::masks($content);
        if ($mk === null) { return true; }
        if (PhpFlow::has('/' . self::ALFA_DOES . self::ALFA_NAME . '/i', $mk[0])) { return true; }
        // By a variable or a constant that holds the name.
        PhpFlow::all('/(?:\$(\w+)\s*=(?![=>])|\bdefine\s*\(\s*[\'"](\w+)[\'"]\s*,)[^;,()\[]{0,120}?' . self::ALFA_NAME . '/', $mk[0], $m);
        foreach (array_slice($m[0] ?? [], 0, 8, true) as $i => $x) {
            $v = ($m[1][$i] ?? '') !== '' ? '\$' . $m[1][$i] : '\b' . $m[2][$i];
            if (PhpFlow::has('/' . self::ALFA_DOES . $v . '\b/i', $mk[0])) { return true; }
        }
        $s = self::signs($path, $content);
        return isset($s['asked']) || isset($s['hidden']);
    }

    /** @return array<int,array<string,mixed>> */
    /** A folder named like its parent anywhere inside a plugin or theme (rule 1.5d). */
    /**
     * A guard file that runs nothing (SERV-132): at most 1 KB of an open tag,
     * comments and whitespace, and at most a header() with a 403/404 literal
     * and a single exit/die with a literal. Plugins ship these as index.php
     * ("Silence is golden"); revslider's assets/assets and Redux's
     * extensions/X/X/ ones were flagged in twin folders. Judged by content
     * only: no folder, name or plugin excuses a file. Mirrored by
     * monitor.py inert_guard().
     */
    public const GUARD_MAX = 1024;
    private const GUARD_TOK = '/\G(?:(\s+|\/\/[^\n]*|#[^\n]*|\/\*[\s\S]*?\*\/)|(\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\$]|\\\\.)*")|([A-Za-z_]\w*)|(\d+)|([();,])|(\?>\s*$))/';

    public static function inertGuard(string $content): bool
    {
        if (strlen($content) > self::GUARD_MAX) { return false; }
        if (strncmp($content, "\xEF\xBB\xBF", 3) === 0) { $content = substr($content, 3); }
        if (!preg_match('/^<\?php\s/i', $content . "\n")) { return false; }
        $c = substr($content, 5);
        /* A // or # comment ends at the closing tag (Shakaal 2 #31): a guard
           comment followed by the closing tag, a new opening tag and an
           include of a cookie value runs the include. Anything after the
           closing tag is not a guard. */
        $close = strpos($c, '?>');
        if ($close !== false && trim(substr($c, $close + 2)) !== '') { return false; }
        $t = [];
        for ($i = 0, $n = strlen($c); $i < $n;) {
            if (!preg_match(self::GUARD_TOK, $c, $m, 0, $i) || $m[0] === '') { return false; }
            $i += strlen($m[0]);
            if (($m[1] ?? '') !== '' || ($m[6] ?? '') !== '') { continue; }
            if (($m[2] ?? '') !== '') { $t[] = ['s', $m[2]]; }
            elseif (($m[3] ?? '') !== '') { $t[] = ['w', strtolower($m[3])]; }
            elseif (($m[4] ?? '') !== '') { $t[] = ['n', $m[4]]; }
            else { $t[] = ['p', $m[5]]; }
        }
        return self::guardSeq($t);
    }

    /** [header('... 403|404 ...'[, bool[, 403|404]]);] [exit|die[(literal)][;]] and nothing else. */
    private static function guardSeq(array $t): bool
    {
        $k = 0;
        $is = function (string $type, ?string $v = null) use (&$t, &$k): bool {
            if (!isset($t[$k]) || $t[$k][0] !== $type || ($v !== null && $t[$k][1] !== $v)) { return false; }
            $k++;
            return true;
        };
        if (isset($t[0]) && $t[0] === ['w', 'header']) {
            $k = 1;
            if (!$is('p', '(') || !isset($t[$k]) || $t[$k][0] !== 's' || !preg_match('/\b40[34]\b/', $t[$k][1])) { return false; }
            $k++;
            if ($is('p', ',')) {
                if (!isset($t[$k]) || $t[$k][0] !== 'w' || !in_array($t[$k][1], ['true', 'false'], true)) { return false; }
                $k++;
                if ($is('p', ',') && !(isset($t[$k]) && $t[$k][0] === 'n' && in_array($t[$k++][1], ['403', '404'], true))) { return false; }
            }
            if (!$is('p', ')') || !$is('p', ';')) { return false; }
        }
        if (isset($t[$k]) && $t[$k][0] === 'w' && in_array($t[$k][1], ['exit', 'die'], true)) {
            $k++;
            if ($is('p', '(')) {
                if (isset($t[$k]) && in_array($t[$k][0], ['s', 'n'], true)) { $k++; }
                if (!$is('p', ')')) { return false; }
            }
            $is('p', ';');
        }
        return $k === count($t);
    }

    public static function packageTwinDir(string $path): bool
    {
        return (bool) preg_match('#/wp-content/(?:plugins|themes)/(?:[^/]+/)*?([^/]+)/\1/[^/]+$#', str_replace('\\', '/', $path));
    }

    /** Variable names that legitimately fill a generated file (language arrays, templates). */
    private const COMMON_VARS = ['this', 'lang', 'l10n', 'data', 'html', 'output', 'out', 'str', 'string', 'text', 'txt',
                                 'options', 'args', 'arr', 'array', 'list', 'items', 'item', 'result', 'return', 'rows',
                                 'row', 'sql', 'query', 'config', 'settings', 'vars', 'content', 'buffer', 'tmp', 'value', 'values'];

    /**
     * Rule 1.5e (prod, 16 Dec 2026), two shapes the scan missed:
     *  - eval_layered_decode: three or more eval( with base64_decode, hex2bin
     *    and str_rot13 in one file, in a line longer than 1,000 characters
     *    (3.4 KB, one line, four evals);
     *  - one_variable_obfuscation: one variable name is 60% or more of every
     *    variable written, at least 200 times, the file declares no function
     *    or class, and it calls something computed (15 KB, 817 lines, one
     *    random name ~800 times).
     * Both act; neither looks at the path. 256 KB at most.
     */
    public static function obfuscationShape(string $content, ?string $lower = null): ?array
    {
        if (strlen($content) > 262144) { return null; }
        $lower = $lower ?? strtolower($content);
        if (strpos($lower, 'str_rot13') !== false && strpos($lower, 'hex2bin') !== false && strpos($lower, 'base64_decode') !== false
            && preg_match_all('/(?<![\w$>:])eval\s*\(/i', $content) >= 3 && preg_match('/[^\n]{1000}/', $content)) {
            return ['name' => 'eval_layered_decode', 'severity' => 'critical',
                    'why'  => 'Runs code with eval three or more times, decoding it through base64, hex and rot13 in one long line - a back door'];
        }
        if (substr_count($content, '$') < 200) { return null; }
        if (preg_match('/\bfunction\s+&?[A-Za-z_]\w*\s*\(|\bclass\s+[A-Za-z_]/i', $content)) { return null; }
        preg_match_all('/\$([A-Za-z_\x80-\xff][A-Za-z0-9_\x80-\xff]*)/', $content, $m);
        $n = count($m[1]);
        if ($n < 200) { return null; }
        $c = array_count_values($m[1]);
        arsort($c);
        $top = (string) key($c);
        if ($c[$top] < 200 || $c[$top] < 0.6 * $n || strlen($top) < 5 || in_array(strtolower($top), self::COMMON_VARS, true)) { return null; }
        if (!preg_match('/(?<![\w$>:])(?:eval|assert|create_function)\s*\(|\$[A-Za-z_\x80-\xff][\w\x80-\xff]*(?:\s*\[[^\]]{1,80}\])*\s*\(/i', $content)) { return null; }
        return ['name' => 'one_variable_obfuscation', 'severity' => 'high',
                'why'  => 'Built almost entirely from one variable (' . $c[$top] . ' times), with no function of its own, and runs '
                        . 'what it builds - an obfuscated back door'];
    }

    /** A folder named like its parent under wp-admin/ or wp-includes/ (rule 1.5c). */
    public static function coreTwinDir(string $path): bool
    {
        $p = str_replace('\\', '/', $path);
        return strpos($p, '/wp-content/') === false
            && (bool) preg_match('#/wp-(?:admin|includes)/(?:[^/]+/)*?([^/]+)/\1/#', $p);
    }

    public static function preventHits(string $path, string $content, ?string $lower = null): array
    {
        $lower = $lower ?? strtolower($content);
        $p    = str_replace('\\', '/', $path);
        $base = basename($p);
        $php  = self::isPhpName($p);
        $open = strpos($content, '<?') !== false && (bool) PhpFlow::has('/<\?(?:php|=|\s)/i', $content);
        $hits = [];

        // 1.2 ALFA: the family's own identifiers, which its loader carries in
        // the clear even when the body is packed.
        // Each content regex below is behind a strpos/stripos of a literal it
        // cannot match without: these rules run on every PHP file, and as
        // plain regexes they cost +11% of the whole engine (SERV-46 finding 4).
        if ($open && strpos($lower, 'alfa') !== false && self::alfaShell($p, $content)) {
            $hits[] = ['name' => 'alfa_web_shell', 'severity' => 'critical',
                       'why'  => 'Carries the ALFA web-shell family\'s own identifiers - a full '
                               . 'file manager and command shell for whoever knows its URL'];
        }

        // 1.2 Unpacked file-manager shells, by what they do together. Not in
        // plugin, theme or vendor code: WP File Manager does every one of these.
        if ($open && $php && strpos($lower, 'move_uploaded_file') !== false
            && !preg_match('#/wp-content/(?:plugins|themes)/|/vendor/|/node_modules/#', $p)
            && PhpFlow::has('/\$_(?:POST|REQUEST|GET|COOKIE)\s*\[/', $content)
            && PhpFlow::has('/(?<![\w$])(?<!->|::)(?:shell_exec|passthru|proc_open|popen|system|exec)\s*\(/i', $content)
            && PhpFlow::has('/(?<![\w$])(?<!->|::)move_uploaded_file\s*\(/i', $content)
            && PhpFlow::has('/(?<![\w$])(?<!->|::)(?:scandir|opendir)\s*\(/i', $content)
            && PhpFlow::has('/(?<![\w$])(?<!->|::)(?:php_uname|posix_getpwuid|get_current_user|disk_free_space)\s*\(/i', $content)
            && PhpFlow::has('/(?<![\w$])(?<!->|::)(?:unlink|rmdir|chmod|rename)\s*\(/i', $content)) {
            $hits[] = ['name' => 'file_manager_shell', 'severity' => 'critical',
                       'why'  => 'Lists directories, uploads, deletes and runs system commands on '
                               . 'request, outside any plugin or theme - a web shell'];
        }

        // 1.3 The fake plugin.
        if ($open && ((strpos($lower, 'm3fd') !== false
                       && PhpFlow::has('#Plugin\s+URI\s*:\s*\S*github\.com/m3fd/c332d#i', $content))
            || ($base === 'connects.php' && PhpFlow::has('/Plugin\s+Name\s*:\s*WP\s+Super\s+Cache\b/i', $content)
                && strpos($p, '/wp-content/plugins/wp-super-cache/') === false))) {
            $hits[] = ['name' => 'fake_plugin_dropper', 'severity' => 'critical',
                       'why'  => 'A backdoor dressed as a plugin: its header names a plugin it is not '
                               . '(WP Super Cache) or the attacker\'s own repository'];
        }

        // SERV-68: an administrator written straight into the database.
        $once = $php && $open ? self::oneTimeAdmin($content, $lower) : null;
        if ($once === 'act') {
            $hits[] = ['name' => 'one_time_admin_creator', 'severity' => 'critical',
                       'why'  => 'Opens the database with a password written into it, adds a WordPress administrator and '
                               . 'then deletes itself. Look for administrators you do not know'];
        } elseif ($once === 'report') {
            $hits[] = ['name' => 'one_time_admin_creator_review', 'severity' => 'medium', 'report_only' => true,
                       'why'  => 'Adds a WordPress administrator straight into the database, with the database password '
                               . 'written into the file. Installers do this too, so it is left in place. Delete it if '
                               . 'you did not put it there, and look for administrators you do not know'];
        }
        $sql = $php && $open ? self::sqlAdminCreator($p, $content, $lower) : null;
        if ($sql === 'act') {
            $hits[] = ['name' => 'sql_admin_creator', 'severity' => 'critical',
                       'why'  => 'Searches for wp-config.php, reads the database password out of it and adds '
                               . 'WordPress administrators with generated names, for anyone who opens its URL'];
        } elseif ($sql === 'report') {
            $hits[] = ['name' => 'sql_admin_creator_review', 'severity' => 'medium', 'report_only' => true,
                       'why'  => 'Adds a WordPress administrator straight into the database with the password '
                               . 'from wp-config.php. Migration and account-recovery scripts do this too, so '
                               . 'it is left for review; delete it if you did not put it there'];
        }

        // SERV-69: a web shell packed into one enormous line.
        $pk = $php && $open ? self::packedCode($p, $content, $lower) : null;
        if ($pk === 'act') {
            $hits[] = ['name' => 'packed_web_shell', 'severity' => 'critical',
                       'why'  => 'Unpacks code hidden in one enormous line, runs it and takes orders from '
                               . 'the request, outside any plugin or theme - a packed web shell'];
        } elseif ($pk === 'report') {
            $hits[] = ['name' => 'packed_code_review', 'severity' => 'medium', 'report_only' => true,
                       'why'  => 'Unpacks and runs code hidden in one enormous line. Some commercial scripts '
                               . 'are sold encoded this way, so it is left for review'];
        }

        // 1.4 Hidden numeric PHP: a mailer when it reads the request and sends.
        if ($base !== '' && $base[0] === '.' && preg_match('/^\.[0-9]{10,20}\.php$/', $base)) {
            if (PhpFlow::has('/\$_(?:GET|POST|REQUEST)\s*\[/', $content)
                && PhpFlow::has('/(?<![\w$])(?<!->|::)mail\s*\(|fsockopen\s*\(|stream_socket_client\s*\(|\bSMTP\b|PHPMailer/i', $content)) {
                $hits[] = ['name' => 'hidden_numeric_mailer', 'severity' => 'critical',
                           'why'  => 'A hidden PHP file named only with digits that sends mail to an '
                                   . 'address taken from the request - a spam relay'];
            } else {
                $hits[] = ['name' => 'hidden_numeric_php', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'A hidden PHP file named only with digits, the name the spam '
                                   . 'mailers used; it does not send mail itself, so it is left for review'];
            }
        }

        // 1.5c PHP code in a folder named like its own parent inside wp-admin or
        // wp-includes (wp-admin/css/colors/ocean/ocean/, wp-includes/js/jcrop/
        // jcrop/), any extension. Prod, 16 Dec 2026: PHP with old mtimes moved
        // into such twins as .wmv, .mp3, .svg, .fla. No WordPress release has
        // one (7.0 and 7.2 core, 5 builds, 0 twins); plugins do, so never
        // outside wp-admin/wp-includes.
        // 1.5d The same family inside a plugin or theme: index.php in
        // wpforms-lite/includes/includes/, twentytwentyfive/twentytwentyfive/,
        // one-click-demo-import/assets/assets/ (prod, 16 Dec 2026, mtime of
        // the kit). Plugins DO ship such folders (guzzle/guzzle, phpseclib/
        // phpseclib, Elementor atomic-list/atomic-list), so only a file the
        // official package of the installed version does not list acts; with
        // no list to ask (premium plugin, other theme) only an index.php there
        // is left for review -- all three were index.php, and none of the 63
        // gated plugins or core ships one in such a folder, while their
        // vendor twins (Telemetry/Telemetry/Telemetry.php) are many.
        if ($php && $open && self::packageTwinDir($p)) {
            $in = class_exists('OfficialChecksums', false) ? OfficialChecksums::inPackage($p) : null;
            // SERV-133: "not in this version's list" is one sign, not a verdict.
            // A file an earlier version shipped is left over from an update
            // (creative-mail 1.6.0 vendor/phpstan/phpstan/bootstrap.php,
            // quarantined by 4.41.2 on prod): reported, low, never taken.
            // Otherwise php_in_twin_dir is a TwoSigns rule: it acts only with
            // a sign in the code itself. A composer.json beside it excuses
            // nothing: an attacker can drop one.
            $old = $in === false && class_exists('OfficialChecksums', false) ? OfficialChecksums::inEarlierPackage($p) : null;
            if ($old !== null) {
                $hits[] = ['name' => 'php_in_twin_dir_leftover', 'severity' => 'low', 'report_only' => true,
                           'why'  => 'Left over from an older version: version ' . $old . ' of this plugin shipped this file; '
                                   . 'the installed version does not. Usually harmless; delete it after checking'];
            } elseif ($in === false) {
                $hits[] = ['name' => 'php_in_twin_dir', 'severity' => 'high',
                           'why'  => 'PHP in a folder named like its own parent inside a plugin or theme, and the '
                                   . 'official package of the installed version has no such file - where this kit hides its back doors'];
            } elseif ($in === null && strtolower(basename($p)) === 'index.php' && !self::inertGuard($content)) {
                // A guard that runs nothing is not left for review (SERV-132).
                // Where the official list says the file does not belong, it
                // still acts, guard or not: that is the kit's place.
                $hits[] = ['name' => 'php_in_twin_dir_review', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'Suspected: PHP in a folder named like its own parent inside a plugin or theme. '
                                   . 'There is no official file list for it to compare against, so it is left for review'];
            }
        }

        // 1.5e Two shapes of the same back doors, by what they are made of.
        if ($php && $open && ($ob = self::obfuscationShape($content, $lower)) !== null) { $hits[] = $ob; }

        if ($open && self::coreTwinDir($p)) {
            $hits[] = ['name' => 'php_in_core_twin_dir', 'severity' => 'high',
                       'why'  => 'PHP code inside a folder named like its own parent in wp-admin or '
                               . 'wp-includes - WordPress has no such folder; a kit made it to hide files'];
        }

        // 1.5 PHP directly inside br<hex>/x<hex> under wp-content or wp-includes.
        if ($php && $open && preg_match('#/wp-(?:content|includes)/(?:br|x)[0-9a-f]{5,6}/[^/]+$#', $p)) {
            $hits[] = ['name' => 'hex_dropper_dir', 'severity' => 'high',
                       'why'  => 'PHP inside a br<hex> or x<hex> folder under wp-content or '
                               . 'wp-includes - the reinfection\'s dropper folders'];
        } elseif ($php && $open
            && preg_match('#/(?:wp-content|public_html(?:/[^/]+)?)/(?=[0-9a-f]{0,5}[0-9])[0-9a-f]{5,6}/[^/]+$#', $p)) {
            // 1.5b: bare hex collides with words (facade, decade); report only.
            $hits[] = ['name' => 'hex_dir_php', 'severity' => 'medium', 'report_only' => true,
                       'why'  => 'PHP inside a folder named with five or six hex characters, the shape '
                               . 'of the dropper folders; such names also occur by chance, so it is left for review'];
        }

        // 1.8 A must-use plugin that writes links or remote content into pages.
        if ($open && strpos($p, '/mu-plugins/') !== false && preg_match('#/wp-content/mu-plugins/[^/]+\.php$#', $p)
            && PhpFlow::has('/add_(?:action|filter)\s*\(\s*[\'"](?:wp_footer|wp_head|wp_body_open|the_content|wp_meta|get_footer)[\'"]/i', $content)
            && ((PhpFlow::has('/wp_remote_get\s*\(|wp_remote_retrieve_body\s*\(|file_get_contents\s*\(\s*[\'"]https?:|curl_init\s*\(/i', $content)
                 && PhpFlow::has('/\b(?:echo|print|printf)\b/i', $content))
                || (PhpFlow::has('/<a\s[^>]*href\s*=\s*\\\\?[\'"]https?:\/\//i', $content)
                    && PhpFlow::has('/display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|(?:left|top|text-indent)\s*:\s*-\d{3,}/i', $content)))) {
            $hits[] = ['name' => 'mu_link_injector', 'severity' => 'high',
                       'why'  => 'A must-use plugin that prints hidden links or fetched remote content '
                               . 'into every page - link spam injected into the site'];
        }

        // 1.10 A wp*.php beside wp-load.php that WordPress does not ship.
        if ($php && strncasecmp($base, 'wp', 2) === 0 && preg_match('/^wp[\w.-]*\.php$/i', $base)
            && !in_array(strtolower($base), self::WP_ROOT_CORE, true)) {
            $dir = dirname($p);
            if (@is_file($dir . '/wp-load.php') && @is_dir($dir . '/wp-includes') && !self::softaculousConfigCopy($base, $content)) {
                $hits[] = ['name' => 'wp_root_typosquat', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'A file named like a WordPress core file (' . $base . ') in the site root '
                                   . 'that WordPress does not ship; it is left for review unless its content also matches'];
            }
        }
        return $hits;
    }

    /** Calls a plain wp-config.php makes; anything else is not one. */
    private const PLAIN_CONFIG_CALLS = ['define', 'defined', 'dirname', 'require_once', 'require', 'if', 'isset'];

    /**
     * wp-config.<10 digits>.php that is a plain wp-config: the short-lived copy
     * Softaculous's WordPress manager writes while the owner uses it (cPanel
     * sign_on, gone a minute later). Plain: only define()/defined()/dirname(),
     * $table_prefix, and require of wp-settings.php; no other variable, call,
     * include or backtick. softaculous_config_copy() in monitor.py.
     */
    public static function softaculousConfigCopy(string $base, string $content): bool
    {
        if (preg_match('/^wp-config\.\d{10}\.php$/D', $base) !== 1 || strlen($content) > 65536 || stripos($content, 'DB_NAME') === false) { return false; }
        $m = PhpFlow::masks($content);
        if ($m === null) { return false; }
        [$txt, $code] = $m;
        if (strpos($code, '`') !== false || preg_match('/(?<![\w$>:])(?:include|include_once|eval|goto)\b/i', $code)) { return false; }
        if (preg_match_all('/\$(\w+)/', $code, $v) && array_diff(array_unique($v[1]), ['table_prefix'])) { return false; }
        preg_match_all('/(?<![\w$>:])([A-Za-z_]\w*)\s*\(/', $code, $f);
        if (array_diff(array_map('strtolower', array_unique($f[1])), self::PLAIN_CONFIG_CALLS)) { return false; }
        if (preg_match_all('/(?<![\w$>:])require(?:_once)?\b([^;]*)/i', $txt, $r)) {
            foreach ($r[1] as $arg) { if (!preg_match('/^\s*\(?\s*ABSPATH\s*\.\s*[\'"]wp-settings\.php[\'"]\s*\)?\s*$/', $arg)) { return false; } }
        }
        return true;
    }

    // ── open_upload_page (SERV-74) ──────────────────────────────────────────

    /** The page's own form: <input type="file">, in HTML or in a printed string. */
    private const UPL_FORM = '/\btype\s*=\s*\\\\?["\']?file\b/i';     // in an <input ...>
    private const UPL_SINK = '/(?<![\w$])(?<!->|::)(move_uploaded_file|copy|rename|file_put_contents)\s*\(/i';
    /** A name the visitor chooses: the uploaded file's own, or any request value. */
    private const UPL_NAME = '/\$_FILES\s*(?:\[[^\[\]]{0,80}\]\s*){1,2}\[\s*[\'"]?name[\'"]?\s*\]|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[/';
    private const UPL_REQ  = '/\$_(?:GET|POST|REQUEST|COOKIE)\b|\$_SERVER\s*\[\s*[\'"]REMOTE_ADDR/';
    /** Calls that ask who is there. */
    private const UPL_AUTH = '/(?<![\w$])(?:wp_verify_nonce|check_admin_referer|check_ajax_referer|current_user_can\w*|user_can|auth_redirect'
        . '|is_super_admin|password_verify|hash_equals|\w*logged_?in|\w*check_?(?:login|auth|access|permission|session|admin)\w*'
        . '|\w*require_?(?:login|auth|admin)\w*|is_?(?:login|auth|admin)\w*|\w*authenticat\w*|\w*authoriz\w*)\s*\('
        . '|\$_SESSION\s*(?:\[[^\[\]]{0,80}\]\s*)+(?!\s*(?:\[|[.+*\/-]?=(?!=)))|\$_SERVER\s*\[\s*[\'"](?:PHP_AUTH_\w+|REMOTE_USER)/i';
    private const UPL_STRCMP = '/(?<![\w$])(?<!->|::)str(?:case)?cmp\s*\(/i';
    private const UPL_CONST = '/(?<![\w$])(?<!->|::)defined\s*\(\s*[\'"](\w+)[\'"]\s*\)[\s)]*(?:\|\||or\b|\{)?/i';
    private const UPL_STOPS = '/\b(?:exit|die|return|throw)\b/i';
    /** Reasons to leave the page to a person: it loads other code, checks the file's type, or needs WordPress. */
    private const UPL_LOADS = '/(?<![\w$])(?<!->|::)(?:require|include)(?:_once)?\b/i';
    private const UPL_TYPED = '/\bPATHINFO_EXTENSION\b|(?<![\w$])(?<!->|::)(?:getimagesize|exif_imagetype|mime_content_type|finfo_\w+|in_array|array_search|array_key_exists|pathinfo|strrchr|explode|substr|str_ends_with|stri?pos|preg_match'
        . '|wp_[a-z_]+|get_option|add_action|esc_[a-z]+|plugins_url)\s*\(|\bnew\s+\\\\?finfo\b|\[\s*[\'"]type[\'"]\s*\]'
        . '|\$_SESSION\b(?!\s*\[)|(?<![\w$])\w{0,30}(?:auth|login|session|user)\w{0,30}\s*::\s*\w+\s*\(/i';
    /** A name that always ends in a type the server does not run. */
    private const UPL_FIXED = '/\.\s*[\'"][\w-]{0,40}\.(?:pdf|txt|jpe?g|png|gif|webp|docx?|xlsx?|csv|zip|mp[34])[\'"]\s*[;,)]|\$\w+\}?\.(?:pdf|txt|jpe?g|png|gif|webp|docx?|xlsx?|csv|zip|mp[34])"\s*[;,)]/i';
    private const UPL_MAX  = 1048576;

    /**
     * An upload page anybody can use: it saves a visitor's file under a name
     * the visitor chose, prints the form for it, and asks nobody who they are.
     * Four copies of one were left by a finished scan, in a theme, a plugin's
     * languages folder and an Elementor component folder.
     *
     * 'act' when all of that can be followed in code that runs. 'report' when
     * the page first loads another file (the login check may be there), checks
     * what kind of file it is given, calls WordPress, or is written in a way
     * PhpFlow does not follow. Null when there is a check, or the saving code
     * is only a class or a function nothing here calls. A check in a comment or
     * a string is not a check. Mirrors open_upload_page() in monitor.py.
     */
    public static function openUploadPage(string $path, string $content, string $lower): ?string
    {
        if (strpos($lower, 'tmp_name') === false || strpos($lower, '<input') === false
            || !PhpFlow::near('/<input\b/i', 400, self::UPL_FORM, $content, '>') || !self::rx(self::UPL_SINK, $content)) { return null; }
        if (strlen($content) > self::UPL_MAX) { self::flowOver('an upload page larger than ' . self::UPL_MAX . ' bytes'); }
        $mk = PhpFlow::masks($content);
        [$txt, $code] = $mk ?? [$content, $content];
        $files = '/\A\s*\$_FILES\b\s*(?:\[[^\[\]]{0,80}\]\s*)?\z/';
        $f = new PhpFlow($txt, $code, function (string $e, PhpFlow $f, int $fn, int $before) use ($files): bool {
            if (preg_match(self::UPL_NAME, $e)) { return true; }
            preg_match_all('/\$(\w+)\s*\[\s*[\'"]?name[\'"]?\s*\]/', $e, $m);      // $f = $_FILES['x']; $f['name']
            foreach ($m[1] as $v) { if (preg_match($files, $f->lastValue($v, $fn, $before))) { return true; } }
            return false;
        });
        $ok = $mk !== null && $f->ok;
        $found = false; $temp = $first = null;
        PhpFlow::all(self::UPL_SINK, $code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach (array_slice($m, 0, 64) as $s) {
            $at = $s[0][1] + strlen($s[0][0]);
            $a  = $f->args($at);
            if (count($a) < 2 || ($ok && !$f->live($at))) { continue; }
            $arg = array_map(function (array $x) use ($txt): string { return (string) substr($txt, $x[0], $x[1] - $x[0]); }, $a);
            $how = strtolower($s[1][0]);
            [$src, $dst] = $how === 'file_put_contents' ? [$arg[1], $arg[0]] : [$arg[0], $arg[1]];
            if ($how !== 'move_uploaded_file' && strpos($src, 'tmp_name') === false) {
                preg_match_all('/\$(\w+)/', $src, $v);
                $tmp = false;
                if ($temp === null) {                                    // $t = $_FILES['x']['tmp_name']; copy($t, ...)
                    $temp = [];
                    foreach (PhpFlow::pairs('/\$(\w+)\s*=/', 300, '/tmp_name/', $txt, ';', PHP_INT_MAX, false) as [$q]) { $temp[$q[1][0]] = true; }
                }
                foreach ($v[1] as $x) { $tmp = $tmp || isset($temp[$x]); }
                if (!$tmp) { continue; }
            }
            if ($ok ? $f->holds($dst, $f->fnAt($at), $at) : self::uplNamed($dst, $first ?? ($first = self::firstSet($txt)), $txt)) { $found = true; break; }
        }
        if (!$found) { return null; }
        $second = !PhpFlow::has(self::UPL_LOADS, $code) && !PhpFlow::has(self::FM_FRAMEWORK, $code) && self::secondSign($path, $txt, $content);
        if (self::uplChecked($txt, $code, $content, $f, $ok)) { return $second ? 'act' : null; }
        return $second || $ok && !PhpFlow::has(self::UPL_LOADS, $code) && !PhpFlow::has(self::UPL_TYPED, $code)
            && !PhpFlow::has(self::UPL_FIXED, $txt) && !self::stopsVisitor($code) ? 'act' : 'report';
    }

    /** holds() for code PhpFlow cannot follow: the name itself, or a variable whose first assignment is from it. */
    private static function uplNamed(string $dst, array $first, string $txt): bool
    {
        if (preg_match(self::UPL_NAME, $dst)) { return true; }
        preg_match_all('/\$(\w+)/', $dst, $v);
        foreach (array_slice(array_unique($v[1]), 0, 16) as $x) {
            if (isset($first[$x]) && preg_match(self::UPL_NAME, substr($txt, $first[$x], strcspn($txt, ';', $first[$x], 400)))) { return true; }
        }
        return false;
    }

    /** Where the value of each variable's first assignment begins. One pass: a search for each name is slow on a file with many. */
    private static function firstSet(string $txt): array
    {
        $out = [];
        for ($at = 0; PhpFlow::has('/\$(\w+)\s*\.?=/', $txt, $m, PREG_OFFSET_CAPTURE, $at);) {
            $at = $m[0][1] + strlen($m[0][0]);
            $out[$m[1][0]] = $out[$m[1][0]] ?? $at;
        }
        return $out;
    }

    /**
     * Does it end for some visitors after comparing what they sent, or look a
     * cookie up in a database? Asked from the rare end: reading on from every
     * $_GET took 5 seconds on 1 MB of them. Too many to look at counts as yes,
     * which only ever means "report". Mirrors stops_visitor() in monitor.py.
     */
    private static function stopsVisitor(string $code): bool
    {
        if (PhpFlow::near('/\$_COOKIE\b/', 300, '/(?:query|prepare|get_row|get_var)\s*\(/i', $code, '')) { return true; }
        for ($n = $at = 0; PhpFlow::has('/\)\s*\{?\s*(?:exit|die)\b/i', $code, $m, PREG_OFFSET_CAPTURE, $at); $at = $m[0][1] + 1) {
            if (++$n > 2000) { return true; }
            $b = substr($code, max(0, $m[0][1] - 260), min(260, $m[0][1]));
            $b = substr($b, strlen($b) - strcspn(strrev($b), ';{}'));
            if (preg_match('/\$_(?:GET|POST|REQUEST|COOKIE)\b.{0,120}[!=]==?.{0,120}\z/s', $b)) { return true; }
        }
        return false;
    }

    /** The constants this file defines, in lower case. */
    private static function ownConstants(string $code): array
    {
        PhpFlow::all('/(?<![\w$])(?<!->|::)define\s*\(\s*[\'"](\w+)[\'"]/i', $code, $m);
        return array_fill_keys(array_map('strtolower', $m[1]), true);
    }

    /** Does code that runs ask who the visitor is? */
    private static function uplChecked(string $txt, string $code, string $raw, PhpFlow $f, bool $ok): bool
    {
        $live = function (int $o) use ($f, $ok): bool { return !$ok || $f->live($o); };
        PhpFlow::all(self::UPL_AUTH, $code, $m, PREG_OFFSET_CAPTURE);
        foreach (array_slice($m[0], 0, 64) as [, $o]) {
            if (!preg_match('/\bfunction\s*&?\s*\z/i', substr($code, max(0, $o - 16), min(16, $o))) && $live($o)) { return true; }
        }
        foreach (PhpFlow::pairs(self::UPL_STRCMP, 200, self::EVAL_ASKED, $code, ';', 64) as [$a]) { if ($live($a[0][1])) { return true; } }
        // defined('ABSPATH') || exit; -- for any framework's constant that this file does not set itself.
        $m = PhpFlow::pairs(self::UPL_CONST, 200, self::UPL_STOPS, $code, '{}', 64, false);
        $own = $m ? self::ownConstants($code) : [];
        foreach ($m as [$d]) {
            if (!preg_match('/\A(?:PHP_|E_|STD|DIRECTORY_|UPLOAD_)/', $d[1][0]) && $live($d[0][1])
                && !isset($own[strtolower($d[1][0])])) { return true; }
        }
        // A request value compared with something the page does not tell everybody.
        $mine = array_map(function (array $p) { return $p[0][1][0]; },
                          PhpFlow::pairs('/\$(\w+)\s*=(?!=)/', 300, '/\$_(?:GET|POST|REQUEST|COOKIE)\b|REMOTE_ADDR/', $code));
        $vars = $mine ? '/\$(?:' . implode('|', array_slice(array_unique($mine), 0, 64)) . ')\b/' : '/(?!)/';
        PhpFlow::all('/[!=]==?/', $code, $m, PREG_OFFSET_CAPTURE);
        foreach (array_slice($m[0], 0, 256) as [$t, $o]) {
            if (!$live($o)) { continue; }
            $l = substr($code, max(0, $o - 200), min(200, $o));
            $cut = strlen($l) - strcspn(strrev($l), ';{}&|?,');
            $left = substr($txt, max(0, $o - 200) + $cut, strlen($l) - $cut);
            $r = $o + strlen($t);
            $right = (string) substr($txt, $r, strcspn($code, ';{}&|?,', $r, 200));
            $lr = (bool) (preg_match(self::UPL_REQ, $left) || preg_match($vars, $left));
            $rr = (bool) (preg_match(self::UPL_REQ, $right) || preg_match($vars, $right));
            if ($lr === $rr) { continue; }
            $other = $lr ? $right : $left;
            if (preg_match('/\A[\s(]*([\'"])(.*?)\1[\s)]*\z/s', $other, $q)) {
                // value="Upload" on the button, compared in the code above it.
                $x = preg_quote($q[2], '/');
                if ($q[2] !== '' && !preg_match('/(?:value|name|action|href|method|id|placeholder)\s*=\s*\\\\?["\'][^"\'<>]{0,200}' . $x
                                                . '|[>=]\s*' . $x . '\s*\\\\?[<&"\']/i', $raw)) { return true; }
                continue;
            }
            if (!preg_match('/\A[\s(]*(?:-?\d+|true|false|null)?[\s)]*\z|\$_FILES\b|\bUPLOAD_ERR_/i', $other)) { return true; }
        }
        return false;
    }

    // ── standalone_file_manager (SERV-82) ────────────────────────────────────

    /** What a file manager can do, and the calls that do it. */
    private const FM_OPS = [
        'upload' => 'move_uploaded_file', 'write' => 'file_put_contents|fwrite|fputs', 'remove' => 'unlink|rmdir',
        'rename' => 'rename', 'chmod' => 'chmod', 'list' => 'scandir|opendir|glob|dir|DirectoryIterator|FilesystemIterator',
    ];
    private const FM_REQ = '/\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php___input|\$_SERVER\s*\[\s*[\'"](?:QUERY_STRING|PATH_INFO|REQUEST_URI|HTTP_\w+)/';
    /** A login of its own, or a secret in the address. */
    private const FM_LOGIN = '/(?<![\w$])(?:password_verify|hash_equals|\w*logged_?in|\w*(?:check|require)_?(?:login|auth|access|admin|password)\w*|\w*authenticat\w*)\s*\('
        . '|\$_SESSION\b|(?<![\w$])\w{0,30}(?:auth|login|session|user)\w{0,30}\s*::\s*\w+\s*\(|\$_SERVER\s*\[\s*[\'"](?:PHP_AUTH_\w+|REMOTE_USER|REMOTE_ADDR)'
        . '|\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*[\'"]\w*(?:pass|pwd|login|auth|token|secret)\w*[\'"]'
        . '|(?<![\w$])(?<!->|::)(?:md5|sha1|hash)\s*\([^;]{0,80}\$_(?:GET|POST|REQUEST|COOKIE)\b/i';
    /** The site's framework asks who is there, or only the framework can load the file. */
    private const FM_FRAMEWORK = '/(?<![\w$])(?<!->|::)(?:wp_verify_nonce|check_admin_referer|check_ajax_referer|current_user_can\w*|is_super_admin|auth_redirect)\s*\(/i';
    private const FM_FROM = 40000;       // values followed in one file
    /** A folder named with eight or more hex characters, digits among them, or with a bare number. */
    private const FM_HIDDEN = '#/(?:(?=[a-f]*\d)[0-9a-f]{8,40}|\d{3,12})/[^/]+$#D';
    private const FM_KNOWN  = '/tiny ?file ?manager|tinyfilemanager|elfinder|prasathmani|alexantr|encode[- ]explorer|filegator|responsive ?file ?manager|monsta/i';
    /** Folders only WordPress writes to: nobody keeps a file manager of their own there. */
    private const FM_WP_DIR = '#/wp-(?:admin|includes|content/(?:uploads|languages|upgrade|cache|mu-plugins))/#i';

    /**
     * One file that is a whole file manager: the visitor's request decides
     * what it lists, uploads, deletes, renames, writes and chmods. Copies of
     * 11 to 137 KB, some scrambled with goto, sat as index.php or about.php in
     * made-up folders; one was used to put a defaced home page back.
     *
     * 'act' when nobody is asked who they are, when the file is scrambled, or
     * when it lies in a folder only WordPress writes to. 'report' when it has
     * a login of its own, loads other code, or the site's framework seems to
     * guard it: that may be a tool the owner installed, such as Tiny File
     * Manager. Null for a class so guarded. Mirrors file_manager() in monitor.py.
     */
    public static function fileManager(string $path, string $content, string $lower): ?string
    {
        if (strpos($lower, '$_') === false || strpos($lower, '<?') === false) { return null; }
        // Names written as "\165\156\x6c...": read as what they say.
        if (substr_count($lower, '\\') > 64 && PhpFlow::all('/\\\\(?:x[0-9a-f]{2}|[0-7]{2,3})/i', $content) > 64) {
            $content = (string) preg_replace_callback('/\\\\(?:x([0-9a-f]{2})|([0-7]{2,3}))/i', function (array $m): string {
                $c = chr(($m[1] !== '' ? hexdec($m[1]) : octdec($m[2])) & 255);
                return preg_match('/[\w.\/ -]/', $c) ? $c : ' ';
            }, $content);
            $lower = strtolower($content);
        }
        $has = function (string ...$w) use ($lower): bool { foreach ($w as $x) { if (strpos($lower, $x) !== false) { return true; } } return false; };
        if (!$has('move_uploaded_file', 'tmp_name') || !$has('unlink', 'rmdir') || !$has('rename', 'chmod', 'file_put_contents', 'fwrite', 'fputs')
            || !$has('scandir', 'opendir', 'glob', 'directoryiterator', 'filesystemiterator', 'dir(')) { return null; }
        if (strlen($content) > self::UPL_MAX) { self::flowOver('a file manager larger than ' . self::UPL_MAX . ' bytes'); }
        $content = str_replace('php://input', 'php___input', $content);      // a bare word, so masks() keeps it
        [$txt, $code] = PhpFlow::masks($content) ?? [$content, $content];

        // Every variable that comes from the request, followed by name through
        // the file. By name only, so goto and any order of statements will do.
        $from = [];
        PhpFlow::all('/\$(\w+)\s*(?:\[[^\[\]]{0,80}\]\s*)*[.?]{0,2}=(?![=>~])([^;]{0,400})/', $code, $m, PREG_SET_ORDER);
        foreach (array_slice($m, 0, 3000) as $x) { $from[] = [$x[1], $x[2]]; }
        foreach (PhpFlow::pairs('/\bforeach\s*\(/i', 300, '/\bas\s+&?\$(\w+)(?:\s*=>\s*&?\$(\w+))?/i', $code, ';{}', 300) as [$a, $b]) {
            $e = substr($code, $a[0][1] + strlen($a[0][0]), $b[0][1] - $a[0][1] - strlen($a[0][0]));
            $from[] = [$b[1][0], $e];
            if (($b[2][0] ?? '') !== '') { $from[] = [$b[2][0], $e]; }
        }
        // $this->dir, as "->dir".
        PhpFlow::all('/->(\w+)\s*(?:\[[^\[\]]{0,80}\]\s*)*[.?]{0,2}=(?![=>~])([^;]{0,400})/', $code, $m, PREG_SET_ORDER);
        foreach (array_slice($m, 0, 1000) as $x) { $from[] = ['->' . $x[1], $x[2]]; }
        // After chdir($_GET['d']) the working folder is the visitor's choice.
        PhpFlow::all('/(?<![\w$])(?<!->|::)chdir\s*\(([^;]{1,300})/i', $code, $m);
        foreach (array_slice($m[1], 0, 16) as $x) { $from[] = ['getcwd(', $x]; }
        $flow = new PhpFlow($code, $code, function (): bool { return false; });
        PhpFlow::all('/\bfunction\s*&?\s*(\w+)\s*\(((?:[^(){}]|\([^(){}]{0,80}\)){0,400})\)/i', $code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        $m = array_slice($m, 0, 150);
        // Every call of one of them, 30 for each name, in one pass.
        $calls = array_fill_keys(array_map(function (array $x) { return strtolower($x[1][0]); }, $m), []);
        for ($at = 0; $calls && PhpFlow::has('/(?<![\w$])(?<!function )(\w+)\s*\(/i', $code, $c, PREG_OFFSET_CAPTURE, $at);) {
            $at = $c[0][1] + strlen($c[0][0]);
            $k = strtolower($c[1][0]);
            if (isset($calls[$k]) && count($calls[$k]) < 30) { $calls[$k][] = $at; }
        }
        foreach ($m as $n => $x) {
            // What it returns: a helper such as function post($k) { return $_POST[$k]; }
            $at = $x[0][1] + strlen($x[0][0]);
            $body = substr($code, $at, min(20000, ($m[$n + 1][0][1] ?? strlen($code)) - $at));
            PhpFlow::all('/\breturn\b([^;]{1,400})/i', $body, $r);
            foreach (array_slice($r[1], 0, 16) as $e) { $from[] = [strtolower($x[1][0]) . '(', $e]; }
            $x = [$x[0][0], $x[1][0], $x[2][0]];
            preg_match_all('/\$(\w+)/', $x[2], $p);
            if (!$p[1]) { continue; }
            foreach ($calls[strtolower($x[1])] as $o) {
                if (count($from) >= self::FM_FROM) { PhpFlow::$cut = true; break; }
                foreach ($flow->args($o) as $i => [$a, $z]) {
                    if (isset($p[1][$i])) { $from[] = [$p[1][$i], substr($code, $a, $z - $a)]; }
                }
            }
        }
        // What an expression reads: variables, ->properties, and what functions return.
        $reads = function (string $e): array {
            preg_match_all('/\$(\w+)/', $e, $v);
            preg_match_all('/->\w+\b(?!\s*\()|\b\w+\s*\(/', $e, $w);
            foreach ($w[0] as $x) { $v[1][] = $x[0] === '-' ? $x : strtolower(rtrim($x, "( \t\r\n")) . '('; }
            return array_unique($v[1]);
        };
        $mine = $to = $todo = [];
        foreach ($from as [$v, $e]) {
            if (isset($mine[$v])) { continue; }
            if (preg_match(self::FM_REQ, $e)) { $mine[$v] = true; $todo[] = $v; continue; }
            foreach ($reads($e) as $x) { $to[$x][$v] = true; }
        }
        while ($todo) {
            foreach (array_keys($to[array_pop($todo)] ?? []) as $v) { if (!isset($mine[$v])) { $mine[$v] = true; $todo[] = $v; } }
        }
        $asked = function (string $e) use ($mine, $reads): bool {
            return preg_match(self::FM_REQ, $e) || array_intersect_key(array_flip($reads($e)), $mine);
        };

        $can = 0; $driven = [];
        foreach (self::FM_OPS as $op => $fn) {
            // $f = "unlink"; $f($x) and the plain call.
            PhpFlow::all('/\$(\w+)\s*=\s*[\'"](?:' . $fn . ')[\'"]/i', $code, $m);
            $rx = '/(?<![\w$])(?<!->|::)(?:' . $fn . ')\s*\(' . ($m[1] ? '|\$(?:' . implode('|', array_slice(array_unique($m[1]), 0, 16)) . ')\s*\(' : '') . '/i';
            PhpFlow::all($rx, $code, $m, PREG_OFFSET_CAPTURE);
            if ($op === 'upload' && !$m[0]) {
                $c = array_map(function (array $p) { return $p[0][1][0]; }, PhpFlow::pairs('/\$(\w+)\s*=/', 300, '/tmp_name/i', $code));
                $tmp = $c ? '|\$(?:' . implode('|', array_slice(array_unique($c), 0, 16)) . ')\b' : '';
                foreach (PhpFlow::pairs('/(?<![\w$])(?<!->|::)(?:copy|rename|file_put_contents)\s*\(/i', 300, '/tmp_name' . $tmp . '/i', $code, ';', 1) as [, $c]) { $m[0] = [$c[0]]; }
            }
            $can += $m[0] ? 1 : 0;
            foreach (array_slice($m[0], 0, 64) as [$t, $o]) {
                $at = $o + strlen($t);
                $arg = substr($code, $at, strcspn($code, ';', $at, 400));
                if ($asked($arg) || ($op === 'list' && isset($mine['getcwd(']) && preg_match('/\A\s*[\'"]/', $arg))) { $driven[$op] = true; break; }
            }
        }
        if ($can < 4 || count($driven) < 4 || !isset($driven['upload'], $driven['remove'], $driven['list'])) { return null; }
        // A framework's check, or the look of one: one unused call would otherwise
        // hide a shell. A class is a library such as elFinder, driven by others.
        if (PhpFlow::has(self::FM_FRAMEWORK, $code) || self::fmGuarded($code)) {
            return PhpFlow::has('/(?<![\w$])(?<!->|::)class\s+\w+[^;{}()]{0,200}\{/i', $code) ? null : 'report';
        }
        PhpFlow::all('/\bgoto\s+([A-Za-z_]\w*)\s*;/', $code, $m);
        if (count(array_unique($m[1])) >= 10 || preg_match(self::FM_WP_DIR, str_replace('\\', '/', $path))) { return 'act'; }
        // Four of the six is also a photo album; a class may be a library nobody here calls.
        if ($can < 5 || PhpFlow::has('/(?<![\w$])(?<!->|::)class\s+\w+[^;{}()]{0,200}\{/i', $code)) { return 'report'; }
        if (!PhpFlow::has(self::FM_LOGIN, $code) && !self::stopsVisitor($code)) { return PhpFlow::has(self::UPL_LOADS, $code) ? 'report' : 'act'; }
        // A login in the same file does not make it the owner's when it also runs
        // what it is sent, hides code, or calls itself one of WordPress's files (SERV-88).
        if (!PhpFlow::has(self::UPL_LOADS, $code) && self::secondSign($path, $txt, $content)) { return 'act'; }
        // A login of its own, in a folder named 3fa81c07 or 84213: a hiding place,
        // unless it is a tool people do install.
        return preg_match(self::FM_HIDDEN, str_replace('\\', '/', $path)) && !PhpFlow::has(self::FM_KNOWN, $content)
            && !PhpFlow::has(self::UPL_LOADS, $code) ? 'act' : 'report';
    }

    /** ProjectSend files that do, by design, what a file manager or an upload page does. */
    private const PS_FILES = ['includes/functions.php', 'branding.php'];

    /**
     * One of ProjectSend's own files, in a ProjectSend install: the folder two
     * or one levels up has includes/sys.config.sample.php naming ProjectSend
     * (every release ships it; the real sys.config.php is never in the zip),
     * process.php and manage-files.php. r1720's includes/functions.php was
     * reported as a file manager and r582's branding.php as an upload page.
     * Used only to withdraw a report: what would be acted on still is.
     * Mirrors projectsend_file() in monitor.py.
     */
    public static function projectSendFile(string $path): bool
    {
        $p = str_replace('\\', '/', $path);
        foreach (self::PS_FILES as $rel) {
            if (substr($p, -strlen($rel) - 1) !== '/' . $rel) { continue; }
            $root = substr($p, 0, -strlen($rel));
            if (!@is_file($root . 'process.php') || !@is_file($root . 'manage-files.php')) { return false; }
            $h = @file_get_contents($root . 'includes/sys.config.sample.php', false, null, 0, 4096);
            return is_string($h) && stripos($h, 'ProjectSend') !== false;
        }
        return false;
    }

    /** defined('ABSPATH') || exit; for a constant the file does not set itself. */
    private static function fmGuarded(string $code): bool
    {
        $m = PhpFlow::pairs(self::UPL_CONST, 200, self::UPL_STOPS, $code, '{}', 64, false);
        $own = $m ? self::ownConstants($code) : [];
        foreach ($m as [$d]) {
            if (!preg_match('/\A(?:PHP_|E_|STD|DIRECTORY_|UPLOAD_)/', $d[1][0]) && !isset($own[strtolower($d[1][0])])) { return true; }
        }
        return false;
    }

    // ── eval_by_variable_name, php_in_core_assets (SERV-82) ──────────────────

    private const EVN_EVAL  = '/(?<![\w$])(?<!->|::)(?:eval|assert|create_function)\s*\(\s*(?:[\'"]\s*\?>\s*[\'"]\s*\.\s*)?@?\s*\$(\w+)\s*(\(|[,)])/i';
    /** A long encoded string; or one broken into lines, as base64 is in mail. */
    private const EVN_BLOB  = '/[\'"][^\s\'"]{1000}/';
    private const EVN_WRAP  = '/[\'"](?:[A-Za-z0-9+\/=]{60,200}[\s\'".]{1,12}){10}/';
    private const EVN_SAVED = '/(?<![\w$])(?<!->|::)file_put_contents\s*\(\s*\$(\w+)\s*,\s*@?\s*\$(\w+)\s*(\(|[,)])/i';
    /** A name put together from pieces, or a decoder's own name in a string. */
    private const EVN_BUILT = '/\$\w+\s*[\[{]\s*\d+\s*[\]}]|(?<![\w$])(?<!->|::)(?:substr|strrev|str_replace|str_rot13|strtr|implode|join|chr|hex2bin|base64_decode)\s*\(|\\\\x[0-9a-f]{2}|\\\\[0-7]{2,3}|[\'"]\w{1,8}[\'"]\s*\.\s*[\'"]|[\'"](?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|convert_uudecode|hex2bin)[\'"]/i';
    /** The marks of the encoders software is sold with, or a check that it runs inside its own program. */
    private const EVN_SOLD  = '/ioncube|source_?guardian|\bsg_load\b|zend_?(?:loader|guard|optimizer)|@Zend;|phpshield|nusphere|swoole_?loader|bcompiler|extension_loaded\s*\(|(?<![\w$])(?<!->|::)defined\s*\(\s*[\'"](?!PHP_|E_|DIRECTORY_)\w+/i';

    /**
     * eval of $f($g($blob)): a long encoded string, unpacked by functions whose
     * names are put together in variables. No request is read, so the rules
     * that ask who decides are silent, and no decoder is named, so the ones
     * that look for a decoder are too. 'report' when the file carries the mark
     * of an encoder that software is sold with. Mirrors eval_by_name() in monitor.py.
     */
    public static function evalByName(string $content, string $lower, string $path = ''): ?string
    {
        $saved = strpos($lower, 'file_put_contents') !== false && (strpos($lower, 'include') !== false || strpos($lower, 'require') !== false);
        if ((!$saved && strpos($lower, 'eval') === false && strpos($lower, 'assert') === false && strpos($lower, 'create_function') === false)
            || strlen($content) > self::UPL_MAX
            || (!self::rx(self::EVN_BLOB, $content) && !PhpFlow::has(self::EVN_WRAP, $content))) { return null; }
        $txt = PhpFlow::masks($content)[0] ?? $content;               // eval/**/(...)
        PhpFlow::all(self::EVN_EVAL, $txt, $m, PREG_SET_ORDER);
        $m = array_slice($m, 0, 32);
        // Written to a file and included, which runs it just the same.
        if ($saved) {
            PhpFlow::all(self::EVN_SAVED, $txt, $s, PREG_SET_ORDER);
            foreach (array_slice($s, 0, 16) as $e) {
                if (PhpFlow::has('/\b(?:include|require)(?:_once)?\b[\s(@]*\$' . $e[1] . '\b/i', $txt)) { $m[] = ['', $e[2], $e[3]]; }
            }
        }
        foreach ($m as $e) {
            $name = $e[1];
            if ($e[2] !== '(') {                                     // $e = $f($g($blob)); eval of $e
                if (!PhpFlow::has('/\$' . $name . '\s*=\s*@?\s*\$(\w+)\s*\(/', $txt, $v)) { continue; }
                $name = $v[1];
            }
            for ($n = 0; $n < 4; $n++) {                             // $g = $f;
                if (!PhpFlow::has('/\$' . $name . '\s*\.?=(?!=)([^;]{1,600})/', $txt, $v)) { break; }
                if (self::rx(self::EVN_BUILT, $v[1])) {
                    return self::rx(self::EVN_SOLD, $content) || self::billing($path) ? 'report' : 'act';
                }
                if (!preg_match('/\A\s*\$(\w+)\s*\z/', $v[1], $v)) { break; }
                $name = $v[1];
            }
        }
        return null;
    }

    /** Where WordPress keeps stylesheets, pictures, fonts and scripts. */
    private const ASSET_DIR = '#^(.*/)(wp-(?:admin/(?:css|images|js)|includes/(?:css|fonts|images|js))/(?:[^/]+/)*[^/]+)$#D';
    /** PHP that WordPress 3.6 to 4.9 shipped there, and updates may have left behind. */
    private const ASSET_OLD = '#^(?:wp-admin/js/revisions-js|wp-includes/js/tinymce/(?:langs/wp-langs|tiny_mce_config|wp-mce-help|wp-tinymce|plugins/spellchecker/(?:rpc|config|includes/general|classes/(?:EnchantSpell|GoogleSpell|PSpell|PSpellShell|SpellChecker|utils/JSON|utils/Logger))))\.php$#D';

    /** A module of a billing system. They are sold encoded, some with no mark at all, and losing one stops the billing. */
    private static function billing(string $path): bool
    {
        return preg_match('#/(?:modules/(?:addons|servers|gateways|registrars|fraud|notifications|reports|mail|security|social|support|widgets)|includes/(?:hooks|classes|api))/#i',
                          str_replace('\\', '/', $path)) === 1;
    }

    /**
     * PHP in a core folder for stylesheets or pictures, at a path no WordPress
     * release has. One was a readable 4 KB "wp-login.php" among the admin
     * colour schemes: it put .htaccess and index.php back from copies of its
     * own. 'act' when it does more than print or hold data and we know the
     * site's release; 'report' otherwise. Mirrors core_asset_php() in monitor.py.
     */
    public static function coreAssetPhp(string $path, string $content): ?string
    {
        if (!preg_match(self::ASSET_DIR, str_replace('\\', '/', $path), $m) || strpos($content, '<?') === false
            || CoreReleaseData::ships($m[2]) || preg_match(self::ASSET_OLD, $m[2])) { return null; }
        [, $code] = PhpFlow::masks($content) ?? [$content, $content];
        // "Silence is golden", and the lists WordPress builds for its scripts.
        if (PhpFlow::has('/\A\s*(?:<\?(?:php|=)?\s*(?:return\s*(?:array\s*\(|\[)(?:\barray\s*\(|(?!\w\s*\()[^;$`])*;\s*)?(?:\?>\s*)?)?\z/i', $code)) { return null; }
        $v = (string) AccountRead::contents($m[1] . 'wp-includes/version.php', 65536);
        return self::rx(self::DISGUISE_DOES, $code) && preg_match('/\$wp_version\s*=\s*\'([^\']+)\'/', $v, $w) && CoreReleaseData::bundled($w[1])
            ? 'act' : 'report';
    }

    // ── php_disguised (SERV-75) ──────────────────────────────────────────────

    /** Images, fonts, sound and film: never PHP. */
    public const MEDIA_NAME = '/\.(?:gif|png|jpe?g|ico|webp|bmp|tiff?|avif|ttf|otf|woff2?|eot|mp[34]|m4[av]|mov|avi|webm|og[gv]|wav|flv|wmv)$/iD';
    /**
     * Names a server does not run either, but where PHP is sometimes honest: a
     * stylesheet built by PHP, an administrator's own index.php.bak. Also every
     * other name with an extension inside wp-admin and wp-includes, where only
     * WordPress puts files. .txt, .inc and .stub templates elsewhere, which
     * plugins do ship with PHP in them, are not opened.
     */
    public const QUIET_NAME = '#\.(?:js|css|map|php\.(?:bak|old|orig|save|txt))$|/wp-(?:admin|includes)/(?:[^/]+/)*[^/]+\.[a-z0-9]{1,5}$#iD';
    /** Read of every such file; only one that starts as PHP is read further. */
    public const DISGUISE_HEAD = 512;
    public const DISGUISE_MAX  = 1048576;
    /** What turns PHP in an image's clothes from odd into a weapon. */
    private const DISGUISE_DOES = '/(?<![\w$])(?<!->|::)(?:eval|assert|create_function|base64_decode|gz(?:inflate|uncompress|decode)|str_rot13|hex2bin|convert_uudecode|openssl_decrypt|unserialize|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|file_put_contents|fwrite|fputs|fopen|copy|rename|move_uploaded_file|curl_\w+|fsockopen|stream_socket_client|file_get_contents|readfile|mail)\s*\(|(?<![\w$])(?<!->|::)(?:include|require)(?:_once)?\b|\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php:\/\/input|\$\w+\s*\(|\$\{/i';

    public static function disguiseName(string $path): bool
    {
        return preg_match(self::MEDIA_NAME, $path) === 1
            || (preg_match(self::QUIET_NAME, $path) === 1 && !self::isPhpName($path) && self::kitConfigName($path) === null
                && !preg_match('/\.html?$/iD', $path));
    }

    /** Does this start with a PHP opening tag, after blank space or a byte-order mark? Never true of an image. */
    public static function startsAsPhp(string $head): bool
    {
        return preg_match('/\A(?:\xEF\xBB\xBF)?\s*<\?(?:php|=|\s)/i', $head) === 1;
    }

    /**
     * The PHP such a file holds, up to DISGUISE_MAX, or null when it is not
     * PHP. One open and 512 bytes for an honest one. False: unreadable.
     *
     * @return string|false|null
     */
    public static function disguisedPhp(string $path)
    {
        $fh = AccountRead::open($path) ?? false;
        if ($fh === false) { return false; }
        $c = (string) @fread($fh, self::DISGUISE_HEAD);
        // Nothing but blank space yet: the tag may be further down.
        if (strlen($c) === self::DISGUISE_HEAD && preg_match('/\A(?:\xEF\xBB\xBF)?\s*(?:<(?:\?(?:ph?)?)?)?\z/i', $c)) {
            $c .= (string) @stream_get_contents($fh, self::DISGUISE_MAX - strlen($c));
        }
        $php = self::startsAsPhp($c);
        if ($php && strlen($c) === self::DISGUISE_HEAD) { $c .= (string) @stream_get_contents($fh, self::DISGUISE_MAX - strlen($c)); }
        fclose($fh);
        return $php ? $c : null;
    }

    /** The finding for such a file: a server does not run it, so something else has to load it. */
    private static function disguiseHit(string $path, string $content): ?array
    {
        if (!self::startsAsPhp($content)) { return null; }
        $ext  = strtolower((string) pathinfo($path, PATHINFO_EXTENSION));
        $next = '. A web server does not run a .' . $ext . ' file, so another file on this site probably loads this one: '
              . 'find that file too. Removing this one does not clean the site';
        // Media never holds PHP, and in WordPress's own folders a script, style
        // or map never does. Elsewhere it must run hidden code to be acted on.
        $never = preg_match(self::MEDIA_NAME, $path) === 1
              || preg_match('#/wp-(?:admin|includes)/#i', str_replace('\\', '/', $path)) === 1;
        if ($never ? self::rx(self::DISGUISE_DOES, $content) : self::evalHidden($content)) {
            return ['name' => 'php_disguised', 'severity' => 'critical',
                    'why'  => 'PHP code hidden in a file named .' . $ext . '. It runs, decodes, loads, writes or '
                            . 'fetches something, or reads what a visitor sends' . $next];
        }
        // Rule 1.5c, for the disguised names: PHP in a folder named like its
        // parent inside wp-admin/wp-includes acts even when nothing harmful is
        // seen in it (prod, 16 Dec 2026: .wmv/.mp3/.svg/.fla in ocean/ocean/).
        if (self::coreTwinDir($path)) {
            return ['name' => 'php_in_core_twin_dir', 'severity' => 'high',
                    'why'  => 'PHP code in a file named .' . $ext . ', inside a folder named like its own parent in '
                            . 'wp-admin or wp-includes - WordPress has no such folder' . $next];
        }
        // A backup or a generated stylesheet: ordinary PHP under such a name says nothing.
        if (!$never) { return null; }
        return ['name' => 'php_disguised_review', 'severity' => 'medium', 'report_only' => true,
                'why'  => 'Suspected: PHP code in a file named .' . $ext . '. Nothing harmful was seen in what it '
                        . 'holds, so it is left for review' . $next];
    }

    // ── eval_decoded (SERV-75, SERV-73) ─────────────────────────────────────

    /** What runs code, what it must be near, and the same for a command. */
    private const EVAL_RUN     = '/(?<![\w$])(?<!->|::)(?:eval|assert|create_function)\s*\(/i';
    private const EVAL_OF      = '/base64_decode|gz(?:inflate|uncompress|decode)|convert_uudecode|hex2bin|openssl_decrypt|str_rot13|\$_(?:GET|POST|REQUEST|COOKIE)\b/i';
    private const EVAL_SH      = '/(?<![\w$])(?<!->|::)(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(/i';
    private const EVAL_ASKED   = '/\$_(?:GET|POST|REQUEST|COOKIE)\b/i';
    private const EVAL_VAR     = '/(?<![\w$])(?<!->|::)(?:(?:eval|create_function)\s*\(\s*(?:[\'\"]\s*\?>\s*[\'\"]\s*\.\s*)?\$|assert\s*\(\s*\$\w+\s*\))/i';
    private const EVAL_DECODES = '/(?<![\w$])(?<!->|::)(?:base64_decode|gz(?:inflate|uncompress|decode)|convert_uudecode|hex2bin|openssl_decrypt)\s*\(/i';

    /**
     * Runs what it decodes, or what a visitor sends: in one statement, or a
     * variable run in a file that decodes. Three passes, each linear; one
     * pattern with a lookahead read the file again from every offset. Mirrors
     * eval_hidden() in monitor.py.
     */
    private static function evalHidden(string $c): bool
    {
        if (!self::evalSeen($c)) { return false; }
        // Asked again of the code alone: clue/stream-filter 1.6.0 (a Composer
        // library in many plugins) has "assert('helloworld' === gzinflate($ret))"
        // in a docblock, and was reported. A comment runs nothing.
        $mk = PhpFlow::masks($c);
        return $mk === null || self::evalSeen($mk[0]);
    }

    // ── shell_stash_dir ─────────────────────────────────────────────────────
    // docroot/<random>/ held several 40-330 KB PHP files with 8-hex names, each
    // eval + base64 + str_rot13 + $_POST/$_REQUEST, and a 17 KB index.php
    // uploader (40 $_GET, 18 $_POST). Only a folder one level below a site
    // root (public_html, or a folder in it), never a wp-* folder. A hex-named
    // file acts on its own content; index.php only as an uploader beside two
    // hex-named files that do. Mirrors shell_stash() in monitor.py.
    public const WPO_SIGNATURE_TEST = '/\A<\?php\s+if\s*\(\s*isset\s*\(\s*\$_SERVER\[\'SERVER_SIGNATURE\'\]\s*\)\s*&&\s*'
        . '\(\s*\$_SERVER\[\'SERVER_SIGNATURE\'\]\s*!=\s*\'\'\s*\)\s*\)\s*\{\s*echo\s+[01]\s*;\s*\}\s*else\s*\{\s*echo\s+[01]\s*;\s*\}\s*(?:\?>\s*)?\z/';
    public const STASH_READ = 524288;  // bytes read of each hex-named neighbour
    public const STASH_SIBS = 8;       // hex-named neighbours read at most
    private const STASH_PLACE = '#/public_html/(?:(?!wp-)[^/]+/)?(?!wp-|cgi-bin/|\.)[^/]+/([^/]+)$#';
    private const STASH_HEX = '/^[0-9a-f]{8}\.php$/';
    private const STASH_UP = '/(?<![\w$>:])(?:move_uploaded_file|file_put_contents|fwrite|copy)\s*\(/i';
    /** @var array<string,bool> folder => holds two stash files */
    private static array $stashDirs = [];

    /** The stash file's own shape: decodes and runs, with what a visitor posts. */
    private static function stashShape(string $c): bool
    {
        return preg_match('/\$_(?:POST|REQUEST)\b/', $c) === 1
            && preg_match('/(?<![\w$>:])(?:str_rot13|base64_decode)\s*\(/i', $c) === 1
            && self::evalHidden($c);
    }

    public static function shellStash(string $path, string $c): bool
    {
        $p = str_replace('\\', '/', $path);
        if (!preg_match(self::STASH_PLACE, $p, $m)) { return false; }
        if (preg_match(self::STASH_HEX, $m[1])) { return self::stashShape($c); }
        if (strtolower($m[1]) !== 'index.php') { return false; }
        $t = PhpFlow::masks($c)[0] ?? $c;
        if (!preg_match(self::STASH_UP, $t) || preg_match_all('/\$_(?:GET|POST|REQUEST|FILES)\s*\[/', $t) < 3) { return false; }
        $d = dirname($p);
        if (!array_key_exists($d, self::$stashDirs)) {
            $n = 0; $asked = 0;
            foreach ((array) @scandir($d) as $e) {
                if (!is_string($e) || !preg_match(self::STASH_HEX, $e) || is_link("$d/$e") || !is_file("$d/$e")) { continue; }
                if (++$asked > self::STASH_SIBS || $n >= 2) { break; }
                if (self::stashShape((string) @file_get_contents("$d/$e", false, null, 0, self::STASH_READ))) { $n++; }
            }
            self::$stashDirs[$d] = $n >= 2;
            if (count(self::$stashDirs) > 1000) { self::$stashDirs = array_slice(self::$stashDirs, -500, null, true); }
        }
        return self::$stashDirs[$d];
    }

    // ── key_gated_uploader ──────────────────────────────────────────────────
    public const KEY_UP_MAX = 4096;   // bytes: the uploader found was 1,281; plugins' upload code is larger
    private const KEY_REQ = '\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,64}\](?:\s*\?\?\s*[\'"][^\'"]{0,16}[\'"])?';
    private const KEY_UP_FM = '/(?<![\w$>:])(unlink|rmdir|rename|chmod|scandir|opendir|readdir|file_put_contents|fwrite|copy)\s*\(/i';
    private const KEY_LIT = '[\'"]([^\'"\r\n]{4,64})[\'"]';

    /** A key, not a word: a digit, both cases, or a hex digest. */
    private static function keyLike(string $s): bool
    {
        return preg_match('/\d/', $s) === 1 || (preg_match('/[a-z]/', $s) === 1 && preg_match('/[A-Z]/', $s) === 1);
    }

    /**
     * Under KEY_UP_MAX bytes, outside comments: a request value (directly, in a
     * variable, through md5/sha1/trim, or by strcmp/hash_equals) compared with
     * a key-like literal. key_gated_upload() in monitor.py.
     */
    public static function keyGatedUpload(string $c): bool
    {
        if (strlen($c) > self::KEY_UP_MAX) { return false; }
        $t = PhpFlow::masks($c)[0] ?? $c;
        // A file manager (two or more other file operations) is SERV-82's:
        // behind its own password it may be the owner's, and is reported.
        if (preg_match_all(self::KEY_UP_FM, $t, $fm) && count(array_unique(array_map('strtolower', $fm[1]))) >= 2) { return false; }
        $vars = [];
        if (preg_match_all('/\$(\w+)\s*=\s*(?:\(?\s*(?:isset\s*\([^)]{0,80}\)\s*\?\s*)?)' . self::KEY_REQ . '/', $t, $m)) { $vars = array_slice(array_unique($m[1]), 0, 16); }
        $subj = '(?:' . self::KEY_REQ . ($vars ? '|\$(?:' . implode('|', array_map(function ($v) { return preg_quote($v, '/'); }, $vars)) . ')(?!\w)' : '') . ')';
        $wrap = '(?:(?:md5|sha1|trim|hash\s*\(\s*[\'"]\w+[\'"]\s*,)\s*\(?\s*' . $subj . '[^;)]{0,20}\)|' . $subj . ')';
        $pats = [
            '/' . $wrap . '\s*\)?\s*[!=]==?\s*' . self::KEY_LIT . '/',
            '/' . self::KEY_LIT . '\s*[!=]==?\s*' . $wrap . '/',
            '/(?<![\w$>:])(?:strcmp|hash_equals)\s*\(\s*' . $wrap . '\s*,\s*' . self::KEY_LIT . '/i',
            '/(?<![\w$>:])(?:strcmp|hash_equals)\s*\(\s*' . self::KEY_LIT . '\s*,\s*' . $wrap . '/i',
        ];
        foreach ($pats as $p) {
            if (preg_match_all($p, $t, $mm)) {
                foreach ($mm[1] as $lit) { if (self::keyLike($lit)) { return true; } }
            }
        }
        return false;
    }

    // ── blockchain_payload_eval ─────────────────────────────────────────────
    // In pieces, so this file does not name a node next to its own eval() checks.
    public const CHAIN_PRE = ['public' . 'node', 'binance' . '.org', 'infura' . '.io', 'alche' . 'my', 'ankr' . '.com', 'cloudflare' . '-eth',
                              'llama' . 'rpc', 'polygon' . '-rpc', 'ad' . 'spect', 'eth_' . 'call'];
    /** A blockchain RPC node, a cloaking service, or a contract read. Kept in step with _CHAIN_* in monitor.py. */
    public const CHAIN_HOST = '/publicnode\.com|binance\.org|infura\.io|alchemy(?:api)?\.(?:com|io)|rpc\.ankr\.com|cloudflare-eth\.com|llamarpc\.com|polygon-rpc\.com|adspect\.(?:net|ai)|[\'"]eth_call[\'"]/i';
    /** remote_code_loader (SERV-64, SERV-179, #83): eval of a download or of request input. */
    public const REMOTE_ALL = '/eval\s*\(\s*[\'"]\?>[\'"]\s*\.|\$(\w+)\s*=\s*@?(?:curl_exec\s*\(|file_get_contents\s*\(|stream_get_contents\s*\()[\s\S]{0,4000}?(?<![\w$>:])(?:eval|assert)\s*\(\s*(?:[\'"]\?>[\'"]\s*\.\s*)?\$\1\b|(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*[\'"]\\?>[\'"]\\s*\\.\\s*\\$\\w+\\s*\\)|(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*(?:[\'"]\\?>[\'"]\\s*\\.\\s*)?(?:@?[a-z_]\\w*\\s*\\(\\s*){0,3}@?(?:curl_exec\\s*\\(|wp_remote_(?:get|post|request|retrieve_body)\\s*\\(|(?:file_get_contents|fopen|readfile|stream_get_contents)\\s*\\(\\s*(?:[\'"](?:https?|ftps?|data|php):|\\$_(?:GET|POST|REQUEST|COOKIE)\\b)|\\$_(?:GET|POST|REQUEST|COOKIE)\\b)|\\$(\\w+)\\s*=\\s*@?(?:curl_exec\\s*\\(|wp_remote_retrieve_body\\s*\\(|(?:file_get_contents|stream_get_contents)\\s*\\(\\s*(?:[\'"](?:https?|ftps?|data|php):|\\$_(?:GET|POST|REQUEST|COOKIE)\\b))[\\s\\S]{0,4000}?(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*(?:[\'"]\\?>[\'"]\\s*\\.\\s*)?\\$\\2\\b|\\$(\\w+)\\s*=\\s*[\'"](?:https?|ftps?):\/\/[^\'"]*[\'"]\\s*;[\\s\\S]{0,2000}?\\$(\\w+)\\s*=\\s*@?file_get_contents\\s*\\(\\s*\\$\\3\\b[\\s\\S]{0,4000}?(?<![\\w$>:])(?:eval|assert)\\s*\\(\\s*(?:[\'"]\\?>[\'"]\\s*\\.\\s*)?\\$\\4\\b/i';
    public const REMOTE_ANY = [
        '/curl_exec\s*\(/i',
        '/file_get_contents\s*\(\s*[\'"]?https?:/i',
        '/fopen\s*\(\s*[\'"]https?:/i',
        '/(?:file_get_contents|fopen)\s*\(\s*\$\w+\s*[,)][\s\S]{0,2000}?https?:\/\/|https?:\/\/[\s\S]{0,2000}?(?:file_get_contents|fopen)\s*\(\s*\$/i',
        '/(?:file_get_contents|fopen|readfile)\\s*\\(\\s*\\$_(?:GET|POST|REQUEST|COOKIE)\\b/i',
        '/wp_remote_(?:get|post|request)\\s*\\(/i',
    ];

    public const CHAIN_EVAL = '/(?<![\w$>:])(?:eval|assert)\s*\(/i';
    public const CHAIN_INCLUDE = '/(?<![\w$>:])(?:include|require)(?:_once)?\s*\(?\s*\$/i';
    private const CHAIN_TEMP = '/(?<![\w$>:])(?:tempnam|sys_get_temp_dir|tmpfile)\s*\(|[\'"](?:data:|php:\/\/(?:memory|temp))/i';

    /** eval/assert, or an include of a temporary file, outside comments (a raw answer stands when the file cannot be masked). */
    /** remote_code_loader asked again with comments and inline HTML blanked (#83). */
    private static function codeLoader(string $c): bool
    {
        $mk = strlen($c) <= self::UPL_MAX ? PhpFlow::masks($c) : null;
        $t = $mk[0] ?? $c;
        if (!self::rx(self::REMOTE_ALL, $t)) { return false; }
        foreach (self::REMOTE_ANY as $re) { if (self::rx($re, $t)) { return true; } }
        return false;
    }

    private static function chainRun(string $c): bool
    {
        $mk = strlen($c) <= self::UPL_MAX ? PhpFlow::masks($c) : null;
        $t = $mk[0] ?? $c;
        return self::rx(self::CHAIN_EVAL, $t) || (self::rx(self::CHAIN_INCLUDE, $t) && self::rx(self::CHAIN_TEMP, $t));
    }

    private static function evalSeen(string $c): bool
    {
        return PhpFlow::near(self::EVAL_RUN, 400, self::EVAL_OF, $c) || PhpFlow::near(self::EVAL_SH, 200, self::EVAL_ASKED, $c) || (self::rx(self::EVAL_VAR, $c) && self::rx(self::EVAL_DECODES, $c));
    }

    // ── Code a visitor supplies (SERV-88) ───────────────────────────────────
    //
    // Two control panels stayed on a site for 4 and 9 days under a running
    // monitor. One had the attacker's own login page in front of a code runner,
    // and a login used to count as proof that a file is its owner's. The other
    // was one block of data and an eval.

    private const RUN_SRC    = '/\$_(?:GET|POST|REQUEST|COOKIE|SESSION)\b|php(?::\/\/|___)input/i';
    private const RUN_VAR    = '/(?<![\w$])(?<!->|::)(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open)\s*\(\s*'
                             . '(?:[\'"][^\'"]{0,9}[\'"]\s*[.,]\s*)?@?\s*\$(\w+)/i';
    private const LOGIN_OWN  = '/(?<![\w$])(?<!->)(?<!::)(?:password_verify|hash_equals|(?:md5|sha1|hash|crypt)\s*\([^;]{0,120}\$_(?:GET|POST|REQUEST|COOKIE)\b)/i';
    private const LOGIN_HASH = '/[\'"](?:\$2[aby]?\$\d\d\$[.\/A-Za-z0-9]{53}|\$argon2\w+\$[^\'"]{20,200}|[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})[\'"]/i';
    private const PACK_OWN   = '#/(?:plugins|themes|mu-plugins|modules|vendor|node_modules|includes|lib|libraries|addons|extensions|components|templates)/#i';
    private const PACK_PLACE = '#/wp-(?:admin|includes)/|/wp-content/(?:uploads|cache|upgrade|backup[^/]*|updraft|wflogs|ai1wm-backups|wpvividbackups)/'
                             . '|/(?:images?|img|uploads|fonts)/[^/]*$|/\.[^/]+/[^/]*$#iD';
    private const PACK_NAME  = '/[\'"]\w{1,12}[\'"]\s*\.\s*[\'"]\w{1,12}[\'"]/';
    private const PACK_MARK  = '/plugin name:|theme name:|@package|@license|copyright|licen[cs]ed? /i';

    /** Does it run what a visitor, a session, a download or decoded data gives it? runs_supplied() in monitor.py. */
    private static function runsSupplied(string $txt): bool
    {
        if (PhpFlow::near(self::EVAL_RUN, 400, self::RUN_SRC, $txt) || PhpFlow::near(self::EVAL_SH, 200, self::RUN_SRC, $txt)
            || PhpFlow::near(self::EVAL_RUN, 400, self::EVAL_DECODES, $txt) || PhpFlow::near(self::EVAL_RUN, 400, self::SIGN_FETCH, $txt)) { return true; }
        PhpFlow::all(self::RUN_VAR, $txt, $m);
        $names = array_unique(array_slice($m[1], 0, 200));
        sort($names, SORT_STRING);
        foreach (array_slice($names, 0, 16) as $v) {
            foreach ([self::RUN_SRC, self::EVAL_DECODES, self::SIGN_FETCH] as $x) {
                if (PhpFlow::near('/\$' . $v . '\s*\.?=(?!=)/', 300, $x, $txt)) { return true; }
            }
        }
        return false;
    }

    // ── Where the password of a sign-in goes ────────────────────────────────

    public const STEALER_WHY = 'Writes the password somebody signs in with to a file, or mails or sends it away. Take it that the '
                             . 'attacker has every password used here since: change the passwords of all who signed in';

    /** The files WordPress signs people in with. */
    public const LOGIN_CORE = '#(?:^|/)(?:wp-login\.php|wp-includes/(?:user|pluggable)\.php)$#Di';
    private const PW_FIELD = '\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?(?:pwd|password|passwd|pass|user_pass|user_password)[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"](?:pwd|password|passwd|pass|user_pass|user_password)[\'"]';
    private const PW_WP    = '\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?pwd[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"]pwd[\'"]';
    private const ID_FIELD = '\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?(?:log|login|username|user_name|user_login|user|email)[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"](?:log|login|username|user_name|user_login|user|email)[\'"]';
    private const ID_WP    = '\$_(?:POST|REQUEST|GET)\s*\[\s*[\'"]?log[\'"]?\s*\]|filter_input\s*\(\s*INPUT_\w+\s*,\s*[\'"]log[\'"]';
    /** In WordPress's own files: the variables it keeps the password in, and the form as a whole. */
    private const PW_CORE  = '\$credentials\s*\[\s*[\'"]user_password[\'"]\s*\]|\$(?:password|user_password|user_pass|pwd|pass)\b(?!\s*\[)'
                           . '|\$_(?:POST|REQUEST)\b(?!\s*\[)|php:\/\/input|filter_input_array\s*\(\s*INPUT_POST';
    /** What says something about a password without giving it away. */
    private const PW_SAFE  = '/\b(?:isset|empty|strlen|mb_strlen|is_string|is_array|count|array_keys|md5|sha1|hash|hash_hmac|crypt|password_hash|password_verify|wp_hash_password'
                           . '|wp_check_password|wp_hash|wp_authenticate|wp_signon|wp_set_password)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)/i';
    private const PW_KEEP  = '/(?<![\w$>:])(?:file_put_contents|fwrite|fputs|fputcsv|error_log|mail|wp_mail|mb_send_mail)\s*\(/i';
    private const PW_SEND  = '/(?<![\w$>:])(?:curl_init|curl_setopt|curl_setopt_array|wp_(?:safe_)?remote_(?:get|post|request|head)|stream_context_create'
                           . '|file_get_contents|fopen|readfile|get_headers|copy|fsockopen)\s*\(/i';
    /** Where others hook into a sign-in. */
    private const PW_HOOK  = '/add_(?:action|filter)\s*\(\s*[\'"](?:wp_login|wp_authenticate|wp_authenticate_user|authenticate|check_password|login_init|login_form\w*)[\'"]/i';
    /** Functions whose result still has the password in it, put in a variable. Any other's does not. */
    private const PW_CARRY = '/(?<![\w$>:])(?!(?:trim|urlencode|rawurlencode|base64_encode|json_encode|wp_json_encode|serialize|http_build_query|implode|join|sprintf'
                           . '|stripslashes|addslashes|wp_unslash|strrev|bin2hex|str_rot13|strval|print_r|var_export|array|array_merge|array_map|openssl_encrypt|gzdeflate|gzcompress'
                           . '|chr|ord|dechex)\s*\()'
                           . '[A-Za-z_]\w*\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)/i';
    /** Where WordPress hands the password to others, and as which argument. */
    private const PW_GIVEN = ['authenticate' => 2, 'wp_authenticate' => 1, 'wp_authenticate_user' => 1, 'check_password' => 1];
    private const PW_GIVES = '/add_(?:action|filter)\s*\(\s*[\'"](authenticate|wp_authenticate|wp_authenticate_user|check_password)[\'"]\s*,\s*'
                           . '(?:(?:static\s+)?function\s*&?\s*\(([^)]{0,300})\)|(?:array\s*\(|\[)[^\])]{0,120}?,\s*[\'"](\w+)[\'"]|[\'"](?:[\w\\\\]+::)?(\w+)[\'"])/i';
    /**
     * Other ways out, looked for only in WordPress's own sign-in files, where
     * none of them ever carries the submitted password: options, user meta,
     * the database, a cookie, a redirect, a shell command, a DNS name, an
     * image or XML fetch, a gzip or SplFileObject handle. Round 9: each of
     * these took the password out of wp-login.php unseen.
     */
    private const PW_MORE  = '/(?<![\w$>:])(?:gzwrite|gzputs|bzwrite|setcookie|setrawcookie|header|wp_redirect|wp_safe_redirect|getimagesize|exif_read_data'
                           . '|imagecreatefrom\w+|simplexml_load_file|file|dns_get_record|gethostbyname|gethostbynamel|checkdnsrr|getmxrr|stream_socket_client'
                           . '|socket_connect|socket_sendto|exec|shell_exec|system|passthru|popen|proc_open|update_option|add_option|update_site_option'
                           . '|add_site_option|set_transient|set_site_transient|update_user_meta|add_user_meta)\s*\(|->\s*(?:fwrite|fputcsv|insert|replace|query|update)\s*\(/i';
    /** The form read in a way the field patterns do not spell: through $GLOBALS, ${'_POST'}, or $$v / ${$v} with $v = '_POST'. */
    private const PW_ALIAS = '/\$(\w{1,40})\s*=\s*([\'"])(_(?:POST|REQUEST|GET)|file_put_contents|fwrite|fputs|error_log|mail|wp_mail|mb_send_mail|curl_init'
                           . '|curl_setopt|wp_remote_post|wp_remote_get|file_get_contents|fopen|fsockopen|exec|shell_exec|system|passthru|popen|update_option'
                           . '|setcookie|header|gethostbyname|getimagesize|gzwrite)\2\s*;/i';
    /** JavaScript on the login page that reads what is typed into the password box... */
    private const PW_JS_READ = '/(?:getElementById\(\s*[\'"](?:user_pass|pwd|password)[\'"]\s*\)|querySelector(?:All)?\(\s*[\'"][^\'"]{0,60}(?:user_pass|pwd|password)[^\'"]{0,60}[\'"]\s*\)(?:\[\d+\])?'
                             . '|\b(?:user_pass|pwd)|elements\s*\[\s*[\'"](?:pwd|user_pass)[\'"]\s*\])\s*\.value\b(?!\s*(?:\.length|[=!<>]))/i';
    /** ...and, close by, something that sends it away. */
    private const PW_JS_SEND = '/\bfetch\s*\(|sendBeacon\s*\(|XMLHttpRequest|new\s+Image\b|\.src\s*=|\$\.(?:post|ajax|get)\s*\(|\bjQuery\.(?:post|ajax|get)\s*\(|WebSocket\s*\(/i';
    private const PW_JS_NEAR = 400;
    private const PW_STMT  = 1500;
    private const PW_SETS  = 600;

    /**
     * 'act', 'report' or null. A statement that writes to a file, mails or
     * sends, with the submitted password in it, directly or through variables.
     *
     * In WordPress's own sign-in files each of these is a stealer: no release
     * has one. Elsewhere only a file or a mail with both fields of the
     * WordPress login form is, or with the password WordPress hands to a
     * function on `authenticate`; sending it on is also how sign-on services
     * work, so that reports. A function of the file that does one of these
     * with what it is given counts as the thing itself.
     * password_stealer() in monitor.py.
     */
    private static function passwordStealer(string $path, string $content, string $lower): ?string
    {
        $p = str_replace('\\', '/', $path);
        // A plugin's template may have that name.
        $core = self::rx(self::LOGIN_CORE, $p) && !self::rx('#/wp-content/(?:plugins|mu-plugins|themes)/#', $p);
        // A theme or must-use plugin has no business keeping the password of
        // the login form at all, with or without the user name.
        $lone = !$core && self::rx('#/wp-content/(?:themes|mu-plugins)/#', $p);
        if (strlen($content) > self::UPL_MAX) { return null; }
        if ($core && self::pwScript($content)) { return 'act'; }
        $plain = self::pwPlain($content, $lower);
        if ($plain !== $content) { $content = $plain; $lower = strtolower($content); }
        $given = !$core && self::rx('/authenticate|check_password/', $lower) && self::rx(self::PW_GIVES, $content);
        if (strlen($content) > self::UPL_MAX || (strpos($lower, 'pwd') === false && strpos($lower, 'pass') === false && !$core && !$given)) { return null; }
        if (!$core && !$given && strpos($lower, 'filter_input') === false && strpos($lower, '$_post') === false && strpos($lower, '$_request') === false && strpos($lower, '$_get') === false) { return null; }
        if (!self::rx(self::PW_KEEP, $content) && !self::rx(self::PW_SEND, $content) && !($core && self::rx(self::PW_MORE, $content))) { return null; }
        $mk = PhpFlow::masks($content);
        if ($mk === null) { return null; }
        [$txt, $code] = $mk;
        $say = function (int $at) use ($txt, $code): string {
            $n = strcspn($code, ';', $at, self::PW_STMT);
            return (string) preg_replace(self::PW_SAFE, ' ', substr($txt, $at, $n));
        };
        // Each kind of value as it is sent; and the variables it was put in,
        // function by function: two functions have nothing to do with each other.
        $sent = [self::PW_WP, self::ID_WP, self::PW_FIELD, self::ID_FIELD, '(?!)', '(?!)'];
        $of = $sent;
        if ($core) { $of[2] .= '|' . self::PW_CORE; }
        PhpFlow::all('/\bfunction\s+&?\s*(\w+)\s*\(([^)]{0,600})/i', $code, $m, PREG_OFFSET_CAPTURE);
        $cuts = array_merge([0], array_column($m[0], 1), [strlen($code)]);
        $fn = [];                      // name => [part, its variables]
        foreach ($m[1] as $i => [$f, $at]) {
            $v = null;
            PhpFlow::all('/\$(\w+)/', $m[2][$i][0], $v);
            $fn[strtolower($f)][] = [$i + 1, $v[1]];
        }
        $part = function (int $at) use ($cuts): int {
            for ($lo = 0, $hi = count($cuts) - 1; $hi - $lo > 1;) { $mid = ($lo + $hi) >> 1; if ($cuts[$mid] <= $at) { $lo = $mid; } else { $hi = $mid; } }
            return $lo;
        };
        $uses = [];
        $note = function (string $sink, int $kind) use ($code, $say, $part, &$uses): void {
            PhpFlow::all($sink, $code, $m, PREG_OFFSET_CAPTURE);
            foreach ($m[0] as [$call, $at]) {
                if (self::rx('/\bfunction\s+&?\s*$/i', substr($code, max(0, $at - 20), min(20, $at)))) { continue; }
                $s = $say($at + strlen($call));
                if (strpos($s, '$') !== false || strpos($s, 'php:') !== false || stripos($s, 'filter_input') !== false) { $uses[$part($at)][] = [$kind, $s]; }
            }
        };
        $note(self::PW_KEEP, 0);
        $note(self::PW_SEND, 1);
        if ($core) { $note(self::PW_MORE, 2); }
        if (!$uses) { return null; }
        // function ($a = "", $b = "") sets nothing from anything.
        PhpFlow::all('/\bfunction\b[^(;{}]{0,80}\([^)]{0,600}/i', $code, $m, PREG_OFFSET_CAPTURE);
        $heads = [];
        foreach ($m[0] as [$x, $at]) { $heads[] = [$at, $at + strlen($x)]; }
        $sets = []; $hi = 0;
        PhpFlow::all('/\$([A-Za-z_]\w{0,40})\s*(?:\[[^\]]{0,60}\]\s*)?\.?=(?![=>])/', $code, $m, PREG_OFFSET_CAPTURE);
        foreach ($m[1] as $i => [$v, $at]) {
            while (isset($heads[$hi]) && $heads[$hi][1] <= $at) { $hi++; }
            if (isset($heads[$hi]) && $at >= $heads[$hi][0]) { continue; }
            $p = $part($at);
            if (count($sets[$p] ?? []) >= self::PW_SETS || in_array($v, ['_POST', '_GET', '_REQUEST', 'this'], true)) { continue; }
            $s = $say($m[0][$i][1] + strlen($m[0][$i][0]));
            if (strpos($s, '$') !== false || strpos($s, 'php:') !== false || stripos($s, 'filter_input') !== false) {
                $sets[$p][] = [$v, $s, (string) preg_replace(self::PW_CARRY, ' ', $s)];
            }
        }
        // What each part starts with: 2 from a loop over the form, 4 the
        // password WordPress hands it, 5 anything its caller hands it.
        $start = [];
        if ($core) {
            PhpFlow::all('/\bforeach\s*\(\s*\$_(?:POST|REQUEST)\s+as\s+(?:\$\w+\s*=>\s*)?\$(\w+)/i', $code, $m, PREG_OFFSET_CAPTURE);
            foreach (array_slice($m[1], 0, 8) as [$v, $at]) { $start[$part($at)][2][$v] = true; }
        }
        if ($given) {
            PhpFlow::all(self::PW_GIVES, $txt, $m, PREG_OFFSET_CAPTURE);
            foreach (array_slice($m[1], 0, 16, true) as $i => [$h, $at]) {
                $n = self::PW_GIVEN[strtolower($h)];
                $args = $m[2][$i][0] ?? '';
                if ($args !== '') {
                    $v = null;
                    PhpFlow::all('/\$(\w+)/', $args, $v);
                    if (isset($v[1][$n])) { $start[$part($at)][4][$v[1][$n]] = true; }
                }
                foreach ($fn[strtolower(($m[3][$i][0] ?? '') . ($m[4][$i][0] ?? ''))] ?? [] as [$p, $vars]) {
                    if (isset($vars[$n])) { $start[$p][4][$vars[$n]] = true; }
                }
            }
        }
        $flow = function (int $p, array $names) use ($of, $sent, &$sets): callable {
            $names += [[], [], [], [], [], []];
            $has = function (int $k, string $s) use ($of, &$names): bool {
                if (preg_match('/' . $of[$k] . '/i', $s) === 1) { return true; }
                return $names[$k] && preg_match('/\$(?:' . implode('|', array_keys($names[$k])) . ')\b/', $s) === 1;
            };
            for ($round = 0; $round < 3; $round++) {
                foreach ($sets[$p] ?? [] as [$v, $s, $carried]) {
                    for ($k = 0; $k < 6; $k++) {
                        if (isset($names[$k][$v]) || count($names[$k]) >= 24) { continue; }
                        // The field itself may go through any function; a variable only through one that keeps it.
                        if (preg_match('/' . $sent[$k] . '/i', $s) === 1 || $has($k, $carried)) { $names[$k][$v] = true; }
                    }
                }
            }
            return $has;
        };
        // A function of the file that keeps or sends what it is given.
        $own = [];
        foreach ($fn as $name => $defs) {
            foreach ($defs as [$p, $vars]) {
                if (!$vars || !isset($uses[$p]) || count($own) >= 32) { continue; }
                $has = $flow($p, [5 => array_fill_keys(array_slice($vars, 0, 12), true)]);
                foreach ($uses[$p] as [$kind, $s]) { if ($kind < 2 && $has(5, $s)) { $own[$name] = min($own[$name] ?? 1, $kind); } }
            }
        }
        foreach ($own as $name => $kind) {
            $note($name === '__construct' ? '/\bnew\s+\w+\s*\(/i' : '/(?<![\w$])' . preg_quote((string) $name, '/') . '\s*\(/i', $kind);
        }
        $hook = !$core && self::rx(self::PW_HOOK, $txt);
        $report = false;
        foreach ($uses as $p => $calls) {
            $has = $flow($p, $start[$p] ?? []);
            foreach ($calls as [$kind, $s]) {
                // Kind 2, the other ways out: only the login form's own field
                // counts, not the variables WordPress keeps a password in.
                if ($kind === 2) { if ($has(0, $s)) { return 'act'; } continue; }
                $form = ($has(0, $s) && $has(1, $s)) || $has(4, $s);
                if ($core ? $has(2, $s) : ($kind === 0 && ($form || ($lone && $has(0, $s))))) { return 'act'; }
                $report = $report || (!$core && ($form || ($hook && $has(2, $s) && $has(3, $s))));
            }
        }
        return $report ? 'report' : null;
    }

    /** The form and the sinks under other names, spelled out. pw_plain() in monitor.py. */
    private static function pwPlain(string $c, string $lower): string
    {
        $su = function (array $m): string { return '$' . $m[2]; };
        if (strpos($lower, '$globals') !== false) {
            $c = preg_replace_callback('/\$GLOBALS\s*\[\s*([\'"])(_(?:POST|REQUEST|GET))\1\s*\]/', $su, $c) ?? $c;
        }
        if (strpos($c, '${') !== false) {
            $c = preg_replace_callback('/\$\{\s*([\'"])(_(?:POST|REQUEST|GET))\1\s*\}/', $su, $c) ?? $c;
        }
        if (preg_match_all(self::PW_ALIAS, $c, $m, PREG_SET_ORDER)) {
            foreach (array_slice($m, 0, 8) as $x) {
                $v = $x[1]; $to = $x[3];
                $c = $to[0] === '_'
                    ? (preg_replace_callback('/\$\$' . $v . '\b|\$\{\s*\$' . $v . '\s*\}/', function () use ($to): string { return '$' . strtoupper($to); }, $c) ?? $c)
                    : (preg_replace_callback('/\$' . $v . '(?=\s*\()/', function () use ($to): string { return strtolower($to); }, $c) ?? $c);
            }
        }
        return $c;
    }

    /** A script on the login page that reads the password box and sends it. pw_script() in monitor.py. */
    private static function pwScript(string $c): bool
    {
        if (stripos($c, '.value') === false || !preg_match_all(self::PW_JS_READ, $c, $m, PREG_OFFSET_CAPTURE)) { return false; }
        foreach (array_slice($m[0], 0, 16) as [$x, $at]) {
            $lo = max(0, $at - self::PW_JS_NEAR);
            if (preg_match(self::PW_JS_SEND, substr($c, $lo, $at - $lo + strlen($x) + self::PW_JS_NEAR)) === 1) { return true; }
        }
        return false;
    }

    /** A password checked against a hash in the file itself, and code run for whoever knows it. */
    private static function shellBehindLogin(string $lower, string $txt): bool
    {
        return preg_match('/password_verify|hash_equals|md5|sha1|hash|crypt/', $lower) === 1
            && PhpFlow::has(self::LOGIN_HASH, $txt) && PhpFlow::has(self::LOGIN_OWN, $txt) && self::runsSupplied($txt);
    }

    /**
     * One block of data and what runs it. Sold plugins and billing modules are
     * packed this way too, and may lie in any folder of any shop, so there must
     * be a second sign: names put together to hide them, a WordPress file's
     * name, or a place no software puts its PHP. "In no folder we know" was
     * such a sign once and took OpenCart and Laravel extensions away. Without
     * one, or with an encoder's, framework's or author's mark, it is a report
     * (packed_loader_review, or eval_decoded_payload where a decoder is named).
     *
     * An include, a require or a function of its own does not excuse the file
     * (SERV-193: a site's index.php was replaced by one that served spam and no
     * engine said a word). Such a file has more in it, so more is asked before
     * it is moved: the hidden name must be in what is run, and WordPress's own
     * index.php, still where WordPress is, is reported and repaired, not taken.
     * packed_loader() in monitor.py.
     *
     * @return ?string 'act', 'review', or 'marked' for a review with the marks of sold software
     */
    private static function packedLoader(string $path, string $txt, string $code, string $raw): ?string
    {
        if (!self::rx(self::EVAL_RUN, $code) || self::billing($path)) { return null; }
        $own = strlen($code) - substr_count($code, ' ') - substr_count($code, "\n");
        if (strlen($txt) - substr_count($txt, ' ') - substr_count($txt, "\n") < 2 * $own + 200) { return null; }
        $run = self::runsBlock($txt, $code);
        if ($run === null) { return null; }
        $p = str_replace('\\', '/', $path);
        $front = self::falseFront($p, $raw);
        // WordPress's own comment, on the genuine lines after the loader, is no author's mark: core is never packed.
        if (self::rx(self::EVN_SOLD, $txt)
            || self::rx(self::PACK_MARK, (string) preg_replace('/@package\s+WordPress\b/i', '', $raw))) { return 'marked'; }
        if ($front || self::fakeCoreName($path) || self::libraryMisfit($p)) { return 'act'; }
        if (!PhpFlow::has(self::SIGN_MORE, $code)) {
            return self::packPlace($p) || PhpFlow::has('/\$\w+\s*\(|\$\{/', $code) || PhpFlow::has(self::PACK_NAME, $txt) ? 'act' : 'review';
        }
        $d = dirname($p);
        if (@is_file($d . '/wp-load.php') && in_array(strtolower(basename($p)), array_merge(self::WP_ROOT_CORE, ['index.php']), true)) { return 'review'; }
        return self::packPlace($p) || preg_match('/\$\w+\s*\(/', $run[1]) || preg_match(self::PACK_NAME, $run[0]) ? 'act' : 'review';
    }

    // ── php_behind_media_header / php_behind_prefix (SERV-200) ──────────────
    /** Names PHP runs. Not .phps, which only shows the source. */
    private const RUN_NAME = '/\.(?:php\d{0,2}|pht|phtml|phar)$/iD';
    /** ServerScrub's own quarantine and backup copies are never judged by this. */
    private const OWN_COPY = '#/\.?serverscrub/(?:quarantine|backups?)/#i';
    private const OPEN_TAG = '/<\?(?:php\b|=)/i';
    public const PREFIX_MAX = 64;
    /** Decoding, or a name built from pieces. */
    private const OBF_DECODE = '/(?<![\w$>:])(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\(|chr\s*\(\s*\d+\s*\)\s*\.\s*chr\s*\(/i';
    private const OBF_RUN = '/(?<![\w$>:])(?:eval|assert)\s*\([^;]{0,300}?(?:base64_decode|gzinflate|gzuncompress|str_rot13|strrev|hex2bin)/i';
    private const VAR_CALL = '/(?<![\w$>:&])\$\w+\s*\(/';

    /** The picture format a file's first bytes announce, or null. media_magic() in monitor.py. */
    public static function mediaMagic(string $c): ?string
    {
        if (strncmp($c, "\xFF\xD8\xFF", 3) === 0) { return 'JPEG'; }
        if (strncmp($c, "\x89PNG\r\n\x1A\n", 8) === 0) { return 'PNG'; }
        if (strncmp($c, 'GIF87a', 6) === 0 || strncmp($c, 'GIF89a', 6) === 0) { return 'GIF'; }
        if (strncmp($c, 'RIFF', 4) === 0 && substr($c, 8, 4) === 'WEBP') { return 'WebP'; }
        if (strncmp($c, "II*\x00", 4) === 0 || strncmp($c, "MM\x00*", 4) === 0) { return 'TIFF'; }
        if (strncmp($c, "\x00\x00\x01\x00", 4) === 0) { return 'ICO'; }
        if (strncmp($c, 'BM', 2) === 0 && strlen($c) >= 14 && substr($c, 6, 4) === "\x00\x00\x00\x00") { return 'BMP'; }
        return null;
    }

    /**
     * SERV-219: the archive or compressed-file format a file's first bytes
     * announce, or null. archive_magic() in monitor.py.
     */
    public static function archiveMagic(string $c): ?string
    {
        if (strncmp($c, "\x1F\x8B", 2) === 0) { return 'gzip'; }
        if (strncmp($c, "PK\x03\x04", 4) === 0 || strncmp($c, "PK\x05\x06", 4) === 0) { return 'zip'; }
        if (preg_match('/\ABZh[1-9]/', $c) === 1) { return 'bzip2'; }
        if (strncmp($c, "\xFD7zXZ\x00", 6) === 0) { return 'xz'; }
        if (strncmp($c, "7z\xBC\xAF\x27\x1C", 6) === 0) { return '7z'; }
        if (strncmp($c, "Rar!\x1A\x07", 6) === 0) { return 'rar'; }
        return null;
    }

    /** Central directory entries read at most, looking for the stub. */
    public const ZIP_PHAR_ENTRIES = 4096;

    /**
     * #98: a zip-format phar as PHP writes it. The first stored entry (say
     * src/main.php) holds "<?php" near byte 60, inside the SERV-219 window.
     * Genuine only when the zip holds together: an end record whose central
     * directory starts with a central header, ends before the record, and
     * lists .phar/stub.php (PHP's own phar layout); and the tag lies in the
     * first entry's data, past its local header. A zip header glued onto
     * loose PHP has none of that. zip_phar() in monitor.py.
     */
    public static function zipPhar(string $c): bool
    {
        $len = strlen($c);
        if ($len < 52 || strncmp($c, "PK\x03\x04", 4) !== 0) { return false; }
        $h = unpack('vn/vm', substr($c, 26, 4));
        $tag = preg_match(self::OPEN_TAG, $c, $t, PREG_OFFSET_CAPTURE) === 1 ? (int) $t[0][1] : -1;
        if ($tag < 30 + $h['n'] + $h['m']) { return false; }
        $tail = min($len, 65557);
        $e = strrpos(substr($c, -$tail), "PK\x05\x06");
        if ($e === false) { return false; }
        $e += $len - $tail;
        if ($e + 22 > $len) { return false; }
        $f = unpack('vcount/Vsize/Voffset', substr($c, $e + 10, 10));
        if ($f['count'] < 1 || $f['offset'] + $f['size'] > $e) { return false; }
        for ($i = 0, $o = $f['offset']; $i < min($f['count'], self::ZIP_PHAR_ENTRIES); $i++) {
            if ($o + 46 > $e || substr($c, $o, 4) !== "PK\x01\x02") { return false; }
            $d = unpack('vn/vm/vk', substr($c, $o + 28, 6));
            if (substr($c, $o + 46, $d['n']) === '.phar/stub.php') { return true; }
            $o += 46 + $d['n'] + $d['m'] + $d['k'];
        }
        return false;
    }

    /** Does a PHP open tag start within the first PREFIX_MAX bytes? tag_within() in monitor.py. */
    public static function tagWithin(string $c): bool
    {
        return preg_match(self::OPEN_TAG, substr($c, 0, self::PREFIX_MAX + 5), $m, PREG_OFFSET_CAPTURE) === 1 && $m[0][1] <= self::PREFIX_MAX;
    }

    /** Decoding that is run, or variable-function calls beside decoding. obfuscated() in monitor.py. */
    public static function obfuscated(string $c): bool
    {
        return PhpFlow::has(self::OBF_RUN, $c)
            || (PhpFlow::has(self::OBF_DECODE, $c) && PhpFlow::all(self::VAR_CALL, $c) >= 3);
    }

    /**
     * What stands before the first PHP tag: 'binary' (up to PREFIX_MAX bytes
     * that are not text), 'shebang', or null (nothing, a BOM, blank space, or
     * text such as HTML). tag_prefix() in monitor.py.
     */
    public static function tagPrefix(string $c): ?string
    {
        if (preg_match(self::OPEN_TAG, substr($c, 0, self::PREFIX_MAX + 8), $m, PREG_OFFSET_CAPTURE) !== 1) { return null; }
        $pre = substr($c, 0, (int) $m[0][1]);
        if (strncmp($pre, "\xEF\xBB\xBF", 3) === 0) { $pre = (string) substr($pre, 3); }
        if ($pre === '' || trim($pre) === '' || strlen($pre) > self::PREFIX_MAX) { return null; }
        if (preg_match('/\A#![\x20-\x7E]{1,60}\r?\n\z/', $pre)) { return 'shebang'; }
        return preg_match('/[\x00-\x08\x0E-\x1F\x7F-\xFF]/', $pre) ? 'binary' : null;
    }

    /** SERV-200 requirements 7 and 8. header_hit() in monitor.py. */
    private static function headerHit(string $path, string $raw): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (preg_match(self::RUN_NAME, $p) !== 1 || preg_match(self::OWN_COPY, $p) === 1 || $raw === '') { return null; }
        $fmt = self::mediaMagic(substr($raw, 0, 16));
        if ($fmt !== null) {
            return preg_match(self::OPEN_TAG, $raw) === 1
                ? ['name' => 'php_behind_media_header', 'severity' => 'critical',
                   'why'  => "A script PHP runs that starts with a $fmt picture header: a picture and a program in one file, "
                           . 'which is how a web shell passes for an image. Genuine software never ships one']
                : ['name' => 'media_header_php_name', 'severity' => 'medium', 'report_only' => true,
                   'why'  => "An image saved with a PHP name ($fmt header, no PHP in it). Left in place: find out what put it here"];
        }
        // SERV-219: archive magic, then PHP within 64 bytes. No real archive
        // puts an open tag there, and PHP runs it: the header is camouflage.
        $arc = self::archiveMagic(substr($raw, 0, 16));
        // #98: PHP's own zip phar layout is no camouflage, and its bytes before
        // the tag are a zip header, not a prefix: no header rule judges it.
        if ($arc === 'zip' && self::zipPhar($raw)) { return null; }
        if ($arc !== null && self::tagWithin($raw)) {
            return ['name' => 'php_behind_media_header', 'severity' => 'critical',
                    'why'  => "A script PHP runs that starts with a $arc archive header and has PHP right after it: "
                            . 'the header only makes the file look like an archive. Genuine software never ships one'];
        }
        $kind = self::tagPrefix($raw);
        if ($kind === null) { return null; }
        if (self::obfuscated($raw)) {
            return ['name' => 'php_behind_prefix', 'severity' => 'critical',
                    'why'  => 'Hidden PHP: ' . ($kind === 'shebang' ? 'a command-line line' : 'a few bytes that are not text')
                            . ' before the PHP tag, and the code decodes what it runs or calls functions by computed names'];
        }
        return $kind === 'binary'
            ? ['name' => 'php_prefix_review', 'severity' => 'medium', 'report_only' => true,
               'why'  => 'A few bytes that are not text stand before the PHP tag. Nothing else in it is known to be malware, so it is left for review']
            : null;
    }

    // ── php_in_static_folder (SERV-201) ──────────────────────────────────────
    /** Files a front-end library ships. Anything else in the folder and it is no such folder. */
    private const STATIC_FILE = '/\.(?:m?js|css|map|scss|less|png|jpe?g|gif|svg|webp|ico|bmp|woff2?|ttf|eot|otf|md|markdown|json|txt)$|^(?:license|licence|readme|changelog|authors|contributing)(?:\.\w+)?$/i';
    /** Parent folders a library keeps its built files in. */
    private const STATIC_PARENT = ['dist', 'build', 'min', 'js', 'css'];
    public const STATIC_LIST_MAX = 200;
    public const STATIC_MIN = 3;
    /** @var array<string,?bool> folder => only static files (null: could not be read), per run */
    private static array $staticDirs = [];
    private const ENCODER_MARK = '/ionCube Loader|sg_load\s*\(|SourceGuardian|Zend Encoder|@Zend;/i';
    private const BUILT_RUN = '/(?<![\w$>:])(?:eval|assert|create_function)\s*\(\s*(?![\'"\s)])/i';
    private const PIECE_FEED = '/(?<![\w$>:])(?:chr|ord|strrev|base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(/i';
    private const LONG_LITERAL = '/\'[^\'\\\\]{20000}|"[^"\\\\$]{20000}/';

    /**
     * Does this folder hold, besides $except, only static files, at least
     * STATIC_MIN of them? One listing, at most STATIC_LIST_MAX entries; more,
     * or unreadable: null (unknown, never a sign). Cached for the run.
     * static_only() in monitor.py.
     */
    public static function staticOnly(string $dir, string $except = ''): ?bool
    {
        $key = $dir . "\0" . $except;
        if (array_key_exists($key, self::$staticDirs)) { return self::$staticDirs[$key]; }
        if (count(self::$staticDirs) > 4096) { self::$staticDirs = []; }
        $h = @opendir($dir);
        if ($h === false) { return self::$staticDirs[$key] = null; }
        $n = 0; $static = 0; $ok = true;
        while (($e = readdir($h)) !== false) {
            if ($e === '.' || $e === '..') { continue; }
            if (++$n > self::STATIC_LIST_MAX) { closedir($h); return self::$staticDirs[$key] = null; }
            if ($e === $except || is_dir("$dir/$e")) { continue; }
            if (preg_match(self::STATIC_FILE, $e) === 1) { $static++; } else { $ok = false; }
        }
        closedir($h);
        return self::$staticDirs[$key] = $ok && $static >= self::STATIC_MIN;
    }

    /**
     * The file's own folder holds only static files and it or a folder up to
     * 2 levels above is named dist/build/min/js/css; or such a named folder
     * itself holds only static files. A name is required: a plugin's own root
     * (elementor/elementor.php beside readme.txt) or a module folder (one
     * .php beside its .js and .css) also holds little but static files, and
     * the plugin gate found 78 genuine files flagged that way.
     * static_place() in monitor.py.
     */
    public static function staticPlace(string $p): bool
    {
        $p = str_replace('\\', '/', $p);
        $d = dirname($p);
        $named = false;
        for ($a = $d, $up = 0; $up <= 2 && !$named; $up++, $a = dirname($a)) { $named = in_array(strtolower(basename($a)), self::STATIC_PARENT, true); }
        if ($named && self::staticOnly($d, basename($p)) === true) { return true; }
        for ($up = 1; $up <= 2; $up++) {
            $d = dirname($d);
            if ($d === '' || $d === '/' || $d === '.') { return false; }
            if (in_array(strtolower(basename($d)), self::STATIC_PARENT, true) && self::staticOnly($d) === true) { return true; }
        }
        return false;
    }

    /** Five or more functions whose names look random. */
    public static function junkNames(string $code): bool
    {
        PhpFlow::all('/\bfunction\s+([A-Za-z]{10,30})\s*\(/', $code, $m);
        $n = 0;
        foreach (array_slice($m[1] ?? [], 0, 200) as $name) {
            $l = strtolower($name);
            $v = preg_match_all('/[aeiou]/', $l);
            if ($v / strlen($l) < 0.3 || preg_match('/[^aeiou]{5}/', $l)) { $n++; }
        }
        return $n >= 5;
    }

    /** Longest genuine *.asset.php in the gated corpus is 1,036 bytes (Jetpack 16.5). */
    public const ASSET_MAX = 8192;
    private const ASSET_LEXEME = '~\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\]|\\\\.)*"|/\*.*?\*/|//[^\n]*~s';
    private const ASSET_FILE = '/\A(?:\xEF\xBB\xBF)?<\?php\s+(?:if\s*\(\s*!\s*defined\s*\(\s*S\s*\)\s*\)\s*(?:\{\s*(?:exit|die)\s*(?:\(\s*\))?\s*;\s*\}|(?:exit|die)\s*(?:\(\s*\))?\s*;)\s*|defined\s*\(\s*S\s*\)\s*(?:\|\||or)\s*(?:exit|die)\s*(?:\(\s*\))?\s*;\s*)?return\s*((?:array\s*\(|\[)[^;]*)\s*;\s*(?:\?>\s*)?\z/i';
    private const ASSET_TOKEN = '/\s+|S|array(?=\s*\()|=>|[()\[\],]|-?\d+(?:\.\d+)?|(?i:true|false|null)(?![A-Za-z0-9_])|[A-Z_][A-Z0-9_]*(?![A-Za-z0-9_]|\s*[(:\\\\])/';

    /**
     * SERV-201 follow-up: a WordPress build-asset file (*.asset.php, written
     * by @wordpress/dependency-extraction-webpack-plugin) that holds nothing
     * but `return` of an array of strings, numbers and constants, optionally
     * behind the usual ABSPATH guard and comments. Elementor 4.4.2 ships 60 in
     * assets/js/packages/ beside only .js files; WooCommerce, Jetpack, Dokan,
     * The Events Calendar and WordPress core ship the same shape (2,887 in the
     * gated corpus, 32 layouts, all pass). Any call, variable, interpolated
     * string, second statement or trailing output and it is no such file.
     * build_asset_file() in monitor.py.
     */
    public static function buildAssetFile(string $p, string $code): bool
    {
        if (preg_match('/\.asset\.php$/i', $p) !== 1 || $code === '' || strlen($code) > self::ASSET_MAX) { return false; }
        $bad = false;
        $t = preg_replace_callback(self::ASSET_LEXEME, function ($m) use (&$bad) {
            $x = $m[0];
            if ($x[0] === '"') { if (strpos($x, '$') !== false) { $bad = true; } return 'S'; }
            if ($x[0] === "'") { return 'S'; }
            if ($x[1] === '/' && strpos($x, '?>') !== false) { $bad = true; }
            return ' ';
        }, $code);
        if ($bad || !is_string($t) || preg_match(self::ASSET_FILE, $t, $m) !== 1) { return false; }
        return preg_replace(self::ASSET_TOKEN, '', $m[1]) === '';
    }

    /** SERV-201. static_folder_hit() in monitor.py. */
    private static function staticFolderHit(string $path, string $code): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (preg_match(self::RUN_NAME, $p) !== 1 || preg_match(self::OWN_COPY, $p) === 1 || $code === '') { return null; }
        if (self::buildAssetFile($p, $code)) { return null; }
        // WordPress's own script and style folders: php_in_core_assets judges those, against the release list.
        if (preg_match(self::ASSET_DIR, $p) === 1) { return null; }
        if (self::inertGuard($code) || preg_match(self::ENCODER_MARK, $code) === 1) { return null; }
        if (!self::staticPlace($p)) { return null; }
        $why = [];
        if (PhpFlow::has(self::VAR_CALL, $code) && PhpFlow::has(self::PIECE_FEED, $code)) { $why[] = 'calls functions by names it builds from pieces or decodes'; }
        if (PhpFlow::has(self::LONG_LITERAL, $code)) { $why[] = 'carries a string of more than 20,000 characters'; }
        if (self::junkNames($code)) { $why[] = 'declares five or more functions with random names'; }
        if (PhpFlow::has(self::BUILT_RUN, $code)) { $why[] = 'runs code it builds'; }
        if ($why) {
            return ['name' => 'php_in_static_folder', 'severity' => 'critical',
                    'why'  => 'PHP in a folder where a front-end library keeps only scripts, styles and pictures, and it ' . implode(', ', $why)
                            . '. No such library ships PHP'];
        }
        return ['name' => 'php_in_static_folder_review', 'severity' => 'medium', 'report_only' => true,
                'why'  => 'PHP in a folder of static files: a front-end library ships no PHP. Nothing else in it is known to be malware, so it is left for review'];
    }

    /**
     * SERV-200: library folders whose file names follow a fixed pattern, and
     * the pattern. A file there that does not fit is no file of the library.
     * Added only with the library's real release listing as evidence:
     *  - PHPMailer language/: every release from 5.2 to 6.9 ships only
     *    phpmailer.lang-<code>.php there (e.g. -de, -pt_br, -zh_cn, -sr_latn,
     *    -ka, -ba); github.com/PHPMailer/PHPMailer/tree/master/language.
     * The path alone: no listing, no extra read. library_misfit() in monitor.py.
     */
    private const LIBRARY_NAMES = [
        '#/phpmailer(?:/phpmailer)?/language/[^/]+$#i' => '/^phpmailer\.lang-[a-z]{2,3}(?:[_-][a-z0-9]{2,8})?\.php$/i',
    ];

    /** Does the file sit in such a folder under a name the library never uses? */
    public static function libraryMisfit(string $p): bool
    {
        $p = str_replace('\\', '/', $p);
        foreach (self::LIBRARY_NAMES as $dir => $name) {
            if (preg_match($dir, $p) === 1 && preg_match($name, basename($p)) !== 1) { return true; }
        }
        return false;
    }

    /** An index.php that names WordPress's front file where there is no WordPress, nor in a folder in it. false_front(). */
    private static function falseFront(string $p, string $raw): bool
    {
        if (strtolower(basename($p)) !== 'index.php' || stripos($raw, 'wp-blog-header') === false) { return false; }
        $d = dirname($p);
        if (!@is_dir($d)) { return false; }
        foreach (['', '/..'] as $up) {
            if (@is_file($d . $up . '/wp-blog-header.php') || @is_file($d . $up . '/wp-load.php')) { return false; }
        }
        $h = @opendir($d);
        if ($h === false) { return false; }
        for ($n = 0; ($e = readdir($h)) !== false; $n++) {
            // Too many to look at: not known, so not a sign.
            if ($n >= 2000 || ($e !== '.' && $e !== '..' && @is_file("$d/$e/wp-blog-header.php"))) { closedir($h); return false; }
        }
        closedir($h);
        return true;
    }

    /** Uploads, pictures, hidden folders and WordPress's own: nobody's software keeps packed PHP there. pack_place(). */
    private static function packPlace(string $p): bool
    {
        if (preg_match(self::PACK_OWN, $p)) { return false; }
        $d = dirname($p);
        return preg_match(self::PACK_PLACE, $p) === 1 || (@is_file($d . '/wp-load.php') && @is_dir($d . '/wp-includes'));
    }

    /**
     * Is the block what is run: in the call itself, or in a variable that
     * gets there? Then what the call is given, as
     * text and as code. _runs_block() in monitor.py.
     * @return ?array{0:string,1:string}
     */
    private static function runsBlock(string $txt, string $code): ?array
    {
        $set = [];
        PhpFlow::all('/\$(\w+)\s*(?:\[[^\];]{0,80}\]\s*)?\.?=(?![=>])([^;]*)/', $code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        $m = array_slice($m, 0, 200);
        PhpFlow::all('/(?<![\w$])foreach\s*\(([^;{}]{1,200}?)\bas\b(?:\s*\$\w+\s*=>)?\s*&?\s*\$(\w+)/i', $code, $f, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach (array_slice($f, 0, 32) as $a) { $m[] = [$a[0], $a[2], $a[1]]; }
        for ($n = 0; $n < 4; $n++) {
            $was = count($set);
            foreach ($m as $a) {
                if (!isset($set[$a[1][0]]) && self::hasBlock($txt, $code, $a[2][1], strlen($a[2][0]), $set)) { $set[$a[1][0]] = true; }
            }
            if (count($set) === $was) { break; }
        }
        PhpFlow::all(self::EVAL_RUN, $code, $e, PREG_OFFSET_CAPTURE);
        foreach (array_slice($e[0], 0, 32) as [$t, $o]) {
            $o += strlen($t); $l = strcspn($code, ';', $o);
            if (self::hasBlock($txt, $code, $o, $l, $set)) { return [(string) substr($txt, $o, $l), (string) substr($code, $o, $l)]; }
        }
        return null;
    }

    /** Packed data in this part of the file, or something that holds it? */
    private static function hasBlock(string $txt, string $code, int $at, int $len, array $set): bool
    {
        $s = (string) substr($txt, $at, $len); $c = (string) substr($code, $at, $len);
        if (PhpFlow::has('/[^\s\'"]{60}/', $s)) { return true; }
        // Broken into short lines, or with quotes in it: 300 characters of string, hardly a space.
        $white = strlen($s) - strlen((string) preg_replace('/\s+/', '', $s));
        if ($len >= 300 && 20 * $white < $len && $len - $white - strlen((string) preg_replace('/\s+/', '', $c)) >= 300) { return true; }
        if (!$set) { return false; }
        PhpFlow::all('/\$(\w+)/', $c, $v);
        foreach ($v[1] as $x) { if (isset($set[$x])) { return true; } }
        return false;
    }

    /** More than a login of its own explains. second_sign() in monitor.py. */
    private static function secondSign(string $path, string $txt, string $content): bool
    {
        return self::runsSupplied($txt) || self::evalByName($content, strtolower($content), $path) === 'act' || self::fakeCoreName($path);
    }

    // ── Independent signs (SERV-77, SERV-86) ────────────────────────────────

    private const SIGN_MORE  = '/\b(?:function\s*&?\s*\w|class\s+\w|namespace\s|(?:include|require)(?:_once)?\b)/i';
    private const SIGN_FETCH = '/(?<![\w$])(?<!->|::)(?:curl_exec|fsockopen|wp_remote_(?:get|post|request))\s*\(|file_get_contents\s*\(\s*[\'"]https?:/i';

    /**
     * What in this file no genuine file has, one entry for each KIND of sign,
     * in words that follow "it also". Where one finding is not enough to act
     * on, two of these are. Never one of them: a name, a size, a date, or "it
     * is packed". signs() in monitor.py.
     *
     * @return array<string,string>
     */
    /** A one-time ?pass= token of 32 characters compared with a literal, the request's own. */
    private const SOFTACULOUS_PASS = '/\$_(?:GET|REQUEST)\s*\[\s*[\'"]pass[\'"]\s*\]\s*(?:!==?|===?)\s*[\'"][A-Za-z0-9]{32}[\'"]|[\'"][A-Za-z0-9]{32}[\'"]\s*(?:!==?|===?)\s*\$_(?:GET|REQUEST)\s*\[\s*[\'"]pass[\'"]\s*\]/';

    /**
     * Softaculous's sign-on file (sapp-wp-signon.php): that name, a one-time
     * ?pass= token of 32 characters, and it deletes itself. Only asked when
     * signs() found nothing else; it is still reported. softaculous_signon() in monitor.py.
     */
    /** Seconds a Softaculous sign-on file may stand before it is reported (SERV-204). */
    public const SIGNON_FRESH = 3600;

    /** Written less than SIGNON_FRESH ago, by its mtime; unknown is not fresh. signon_fresh() in monitor.py. */
    public static function signonFresh(string $path): bool
    {
        $m = @filemtime($path);
        return $m !== false && time() - $m < self::SIGNON_FRESH;
    }

    public static function softaculousSignon(string $path, string $content): bool
    {
        if (strcasecmp(basename(str_replace('\\', '/', $path)), 'sapp-wp-signon.php') !== 0 || strlen($content) > 65536) { return false; }
        $m = PhpFlow::masks($content);
        $t = $m[0] ?? $content;
        return self::rx(self::SOFTACULOUS_PASS, $t) && self::rx('/@?unlink\s*\(\s*__FILE__\s*\)/i', $t);
    }

    public static function signs(string $path, string $content): array
    {
        $c = WeakPatterns::code($content);
        $m = PhpFlow::masks($c);
        if ($m === null) { return []; }
        [$txt, $code] = $m;
        $out = [];
        if (PhpFlow::near(self::EVAL_RUN, 400, self::EVAL_ASKED, $txt) || PhpFlow::near(self::EVAL_SH, 200, self::EVAL_ASKED, $txt)) {
            $out['asked'] = 'runs what a visitor sends it';
        }
        if (PhpFlow::near(self::EVAL_RUN, 400, self::EVAL_DECODES, $txt)
            || (self::rx(self::EVAL_VAR, $txt) && (self::rx(self::EVAL_DECODES, $txt) || self::rx(self::SIGN_FETCH, $txt)))) {
            $out['hidden'] = 'runs code it decodes or downloads';
        }
        if (self::gotoScrambled($c) || PhpFlow::has('/(?:\bchr\s*\(\s*\d+\s*\)\s*\.\s*){4}/i', $code)) {
            $out['scrambled'] = 'is written so that nobody can read what it does';
        }
        if (self::fakeCoreName($path)) { $out['name'] = 'has the name of a WordPress file in a place where WordPress has none'; }
        if ($out && !isset($out['name']) && !PhpFlow::has(self::SIGN_MORE, $code)) {
            $out['only'] = 'does nothing else';
        }
        // An installer that loads a site's dump adds its administrator too.
        if (stripos($txt, 'administrator') !== false && !PhpFlow::has(self::ONCE_DUMP, $txt)
            && PhpFlow::has('/(?<![\w$])(?:wp_(?:insert|create)_user\s*\(|INSERT\s+INTO\s[^;]{0,120}(?:users|usermeta)'
                            . '|(?:update|add)_user_meta\s*\([^;]{0,200}?[\'"][\w-]{24,}[\'"]\s*\))/i', $txt)) {
            $out['admin'] = 'creates an administrator, or a key to sign in as one';
        }
        return $out;
    }

    /** "wp-login.php" where WordPress has no such file, or "wp-profile.php" beside its own. fake_core_name() in monitor.py. */
    private static function fakeCoreName(string $path): bool
    {
        $p = strtolower(str_replace('\\', '/', $path));
        $base = basename($p);
        if (!preg_match('/^(?:wp-[\w.-]+|class-wp[\w.-]*|xmlrpc)\.php$/D', $base)) { return false; }
        $root = substr($path, 0, strlen($path) - strlen($base));
        if (@is_file($root . 'wp-load.php') && @is_dir($root . 'wp-includes')) { return !in_array($base, self::WP_ROOT_CORE, true); }
        for ($rel = $p; ($i = strpos($rel, '/')) !== false;) {
            $rel = substr($rel, $i + 1);
            if (CoreReleaseData::ships($rel)) { return strpos($rel, '/') === false; }
        }
        return CoreReleaseData::named($base);
    }

    // ── packed_web_shell (SERV-69) ──────────────────────────────────────────

    /** A packed payload is one line at least this long with almost no spaces in it. */
    private const PACKED_LINE = 50000;

    /**
     * 'act', 'report' or null.
     *
     * A 1.5 MB shell, 1,554,791 characters of it on one line, was reported only
     * for its file name. Size was not the reason: every limit here is above
     * it. The ClamAV walk runs the kit rules and nothing else, so the flat
     * eval and long_base64 patterns were never asked; and they want the
     * decoder directly inside an eval, which this family does not write.
     *
     * 'act' needs two more things read out of the code: what the eval runs IS
     * that line, unpacked, and it runs only for a request that asks for it. The
     * first version took any packed line, any eval and any $_REQUEST in one
     * file, which is an encoded billing module: its own code reads the request,
     * and the encoder's eval runs whoever calls. Modules sold encoded look the
     * same to a regex as packed shells do, so what cannot be told apart is
     * reported.
     *
     * Finding the line is literal searches and one pass, and the code is read
     * with its long strings taken out, so time grows with the size of the file
     * and with nothing in it. Mirrors packed_code() in monitor.py.
     */
    public static function packedCode(string $p, string $content, ?string $lower = null): ?string
    {
        if (strlen($content) < self::PACKED_LINE) { return null; }
        $lower = $lower ?? strtolower($content);
        if (strpos($lower, 'base64_decode') === false && strpos($lower, 'str_rot13') === false) { return null; }
        if (strpos($lower, 'gzinflate') === false && strpos($lower, 'gzuncompress') === false
            && strpos($lower, 'gzdecode') === false) { return null; }
        // Read raw, so a > that ends an HTML tag is not one in PHP: <script>eval
        if (!PhpFlow::has('/(?<![\w$])(?<!->|::)(?<![\w\x22\x27\/]>)(?:ev[a]l|assert|create_function)\s{0,16}\(/', $lower)) { return null; }
        $short = ''; $from = 0; $packed = $long = false;
        for ($i = 0, $n = strlen($content); $n - $i >= self::PACKED_LINE; $i = $e + 1) {
            // A newline in the next 50,000 bytes: no line up to it is long enough.
            $e = strrpos(substr($content, $i, self::PACKED_LINE), "\n");
            if ($e !== false) { $e += $i; continue; }
            $e = strpos($content, "\n", $i);
            if ($e === false) { $e = $n; }
            // Minified script has a space every few dozen characters.
            if (substr_count($content, ' ', $i, $e - $i) * 200 >= $e - $i) { continue; }
            $packed = true;
            if (strlen($short) + $i - $from > self::SQLA_MAX) { $long = true; }
            if (!$long) { $short .= substr($content, $from, $i - $from) . self::packedShort(substr($content, $i, $e - $i)); }
            $from = $e;
        }
        if (!$packed) { return null; }
        if (!PhpFlow::has('/_(?:GET|POST|REQUEST|COOKIE)\b/', $content) || preg_match(self::SQLA_SKIP, $p)
            || $long || strlen($short) + $n - $from > self::SQLA_MAX) { return 'report'; }
        return self::packedOnRequest($short . substr($content, $from)) ? 'act' : 'report';
    }

    /** A packed line with every long string in it replaced by one word. */
    private static function packedShort(string $line): string
    {
        // 'abc'.'def': the same string, cut up.
        $line = str_replace(["'.'", "' . '", '"."', '" . "'], '', $line);
        $out = '';
        for ($i = 0, $n = strlen($line); $i < $n && strlen($out) <= self::SQLA_MAX; $i += $len) {
            $len = strcspn($line, "'\"", $i);
            $out .= $len >= self::PACKED_PIECE ? 'SGPACKEDBLOB' : substr($line, $i, $len);
            if ($i + $len < $n) { $out .= $line[$i + $len]; $len++; }
        }
        return $out;
    }

    private const PACKED_PIECE = 20000;
    /** The loader of a commercial encoder, or a file that is only ever included by its application. */
    private const PACKED_SOLD  = '/\bdefined\s*\(|ioncube|_il_exec|sg_load|SourceGuardian|ZendGuard|Zend\s?Optimizer/i';

    /** Is the packed line what the eval runs, and only when the request says so? */
    private static function packedOnRequest(string $c): bool
    {
        if (strpos($c, 'SGPACKEDBLOB') === false || PhpFlow::has(self::PACKED_SOLD, $c)) { return false; }
        $mk = PhpFlow::masks($c);
        if ($mk === null) { return false; }
        $f = new PhpFlow($mk[0], $mk[1], function (string $e): bool { return strpos($e, 'SGPACKEDBLOB') !== false; });
        if (!$f->ok) { return false; }
        $req = '/\$_(?:GET|POST|REQUEST|COOKIE)\b/';
        PhpFlow::all('/(?<![\w$])(?<!->|::)(?:eval|assert|create_function)\s*\(/i', $mk[1], $m, PREG_OFFSET_CAPTURE);
        foreach (array_slice($m[0], 0, 16) as [$t, $o]) {
            $a = $o + strlen($t);
            if (!$f->holds(substr($mk[0], $a, $f->operandEnd($a) - $a), $f->fnAt($a), $a)) { continue; }
            foreach ($f->ways($a) as $way) {
                foreach ($way as [$cond, $at]) {
                    if (preg_match($req, $cond)) { return true; }
                    preg_match_all('/\$(\w+)/', $cond, $v);
                    foreach ($v[1] as $x) { if (preg_match($req, $f->lastValue($x, $f->fnAt($at), $at))) { return true; } }
                }
            }
        }
        return false;
    }

    // ── sql_admin_creator (SERV-68) ─────────────────────────────────────────

    /** In installed code only the full match is mentioned, and nothing is moved. */
    private const SQLA_SKIP  = '#/wp-content/(?:plugins|themes)/|/wp-(?:includes|admin)/|/vendor/|/node_modules/#';
    private const SQLA_MAX   = 131072;
    /** All of it: wp-config.php read as text, its password used, an administrator inserted. */
    private const SQLA_CORE  = [
        '/(?<![\w$])(?<!->|::)(?:file_get_contents|file|fopen|token_get_all|readfile|php_strip_whitespace)\s*\(|SplFileObject/i',
        '/DB_NAME|DB_PASSWORD|table_prefix/',
        '/\bnew\s+\\\\?(?:mysqli|PDO)\b|\bmysqli?_connect\s*\(/i',
        '/\b(?:INSERT|REPLACE)\s[^;]{0,300}?(?:users\b|user_login)/i',
        '/administrator/',
    ];
    private const SQLA_WP    = '/\b(?:require|include)(?:_once)?\b[^;]{0,200}wp-(?:load|blog-header|settings|config)\b/i';
    /** Somebody is asked, or it runs from a shell: a tool, whatever it inserts. */
    private const SQLA_INPUT = '/\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php:\/\/(?:input|stdin)|\bfilter_input\s*\(|\$arg[vc]\b'
                             . '|[\'"]argv[\'"]|\bSTDIN\b|\bphp_sapi_name\s*\(|\bPHP_SAPI\b|\bgetopt\s*\(|\breadline\s*\(|PHP_AUTH_'
                             . '|\$_(?:SESSION|ENV)\b|\bgetenv\s*\(|\bdefined\s*\(|\$_SERVER\s*\[\s*[\'"](?!DOCUMENT_ROOT|HTTP_HOST|SERVER_NAME|HTTPS)/i';
    private const SQLA_HUNT  = '/(?<![\w$])(?<!->|::)(?:glob|scandir|opendir)\s*\(|\bnew\s+\\\\?(?:Recursive|Filesystem)?(?:Directory|Glob)?Iterator/i';

    /**
     * 'act', 'report' or null.
     *
     * Found on a live site: 2.7 KB in the web root, no WordPress call and no
     * request input, so admin_creator and every shell rule had nothing to
     * match. Two new administrators for each visit.
     *
     * A migration, import or recovery script also reads wp-config.php and
     * inserts an administrator. What none of them does is all of this at once:
     * go looking for a wp-config.php, insert the administrator for whoever
     * opens the page, asking for nothing, and draw the LOGIN NAME at random
     * from a list of names. A random password beside a fixed login is a
     * recovery tool, a login with a random number in it is a staging tool, and
     * code that is only defined does nothing when opened. All of those, and
     * anything PhpFlow cannot follow, are reported only.
     * Mirrors sql_admin_creator() in monitor.py.
     */
    public static function sqlAdminCreator(string $p, string $content, ?string $lower = null): ?string
    {
        if (strlen($content) > self::SQLA_MAX) { return null; }
        $lower = $lower ?? strtolower($content);
        foreach (['insert|replace', 'user', 'admin', 'capabilities'] as $need) {
            $seen = false;
            foreach (explode('|', $need) as $w) { if (strpos($lower, $w) !== false) { $seen = true; break; } }
            if (!$seen) { return null; }
        }
        // Escapes decoded, 'a' . 'b' joined, comments dropped.
        $t = self::flowText($content);
        $l = strtolower($t);
        foreach (['wp-config', 'usermeta', 'capabilities'] as $w) { if (strpos($l, $w) === false) { return null; } }
        foreach (self::SQLA_CORE as $re) { if (!preg_match($re, $t)) { return null; } }
        if (preg_match(self::SQLA_WP, $t)) { return null; }
        $act = !preg_match(self::SQLA_INPUT, $t) && preg_match(self::SQLA_HUNT, $t) && self::sqlaOnOpen($content);
        if (preg_match(self::SQLA_SKIP, $p)) { return $act ? 'report' : null; }
        return $act ? 'act' : 'report';
    }

    private const ONCE_INSERT = '/\b(?:INSERT|REPLACE)\s[^;]{0,120}?users\b/i';
    private const ONCE_GONE   = '/(?<![\w$])(?<!->|::)unlink\s*\(\s*(?:(?:realpath|basename)\s*\(\s*)?(?:__FILE__|\$_SERVER\s*\[\s*[\'"](?:SCRIPT_FILENAME|PHP_SELF|SCRIPT_NAME)[\'"]\s*\]|\$(\w+))\s*\)/i';
    private const ONCE_SELF   = '(?:__FILE__|\$_SERVER\s*\[\s*[\'"]SCRIPT_FILENAME[\'"]\s*\])';
    /** It sets a whole site up: an installer does that, and then removes itself. */
    private const ONCE_DUMP   = '/\.sql\b|\bCREATE\s+TABLE\b/i';
    /** Part of a program, or it brings WordPress up and uses that. */
    private const ONCE_PART   = '/\b(?:class|interface|trait|namespace)\s+\w|(?<![\w$])(?<!->|::)(?:add_action|add_filter|wp_[a-z_]+|update_user_meta)\s*\(|\$wpdb\b/i';

    /**
     * A one-time administrator: ".wp-tmp-1234.php", 800 bytes, its own database
     * connection with the password written in, an administrator inserted, and
     * then the file deletes itself. 32 of them on 11 sites, no two alike.
     * sqlAdminCreator() is about files that read wp-config.php, and these do
     * not. A tool that asks for something, runs from a shell, loads WordPress,
     * belongs to a program or reads wp-config.php is not this. Mirrors
     * one_time_admin() in monitor.py.
     */
    public static function oneTimeAdmin(string $content, string $lower): ?string
    {
        if (strlen($content) > 32768 || strpos($lower, 'capabilities') === false
            || (strpos($lower, 'insert') === false && strpos($lower, 'replace') === false)) { return null; }
        $mk = PhpFlow::masks($content);
        if ($mk === null) { return null; }
        $t = self::flowText($content);
        $l = strtolower($t);
        if (strpos($l, 'usermeta') === false || strpos($l, 'administrator') === false || strpos($l, 'wp-config') !== false
            || !preg_match(self::SQLA_CORE[2], $t) || !preg_match(self::ONCE_INSERT, $t) || preg_match(self::SQLA_WP, $t)
            || preg_match(self::SQLA_INPUT, preg_replace('/' . self::ONCE_SELF . '/i', '', $t) ?? $t)
            || preg_match(self::ONCE_PART, $mk[1])) { return null; }
        // Its own name, as it is or kept in a variable first.
        preg_match_all(self::ONCE_GONE, $mk[0], $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        $at = null;
        foreach (array_slice($m, 0, 32) as $g) {
            if ($mk[1][$g[0][1]] === ' ' || isset($g[1]) && !preg_match('/\$' . $g[1][0] . '\s*=\s*(?:(?:realpath|basename)\s*\(\s*)?' . self::ONCE_SELF . '/i', $mk[0])) { continue; }
            $at = $g[0][1];
            break;
        }
        if ($at === null || preg_match(self::ONCE_DUMP, $t)) { return 'report'; }
        $f = new PhpFlow($mk[0], $mk[1], function (): bool { return false; });
        return !$f->ok || $f->live($at) ? 'act' : 'report';
    }

    /** A condition about finding and reading the site, not about whether to run. */
    private const SQLA_COND = '/\b(?:is_file|file_exists|is_readable|filesize)\s*\(\s*(?:\$|[^;]{0,100}wp-config)|\b(?:preg_match\w*|strpos|stripos|str_contains'
                            . '|file_get_contents|is_dir|mysqli\w*|basename|glob|scandir)\s*\(|connect_err|->\s*(?:query|prepare|execute|fetch\w*|num_rows|insert_id|affected_rows)\b/i';

    /** Does opening this file insert an administrator whose login was drawn from a list of names? */
    private static function sqlaOnOpen(string $content): bool
    {
        $mk = PhpFlow::masks($content);
        if ($mk === null || strpos($content, '#!') === 0) { return false; }
        [$txt, $code] = $mk;
        // Lists of at least two strings, by name.
        $lists = [];
        PhpFlow::all('/(?<!\w)(\w+)\s*=\s*(?:\[|array\s*\(|explode\s*\()(?=\s*[\'"][^\'"]{0,400}[\'"]\s*,\s*[\'"])/i', $txt, $m);
        foreach ($m[1] as $v) { $lists[$v] = true; }
        if (!$lists) { return false; }
        $mixed = [];
        PhpFlow::all('/(?<![\w$])(?<!->|::)shuffle\s*\(\s*\$(\w+)/i', $code, $m);
        foreach ($m[1] as $v) { $mixed[$v] = true; }
        $rand = '/(?<![\w$])(?<!->|::)(?:mt_rand|rand|random_int|array_rand)\s*\(/i';
        $f = new PhpFlow($txt, $code, function (string $e, PhpFlow $f, int $fn, int $before) use ($lists, $mixed, $rand): bool {
            preg_match_all('/(?<!\w)(\w+)\s*\[([^\[\];]{1,120})\]/', $e, $m, PREG_SET_ORDER);
            foreach ($m as [, $name, $at]) {
                if (!isset($lists[$name])) { continue; }
                if (isset($mixed[$name]) || preg_match($rand, $at)) { return true; }
                preg_match_all('/\$(\w+)/', $at, $v);
                foreach ($v[1] as $x) { if (preg_match($rand, $f->lastValue($x, $fn, $before))) { return true; } }
            }
            return preg_match('/(?<![\w$])(?<!->|::)array_rand\s*\(\s*array_flip\s*\(\s*(?:\$|\w+::)?(\w+)/i', $e, $m) === 1 && isset($lists[$m[1]]);
        });
        if (!$f->ok) { return false; }
        foreach (self::sqlaInserts($txt, $code) as [$login, $used, $run]) {
            if (!$f->holds($login, $f->fnAt($used), $used)) { continue; }
            foreach ($f->ways($run) as $way) {
                $free = true;
                foreach ($way as [$cond, $at]) {
                    $about = preg_match(self::SQLA_COND, $cond) === 1;
                    preg_match_all('/\$(\w+)/', $cond, $v);
                    foreach ($v[1] as $x) {
                        $about = $about || preg_match(self::SQLA_COND, $f->lastValue($x, $f->fnAt($at), $at))
                              || PhpFlow::has('/\bpreg_match\w*\s*\([^;]{0,400}\$' . $x . '\b/i', $code);
                    }
                    if (!$about) { $free = false; break; }
                }
                if ($free) { return true; }
            }
        }
        return false;
    }

    /**
     * Every user_login this file inserts: the value, where it is read, and
     * where the statement is sent to the database. A statement that is only
     * built, printed or written to a file is not one.
     *
     * @return array<int,array{0:string,1:int,2:int}>
     */
    private static function sqlaInserts(string $txt, string $code): array
    {
        $out = [];
        $send = '/(?:\b(?:query|exec|prepare|execute)|\w{0,40}insert\w{0,40})\s*\(/i';
        PhpFlow::all('/\b(?:INSERT|REPLACE)\s|[\'"]user_login[\'"]\s*=>/i', $txt, $m, PREG_OFFSET_CAPTURE);
        foreach (array_slice($m[0], 0, 32) as [$t, $o]) {
            $from = max((int) strrpos(substr($code, 0, $o), ';'), (int) strrpos(substr($code, 0, $o), '{'), (int) strrpos(substr($code, 0, $o), '}'), $o - 4096);
            $head = substr($code, $from, $o - $from);
            $end  = strpos($code, ';', $o);
            if ($end === false) { continue; }
            $used = $run = $o;
            if ($t[0] === '\'' || $t[0] === '"') {
                $x = self::sqlaArgs($txt, $o + strlen($t))[0];
            } else {
                $x = self::sqlaLoginValue(self::flowText(substr($txt, $o, 6000)), $bound);
                if ($x === '') { continue; }
                if ($bound) {
                    // A placeholder takes its value when the statement is executed.
                    if (!PhpFlow::has('/\bexecute\s*\(/i', $code, $b, PREG_OFFSET_CAPTURE, $end)) { continue; }
                    $used = $run = $b[0][1];
                }
            }
            if (!preg_match($send, $head)) {
                if (!preg_match('/\$(\w+)\s*\.?=/', $head, $v)
                    || !PhpFlow::has('/\b(?:query|exec|prepare|execute)\s*\([^;]{0,200}\$' . $v[1] . '\b/i', $code, $b, PREG_OFFSET_CAPTURE, $end)) { continue; }
                $run = max($run, $b[0][1]);
            }
            $out[] = [$x, $used, $run];
        }
        return $out;
    }

    /** The expression a statement that starts here gives user_login, or ''. $bound: it was a placeholder. */
    private static function sqlaLoginValue(string $t, ?bool &$bound): string
    {
        $bound = false;
        if (preg_match('/\A(?:INSERT|REPLACE)\s[^;]{0,300}?\(([^()]{0,800}?user_login[^()]{0,800})\)\s*VALUES\s*\(/i', $t, $q)) {
            $idx = 0;
            foreach (explode(',', $q[1]) as $i => $col) { if (stripos($col, 'user_login') !== false) { $idx = $i; break; } }
        } elseif (preg_match('/\A(?:INSERT|REPLACE)\s[^;]{0,300}?users[`"\'\s.]{0,8}VALUES\s*\(/i', $t, $q)) {
            $idx = 1;       // no column list: ID comes first
        } elseif (preg_match('/\A(?:INSERT|REPLACE)\s[^;]{0,300}?\bSET\b[^;]{0,300}?user_login[`\s]{0,4}=\s*([^,;]{1,300})/i', $t, $q)) {
            return $q[1];
        } else {
            return '';
        }
        $at   = strlen($q[0]);
        $args = self::sqlaArgs($t, $at);
        $x    = $args[$idx] ?? '';
        $was  = implode(',', array_slice($args, 0, $idx));
        $tail = substr($t, $at, 4096);
        if (preg_match('/\A[\s\'"`]*\?/', $x)) {
            // The nth ? takes the nth value bound after the statement.
            $bound = true;
            $nth = substr_count($was, '?');
            if (preg_match('/bind_param\s*\(/i', $tail, $b, PREG_OFFSET_CAPTURE)) {
                return self::sqlaArgs($tail, $b[0][1] + strlen($b[0][0]))[$nth + 1] ?? '';
            }
            if (preg_match('/execute\s*\(\s*(?:\[|array\s*\()/i', $tail, $b, PREG_OFFSET_CAPTURE)) {
                return self::sqlaArgs($tail, $b[0][1] + strlen($b[0][0]))[$nth] ?? '';
            }
            return '';
        }
        if (preg_match('/\A[\s\'"`]*:(\w+)/', $x, $ph)) {
            $bound = true;
            return preg_match('/[\'"]:?' . $ph[1] . '[\'"]\s*(?:=>|,)\s*([^;]{1,300})/', $tail, $b) ? self::sqlaArgs($b[1], 0)[0] : '';
        }
        if (preg_match('/\A[\s\'"`]*%(?:(\d)\$)?s/', $x, $ph)) {
            $nth = isset($ph[1]) ? (int) $ph[1] - 1 : substr_count($q[0], '%s') + substr_count($was, '%s');
            return preg_match('/\)[^()\'"]{0,200}[\'"]\s*,/', $tail, $b, PREG_OFFSET_CAPTURE)
                 ? self::sqlaArgs($tail, $b[0][1] + strlen($b[0][0]))[$nth] ?? '' : '';
        }
        return $x;
    }

    /** Top-level arguments from $at to the bracket that closes the list. @return string[] */
    private static function sqlaArgs(string $t, int $at): array
    {
        $out = []; $depth = 0; $from = $at;
        $end = min(strlen($t), $at + 2048);
        for ($i = $at; $i < $end; $i++) {
            $i += strcspn($t, '()[],;', $i, $end - $i);
            if ($i >= $end) { break; }
            $c = $t[$i];
            if ($c === '(' || $c === '[') { $depth++; continue; }
            if ($c === ',' && $depth === 0) { $out[] = substr($t, $from, $i - $from); $from = $i + 1; continue; }
            if ($c === ',') { continue; }
            if ($c === ';' || $depth === 0) { break; }
            $depth--;
        }
        $out[] = (string) substr($t, $from, min($i, $end) - $from);
        return $out;
    }

    /**
     * Extensionless files are read for the learned exact match and nothing
     * else (SERV-45 R1.1): the December list holds payloads with no extension.
     */
    public static function exactOnlyName(string $path, int $size): bool
    {
        $p    = str_replace('\\', '/', $path);
        $base = basename($p);
        if ($size <= 0 || $size > self::KIT_CONFIG_MAX) return false;
        if (strpos($base, '.') !== false) return false;
        // Paths the full rules already read keep them.
        if (preg_match('#/wp-content/im[0-9a-f]{6,}/[^/.]+$#', $p)
            || preg_match('#/public_html/(?:[^/]+/)?[0-9a-f]{5}/[^/.]+$#', $p)) return false;
        return true;
    }

    /**
     * Does this PHP file sit in the kit's chain of random directories?
     *
     * Layout: <any>/<r1>/<r2>/<r3>/{php.ini, shell.php}, each rN seven random
     * [a-z0-9], with the kit's .htaccess at r2. Fires when the file's parent and
     * the one or two directories above it are all ^[a-z0-9]{7}$, one of them
     * mixes letters and digits (plugins/akismet is all letters), AND the kit's
     * php.ini or .htaccess is in one of those directories BELOW the first.
     *
     * Below the first, deliberately: the kit puts its php.ini at r3 and its
     * .htaccess at r2, never at r1. A kit php.ini planted in wp-content/plugins/
     * ("plugins" is itself seven letters) must not condemn every plugin under
     * it whose slug happens to be seven characters with a digit.
     *
     * Reads at most two directories' php.ini and .htaccess, each once per job.
     * Anything it cannot read counts as absent: a missed shell is preferred to
     * a deleted file on a guess.
     */
    public static function randomDirChain(string $path): bool
    {
        $parts = explode('/', str_replace('\\', '/', $path));
        array_pop($parts);
        $n = count($parts);
        for ($len = 2; $len <= 3; $len++) {
            if ($n - $len < 1) break;
            $run   = array_slice($parts, $n - $len);
            $mixed = false;
            foreach ($run as $d) {
                if (!preg_match('/^[a-z0-9]{7}$/', $d)) continue 2;
                if (preg_match('/[a-z]/', $d) && preg_match('/[0-9]/', $d)) $mixed = true;
            }
            if (!$mixed) continue;
            for ($i = 1; $i < $len; $i++) {
                if (self::dirHoldsKitConfig(implode('/', array_slice($parts, 0, $n - $len + $i + 1)))) {
                    return true;
                }
            }
        }
        return false;
    }

    /** Directories above the file, from well-known's parent down, read for kit config. */
    private const WELL_KNOWN_CONFIG_DIRS = 12;

    /**
     * PHP in a "well-known" directory (no dot) that also carries the kit's marks.
     *
     * The first version fired on the directory name alone, at high severity,
     * and Elementor 4.4.2 ships eleven PHP files in
     * modules/agents/components/discovery/well-known/: one scan with the
     * default policy_high_action=delete removed all eleven, with no quarantine
     * copy. A name anyone may choose is not evidence. So:
     *
     *  - never under wp-content/plugins, wp-content/themes, wp-content/mu-plugins,
     *    vendor or node_modules -- code someone installed, not a planted folder;
     *  - and only with the kit's context: its php.ini or .htaccess in a directory
     *    from well-known's parent down to the file; two random seven-character
     *    directories below well-known; acme-challenge or pki-validation followed
     *    by two or more single-character directories (the kit's a/b/c/d); or the
     *    file's exact hash already known.
     *
     * The real ".well-known" is a different name and never matches. A
     * "well-known" nested under it is judged like any other: by the context.
     */
    public static function fakeWellKnown(string $path, string $content): bool
    {
        // Almost no path names well-known: one strpos instead of an explode.
        if (strpos($path, 'well-known') === false || !self::isPhpName($path)) return false;
        $parts = explode('/', str_replace('\\', '/', $path));
        array_pop($parts);
        $w = null;
        foreach ($parts as $i => $d) { if ($d === 'well-known') $w = $i; }
        if ($w === null || $w < 1) return false;
        if (!preg_match('/<\?(?:php|=|\s)/i', $content)) return false;

        // Installed code: a plugin, theme or package that named a folder this.
        for ($i = 0; $i < $w; $i++) {
            $d = $parts[$i];
            if ($d === 'vendor' || $d === 'node_modules') return false;
            if ($d === 'wp-content' && isset($parts[$i + 1]) && $i + 1 < $w
                && in_array($parts[$i + 1], ['plugins', 'themes', 'mu-plugins'], true)) return false;
        }

        $n     = count($parts);
        $below = array_slice($parts, $w + 1);

        // acme-challenge/a/b/... -- the kit's single-character chain.
        foreach ($below as $k => $d) {
            if ($d !== 'acme-challenge' && $d !== 'pki-validation') continue;
            if (isset($below[$k + 1], $below[$k + 2])
                && strlen($below[$k + 1]) === 1 && strlen($below[$k + 2]) === 1) return true;
        }
        // Two consecutive random seven-character directories, one mixing
        // letters and digits.
        for ($k = 0; $k + 1 < count($below); $k++) {
            $a = $below[$k]; $b = $below[$k + 1];
            if (preg_match('/^[a-z0-9]{7}$/', $a) && preg_match('/^[a-z0-9]{7}$/', $b)
                && (self::mixedName($a) || self::mixedName($b))) return true;
        }
        // The kit's php.ini or .htaccess, from well-known's parent down to the
        // file's directory -- the nearest WELL_KNOWN_CONFIG_DIRS of them.
        $from = max($w - 1, $n - self::WELL_KNOWN_CONFIG_DIRS);
        for ($i = $n - 1; $i >= $from; $i--) {
            if (self::dirHoldsKitConfig(implode('/', array_slice($parts, 0, $i + 1)))) return true;
        }
        // A file already known, byte for byte.
        return LearnedSignatures::matchExact($content) !== null;
    }

    private static function mixedName(string $d): bool
    {
        return preg_match('/[a-z]/', $d) === 1 && preg_match('/[0-9]/', $d) === 1;
    }

    /**
     * This file was found to be kit config: its folder holds kit config for
     * the rest of the job. The high policy may delete it before the shell
     * beside it is read, and a check that only read the disk then missed the
     * shell (the walk order decides which comes first).
     */
    private static function noteKitDir(string $path): void
    {
        if (count(self::$kitDirs) >= self::KIT_DIR_CACHE_MAX) self::$kitDirs = [];
        self::$kitDirs[dirname(str_replace('\\', '/', $path))] = true;
    }

    /** Is the kit's php.ini or .htaccess in this directory? Cached per job. */
    private static function dirHoldsKitConfig(string $dir): bool
    {
        if (isset(self::$kitDirs[$dir])) return self::$kitDirs[$dir];
        if (count(self::$kitDirs) >= self::KIT_DIR_CACHE_MAX) self::$kitDirs = [];
        $found = false;
        foreach (['php.ini', '.htaccess'] as $name) {
            $f = $dir . '/' . $name;
            if (!@is_file($f)) continue;
            $size = @filesize($f);
            if ($size === false || $size <= 0 || $size > self::KIT_CONFIG_MAX) continue;
            $c = AccountRead::contents($f);
            if ($c === false) continue;
            if ($name === 'php.ini' ? self::kitPhpIni($c) !== null : self::kitHtaccess($c) !== null) {
                $found = true;
                break;
            }
        }
        return self::$kitDirs[$dir] = $found;
    }

    /** preg_match that does not read "gave up" as "no match". */
    private static function rx(string $re, string $s): bool
    {
        $r = @preg_match(PhpFlow::fast($re, $s), $s);
        if ($r === false) {
            throw new \RuntimeException('pattern ' . substr($re, 0, 40) . ' gave up (error ' . preg_last_error() . ')');
        }
        return $r === 1;
    }

    /** @var string[] what evaluate() could not run on the last file it was given */
    private static array $unchecked = [];

    /**
     * The rules that failed on the last file given to evaluate(), with why.
     * Not empty means no finding there is NOT a clean file (SERV-72): the scan
     * counts it in the job's reason.
     *
     * @return string[]
     */
    public static function unchecked(): array { return self::$unchecked; }

    /**
     * Control flow scrambled with goto. Two shapes: a file that opens with
     * `goto X; X: $`, and (SERV-73) a small script that downloads and writes a
     * file while jumping between at least four labels that read as random,
     * however it opens. Commercial code is sold scrambled the same way, so the
     * second shape stands aside for a file that checks a constant, declares a
     * class or hooks into WordPress. Mirrors goto_scrambled() in monitor.py.
     */
    private static function gotoScrambled(string $c): bool
    {
        if (self::rx('/\A\s*<\?php\s+goto\s+[A-Za-z0-9_]{4,8};\s*[A-Za-z0-9_]{4,8}:\s*\$/', $c)) { return true; }
        if (strlen($c) > self::KIT_CONFIG_MAX || !self::rx('/(?<![\w$])(?<!->|::)curl_exec\s*\(/i', $c) || !self::rx('/(?<![\w$])(?<!->|::)file_put_contents\s*\(/i', $c)
            || self::rx('/\bdefined\s*\(|\b(?:class|interface|trait|namespace)\s+\w|\badd_(?:action|filter)\s*\(/i', $c)) { return false; }
        PhpFlow::all('/\bgoto\s+([A-Za-z_]\w{3,11})\s*;/', $c, $g);
        PhpFlow::all('/(?<![\w$:>?])([A-Za-z_]\w{3,11})\s*:(?!:)/', $c, $l);
        $to = array_intersect_key(array_flip($g[1]), array_flip($l[1]));
        $odd = 0;
        foreach (array_keys($to) as $x) {
            // Two of lower case, upper case after the first letter, digits.
            $odd += (preg_match('/[a-z]/', (string) $x) + preg_match('/.[A-Z]/', (string) $x) + preg_match('/\d/', (string) $x)) >= 2 ? 1 : 0;
        }
        return count($to) >= 4 && $odd * 4 >= count($to) * 3;
    }

    // ── charmap_obfuscation: one chain, not three parts ─────────────────────
    //
    // A genuine theme setup wizard (Emphires 3.9) had a long serialized
    // literal, a str_replace(array(...)) and a variable function call, 1,000
    // lines apart and unrelated. The obfuscation applies the substitution to
    // the literal, directly or through the variable holding it, puts the
    // result in a variable, and calls that variable or hands it to a variable
    // function close by. charmap_bound() in monitor.py, step for step.
    private const CM_LIT  = '/\'[^\'\\\\\n]{2000,}\'|"[^"\\\\\n]{2000,}"/';
    private const CM_SUB  = '/(?<![\w$>:])(?:strtr\s*\(|str_replace\s*\(\s*(?:array|\[))/i';
    private const CM_SET  = '/\$(\w{1,40})\s*=\s*@?\s*$/D';
    private const CM_ARGS = 600;    // how far a substitution's arguments may reach
    private const CM_NEAR = 600;    // how far after it its result must be used

    private static function charmapBound(string $c): bool
    {
        if (!preg_match_all(self::CM_LIT, $c, $l, PREG_OFFSET_CAPTURE) || !preg_match_all(self::CM_SUB, $c, $s, PREG_OFFSET_CAPTURE)) { return false; }
        $lits = []; $hold = [];
        foreach (array_slice($l[0], 0, 16) as [$x, $at]) {
            $lits[] = [$at, $at + strlen($x)];
            if (preg_match(self::CM_SET, substr($c, max(0, $at - 60), min(60, $at)), $v)) { $hold[$v[1]] = true; }
        }
        foreach (array_slice($s[0], 0, 64) as [$x, $at]) {
            $b = $at + strlen($x);
            if (!preg_match(self::CM_SET, substr($c, max(0, $at - 60), min(60, $at)), $r)) { continue; }
            $end = null;
            foreach ($lits as [$lo, $hi]) {
                if ($lo >= $b && $lo < $b + self::CM_ARGS) { $e = strpos($c, ';', $hi); $end = $e === false ? strlen($c) : $e; break; }
            }
            if ($end === null) {
                $e = strpos(substr($c, $b, self::CM_ARGS), ';');
                if ($e === false) { continue; }
                $end = $b + $e;
                $args = substr($c, $b, $e);
                $on = false;
                foreach (array_slice(array_keys($hold), 0, 16) as $v) { if (preg_match('/\$' . $v . '\b/', $args)) { $on = true; break; } }
                if (!$on) { continue; }
            }
            $after = substr($c, $end, self::CM_NEAR);
            if (preg_match('/\$' . $r[1] . '\s*\(|\$\w+\s*\([^;]{0,200}\$' . $r[1] . '\b/', $after)) { return true; }
        }
        return false;
    }

    /** Does one rule fire on this file? */
    public static function matches(array $rule, string $path, string $content, ?string $lower = null): bool
    {
        // Path gates first: they are cheap and they reject the most.
        $norm = str_replace('\\', '/', $path);
        if (isset($rule['path'])     && !preg_match($rule['path'], $norm))    return false;
        if (isset($rule['not_path']) &&  preg_match($rule['not_path'], $norm)) return false;

        // 'pre': literals (case-insensitive) of which the rule's regexes need
        // at least one. A stripos is far cheaper than a /i alternation over
        // the whole file, and most files have none of them (SERV-46 finding
        // 4: the engine was +21-24% over v4.39.2). Never changes a verdict:
        // a rule's 'pre' must be implied by its regexes.
        if (isset($rule['pre'])) {
            // One lowercased copy per file (evaluate() passes it): stripos
            // would make a fresh copy of the whole file for every literal.
            $lower = $lower ?? strtolower($content);
            $seen = false;
            foreach ($rule['pre'] as $lit) {
                if (strpos($lower, $lit) !== false) { $seen = true; break; }
            }
            if (!$seen) return false;
        }

        foreach ($rule['all'] ?? [] as $re) {
            if (!self::rx($re, $content)) return false;
        }

        if (!empty($rule['any'])) {
            $need = (int)($rule['min_hits'] ?? 1);
            $got  = 0;
            foreach ($rule['any'] as $re) {
                if (self::rx($re, $content)) $got++;
                if ($got >= $need) break;
            }
            if ($got < $need) return false;
        }

        foreach ($rule['none'] ?? [] as $re) {
            // A `none` entry may be a path regex (it starts with #) or a
            // content regex. Both brake the same rule for different reasons:
            // "this file is allowed to do that" vs "this code checks a
            // capability first".
            $subject = (strpos($re, '#') === 0) ? $norm : $content;
            if (self::rx($re, $subject)) return false;
        }

        // A data-flow condition, run last because it is the dearest. An
        // unknown flow name is a rule-authoring bug: refuse to fire rather
        // than quarantine on a check that never ran.
        if (isset($rule['flow'])) {
            if ($rule['flow'] === 'stored_payload_to_file') {
                if (!self::storedPayloadToFile($content)) return false;
            } elseif ($rule['flow'] === 'stored_data_target') {
                if (!self::storedPayloadToFile($content, true)) return false;
            } elseif ($rule['flow'] === 'goto_scrambled') {
                if (!self::gotoScrambled($content)) return false;
            } elseif ($rule['flow'] === 'eval_hidden') {
                if (!self::evalHidden($content)) return false;
            } elseif ($rule['flow'] === 'unconsumed_login_token') {
                if (!self::unconsumedLoginToken($content)) return false;
            } elseif ($rule['flow'] === 'charmap_bound') {
                if (!self::charmapBound($content)) return false;
            } elseif ($rule['flow'] === 'key_gated_upload') {
                if (!self::keyGatedUpload($content)) return false;
            } elseif ($rule['flow'] === 'chain_run') {
                if (!self::chainRun($content)) return false;
            } elseif ($rule['flow'] === 'code_loader') {
                if (!self::codeLoader($content)) return false;
            } else {
                return false;
            }
        }

        // A rule with no conditions at all would fire on everything. That is
        // a rule-authoring bug, not a detection; refuse it rather than delete
        // a customer's entire site.
        if (empty($rule['all']) && empty($rule['any'])
            && !isset($rule['path']) && !isset($rule['not_path'])) {
            return false;
        }

        return true;
    }

    // ── Data flow for self_healing_dropper ──────────────────────────────────
    //
    // Kept in step with stored_payload_to_file() in backend/daemon/monitor.py:
    // same regexes, same order of work, same caps. Python's `$`/`\Z` are
    // written `$`/`\z` here; nothing else differs.
    // tests/test_self_healing_dropper.php runs both on the same inputs and
    // fails on any disagreement.

    /** A PHP name. High bytes count: `$données` is a valid variable. */
    private const FLOW_N = '[A-Za-z_\x80-\xff][\w\x80-\xff]*';

    /**
     * Reading a value WordPress keeps in the database: the option, transient,
     * meta and theme-mod stores, or $wpdb reading the options/meta tables.
     * `\b` so a plugin's own nfw_get_option() is not WordPress's.
     */
    private const FLOW_SRC = '/\b(?:get_option|get_site_option|get_network_option|get_transient'
                           . '|get_site_transient|get_post_meta|get_theme_mod)\s*\('
                           . '|\$wpdb\s*->\s*get_(?:var|row|col|results)\s*\([^;]{0,512}?'
                           . '(?:options|postmeta|option_value|meta_value)/i';

    /** Turning a stored blob back into code. */
    private const FLOW_DECODE = '/\b(?:base64_decode|gzinflate|gzuncompress|openssl_decrypt)\s*\(/i';

    /** A string literal that starts PHP source. */
    private const FLOW_PHP_SRC = '/[\'"]<\?php/i';

    /** A string literal naming a PHP file. Only ever checked on the write's target. */
    private const FLOW_PHP_PATH = '/\.php[\'"]/i';

    /** A write target that is plainly data, not code -- as long as nothing in the file runs it (FLOW_RUN_*). */
    private const FLOW_NONEXEC = '/\.(?:json|txt|log|css|js|map|xml|csv|dat|ini|md|svg|png|jpe?g|gif|webp|ico|zip|gz|sql|html?)[\'"]\s*$/i';

    /**
     * What runs a data file: include executes it whatever the extension says,
     * eval runs what was read from it, and a rename or copy gives it a name
     * the web server executes. Searched with string contents blanked, so the
     * word "include" in a message is not an include.
     */
    private const FLOW_RUN_INC = '/(?<!->)(?<!::)(?<!function )(?<![\w$\x80-\xff])'
        . '(?:(?:include|require)(?:_once)?(?![\w\x80-\xff])|load_template(?=\s*\())/i';
    private const FLOW_RUN_MOVE = '/(?:(?<!->)(?<!::)(?<![\w$\x80-\xff])(?:rename|copy|link|symlink)'
        . '|->\s*(?:move|copy|rename))\s*\(/i';
    private const FLOW_RUN_EVAL = '/(?<!->)(?<!::)(?<![\w$\x80-\xff])(?:ev[a]l|assert|create_function)\s*\(/i';
    private const FLOW_NAME_END = '/([^\'"]*?([\w.\-]+))[\'"]\s*\z/';

    /** An expression ending in one literal file name: the file it names is known. */
    private const FLOW_FIXED = '/[\/\'"][\w\-][\w.\-]*\.\w+[\'"][\s)]*\z/';

    /** The must-use plugin directory: loaded on every request, cannot be switched off. */
    private const FLOW_MU = '/WPMU_PLUGIN_DIR|mu-plugins/i';

    /**
     * String literals, heredocs, comments and inline HTML. Strings keep their
     * text but lose the characters that delimit code (`;{}()[],`), so a
     * header like "<?php if (!defined('ABSPATH')) exit; " no longer ends the
     * statement early. Comments and HTML are blanked. Lengths are kept, so
     * offsets stay valid. Every run is capped at 65,535 bytes; the escape loop
     * `(?:\\[\s\S][^'\\]{0,65535})*` cannot backtrack catastrophically, since
     * each iteration must start with a backslash the inner class excludes.
     */
    private const FLOW_MASK = '/<<<[ \t]*([\'"]?)([A-Za-z_\x80-\xff][\w\x80-\xff]*)\1\r?\n[\s\S]{0,65535}?\n[ \t]*\2(?![\w\x80-\xff])'
                            . '|\'[^\'\\\\]{0,65535}(?:\\\\[\s\S][^\'\\\\]{0,65535})*\''
                            . '|"[^"\\\\]{0,65535}(?:\\\\[\s\S][^"\\\\]{0,65535})*"'
                            . '|\/\*[\s\S]{0,65535}?\*\/'
                            . '|(?:\/\/|#(?!\[))[^\n]{0,65535}'
                            . '|\?>[\s\S]{0,65535}?(?:<\?php|<\?=|\z)/';

    /**
     * Serialisers. A stored value passed through one is written as inert
     * data: Sucuri keeps its settings as "<?php exit(0); ?>" . json_encode(...)
     * and NinjaFirewall exports json_encode($nfw_options). Their arguments
     * are blanked before any flow is traced -- except in written data that
     * also runs code (FLOW_EXEC), where `"<?php eval (" . var_export($v, true)`
     * is a way of embedding the stored value, not of making it inert.
     */
    private const FLOW_SERIAL = '/\b(?:json_encode|wp_json_encode|var_export|serialize|maybe_serialize)\s*\(/i';

    /** Calls that return a number or a hash: their arguments are blanked. */
    private const FLOW_NUMERIC = '/\b(?:intval|absint|floatval|boolval|count|strlen|crc32|md5|sha1|hash|hash_hmac|wp_hash)\s*\(/i';

    /**
     * Code that runs what it is given. Searched in an approximation of the
     * GENERATED code (flowExec), because the written data is about to be
     * executed and a serialiser in it embeds the stored value rather than
     * making it inert.
     */
    private const FLOW_EXEC = '/\b(?:eval|assert|create_function|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec'
        . '|call_user_func(?:_array)?|forward_static_call(?:_array)?|array_map|array_filter|array_walk'
        . '|usort|uasort|uksort|preg_replace_callback|register_shutdown_function|register_tick_function'
        . '|iterator_apply)\s*\('
        . '|\b(?:include|require)(?:_once)?\b'
        . '|\bnew\s+Reflection(?:Function|Method)\b'
        . '|\$[A-Za-z_\x80-\xff][\w\x80-\xff]*\s*\('
        . '|`/i';
    private const FLOW_ESC      = '/\\\\(?:x([0-9A-Fa-f]{1,2})|u\{([0-9A-Fa-f]{1,6})\}|([0-7]{1,3})|([$\\\\\'"])|[nrtvef])/';
    private const FLOW_JOIN     = '/[\'"]\s*\.\s*[\'"]/';
    private const FLOW_CCOMMENT = '/\/\*[\s\S]{0,4096}?\*\//';

    /**
     * The one quoted splice that is data: a whole expression that is exactly
     * a define('NAME', '<variable>'); line. Exempt only where the write's
     * target is wp-config.php (Really Simple Security's key); anywhere else
     * it is payload. Known limit: a stored value holding a quote breaks out
     * of the literal, and that is statically identical to Really Simple
     * Security's code.
     */
    private const FLOW_DEFINE_LINE = '/\A\s*(["\'])\s*define\s*\(\s*\\\\?["\'][A-Za-z_][A-Za-z0-9_]*\\\\?["\']\s*,\s*\\\\?["\']\1'
        . '\s*\.\s*\$[A-Za-z_\x80-\xff][\w\x80-\xff]*\s*\.\s*'
        . '(["\'])\\\\?["\']\s*\)\s*;(?:\s|\\\\[nrt])*\2\s*\z/';
    private const FLOW_CFG_PATH = '/wp-config\.php[\'"]/i';

    /**
     * A template shipped in the plugin's own directory, read whole: Hyper
     * Cache reads dirname(__FILE__) . '/advanced-cache.php' and str_replace()s
     * its settings into it. Not __FILE__ itself (r05), not ABSPATH (r06).
     */
    private const FLOW_OWN_TPL = '/\A\s*file_get_contents\s*\(\s*(?:__DIR__|dirname\s*\(\s*__FILE__\s*\)|plugin_dir_path\s*\(\s*__FILE__\s*\))'
        . '\s*\.\s*[\'"](?![^\'"]*\.\.)[^\'"]{1,200}[\'"]\s*\)\s*\z/i';   // no '..' out of the plugin

    /**
     * Filling that template: str_replace(A, B, $same) -- the variable's only
     * other assignments. Anything else assigned to it (.=, a plain read) ends
     * the exemption, and the write must be exactly that variable.
     */
    private const FLOW_TPL_FILL = '/\A\s*str_i?replace\s*\(\s*(?:\'[^\'\\\\]*\'|"[^"\\\\$]*")\s*,'
        . '[\s\S]*,\s*\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\)\s*\z/';

    /**
     * ... and written whole to the advanced-cache.php drop-in with
     * file_put_contents(): what Hyper Cache writes, nothing else. The search
     * argument must be one literal string: an array, or array_keys() of a
     * stored map, is not a settings fill.
     */
    private const FLOW_ADV_CACHE = '/[\'"]\/?advanced-cache\.php[\'"]\s*\z/';

    /**
     * A file read back from a path that is then written: file_get_contents($p).
     * What it returns is that file's content, not the stored value that named
     * it (WP Time Capsule rewriting a staging index.php in place).
     */
    private const FLOW_READBACK   = '/\A\s*@?\s*file_get_contents\s*\(\s*\$(this->)?([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\)\s*\z/';
    private const FLOW_TARGET_VAR = '/\A\s*\$(this->)?([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\z/';
    private const FLOW_ONLY_VAR = '/\A\s*\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*\z/';

    /**
     * A scalar cast and its operand: `(int) get_site_option(...)`,
     * `(bool) $this->x`. A number cannot carry a payload. Really Simple
     * Security embeds `(int) get_site_option('rsssl_header_detection_nonce')`
     * in the PHP file it generates.
     */
    private const FLOW_CAST = '/\(\s*(?:int|integer|bool|boolean|float|double)\s*\)\s*'
                            . '(?:([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s{0,16}\(|\$(?:this->)?[A-Za-z_\x80-\xff][\w\x80-\xff]*(?![\w\x80-\xff])'
                            . '(?:\s{0,16}->\s{0,16}[A-Za-z_\x80-\xff][\w\x80-\xff]*)?)/i';


    /** A function or method declaration, named or not. */
    private const FLOW_FN = '/\bfunction\b\s*&?\s*([A-Za-z_\x80-\xff][\w\x80-\xff]*)?\s*\(/i';

    /**
     * `$name = rhs;`, `$name .= rhs;`, `$name['k'] = rhs;`, `$this->name = rhs;`
     * and `Cls::$name = rhs;`. Not ==, ===, =>. The rhs stops at the first `;`
     * and is capped at 2,048 bytes.
     */
    private const FLOW_ASSIGN = '/(\$this->|\$)([A-Za-z_\x80-\xff][\w\x80-\xff]*)(?:\[[^\[\];\n]{0,128}\]){0,3}\s*\.?=(?![=>])([^;]{0,2048})/';

    /** `list($a, $b) = rhs;` and `[$a, $b] = rhs;` */
    private const FLOW_LIST = '/(?:\blist\s*\(|(?<![\w\x80-\xff$\])>])\[)([^\[\]()=;]{0,512})[\])]\s*=(?![=>])([^;]{0,2048})/i';

    /** `foreach (expr as $k => $v)`: both $k and $v come from expr. */
    private const FLOW_FOREACH = '/\bforeach\s*\(([^;]{0,2048}?)\bas\s+(?:&?\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s*=>\s*)?&?\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)/i';

    private const FLOW_RETURN = '/\breturn\b([^;]{0,2048})/i';
    private const FLOW_GLOBAL = '/\bglobal\s+([^;]{0,512});/i';
    private const FLOW_USE    = '/\G\s*use\s*\(([^)]{0,512})\)/i';
    private const FLOW_SINK   = '/\b(?:file_put_contents|fwrite|fputs)\s*\(/i';

    /**
     * A variable read: `$x`, `$this->x`, `Cls::$x`. Not a call (`$f(`) and not
     * an object whose method or property is used (`$crypt->decrypt(...)`):
     * WPvivid builds a cipher from a stored key and decrypts a POSTed upload
     * with it, and the upload is not the stored value.
     */
    private const FLOW_VAR = '/(\$this->|\$)([A-Za-z_\x80-\xff][\w\x80-\xff]*)(?![\w\x80-\xff])(?!\s{0,16}(?:\(|->))/';

    private const FLOW_PLAIN_VAR   = '/\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)/';
    private const FLOW_CALL        = '/(?<![$\w\x80-\xff])([A-Za-z_\x80-\xff][\w\x80-\xff]*)\s{0,16}\(/';
    private const FLOW_DECL_BEFORE = '/\bfunction\s*&?\s*$/i';

    /** Propagation passes over the assignment list. */
    private const FLOW_MAX_PASSES = 8;

    /** Data-file names checked per file; past that a file that runs or renames anything is not excused. */
    private const FLOW_RUN_MAX = 32;

    /** Longest argument list read for a call or a write. */
    private const FLOW_ARGS_MAX = 2048;

    /** Whitespace as Python's bytes.strip() sees it. */
    private const FLOW_WS = " \t\n\r\x0B\x0C";

    /**
     * Is a value read from the database written to a file, decoded or as PHP?
     *
     * The locale-cache executors did exactly this: get_option() -> base64 /
     * openssl_decrypt -> file_put_contents() into mu-plugins. Ordinary plugins
     * do each of those things, but separately; what separates them is whether
     * the stored value is what reaches the write.
     *
     * Fires when a file_put_contents()/fwrite()/fputs() call's DATA argument
     * carries a stored value and either that value was decoded on the way, or
     * it is PHP source ('<?php' in the data), or the TARGET is a .php file;
     * or when decoded data is written into mu-plugins at all. Does not fire
     * when the target is a literal .json/.txt/... name -- unless the same
     * file then runs it: the name reaches an include, an eval or a rename to
     * a code name, directly or through a variable, or the writing function
     * includes a path that cannot be read from the code. A data file run by
     * a different PHP file is not seen.
     *
     * "Carries" is traced through variables per function scope (`global`
     * honoured), object properties ($this->x, Cls::$x, file-wide), list(),
     * foreach, return values, call-site arguments into parameters and closure
     * use(). Strings and comments are masked first, so a ';' inside either
     * does not cut a statement short.
     *
     * Not followed: helpers defined in another file, decoders outside the
     * list (hex2bin, str_rot13, custom XOR) into a non-.php name, and values
     * passed through a serialiser (json_encode, var_export, serialize).
     * A regex error means "does not fire", never an exception.
     */
    public static function storedPayloadToFile(string $content, bool $reviewDataTargets = false): bool
    {
        if ($reviewDataTargets && !self::withinReviewBudget($content)) return false;
        if (strlen($content) > self::FLOW_BYTES) self::flowOver('larger than ' . self::FLOW_BYTES . ' bytes');
        if (substr_count($content, '<<<') > self::FLOW_HEREDOCS) self::flowOver('too many heredocs');
        $code = self::flowMask($content);
        if ($code === null) return false;
        $codeN = self::flowNeutralize($code);
        $code = self::flowBlankArgs($codeN, self::FLOW_SERIAL);
        $n = strlen($code);
        if (substr_count($code, '{') > self::FLOW_BRACES) self::flowOver('too many blocks');

        // Function bodies: pair the braces.
        $pair = []; $stack = [];
        for ($i = strcspn($code, '{}'); $i < $n; $i += 1 + strcspn($code, '{}', $i + 1)) {
            if ($code[$i] === '{') { $stack[] = $i; }
            elseif ($stack) { $pair[array_pop($stack)] = $i; }
        }
        $opens = array_keys($pair);
        sort($opens);

        $fns = [];
        foreach (self::flowEach(self::FLOW_FN, $code) as $m) {
            $po = $m[0][1] + strlen($m[0][0]) - 1;
            $pc = self::flowClose($code, $po, 1024);
            if ($pc < 0) continue;
            $bi = self::flowBisectLeft($opens, $pc);
            if ($bi >= count($opens)) continue;
            $bo = $opens[$bi];
            if (strpos(substr($code, $pc, $bo - $pc), ';') !== false) continue; // abstract: no body
            $params = [];
            foreach (self::flowSplit(substr($code, $po + 1, $pc - $po - 1)) as $piece) {
                $params[] = preg_match(self::FLOW_PLAIN_VAR, $piece, $v) ? $v[1] : null;
            }
            $uses = [];
            if (PhpFlow::has(self::FLOW_USE, $code, $u, PREG_OFFSET_CAPTURE, $pc + 1)
                && $u[0][1] + strlen($u[0][0]) <= $bo) {
                preg_match_all(self::FLOW_PLAIN_VAR, $u[1][0], $uv);
                $uses = $uv[1];
            }
            $name = (isset($m[1]) && $m[1][1] >= 0) ? $m[1][0] : '';
            $fns[] = [$bo, $pair[$bo], $name, $params, $m[0][1], $uses];
            if (count($fns) > self::FLOW_RECS) self::flowOver('too many functions');
        }
        usort($fns, fn($a, $b) => [$a[0], $a[4]] <=> [$b[0], $b[4]]);
        $starts = array_column($fns, 0);

        // Innermost body containing $pos: walk back from the last body that
        // starts before it. Nesting is shallow; capped at 64 steps.
        $scopeOf = function (int $pos) use ($fns, $starts): int {
            $i = self::flowBisectRight($starts, $pos) - 1;
            for ($steps = 0; $i >= 0 && $steps < 64; $i--, $steps++) {
                if ($fns[$i][0] < $pos && $pos < $fns[$i][1]) return $i;
            }
            return -1;
        };

        $globalsIn = [];
        foreach (self::flowEach(self::FLOW_GLOBAL, $code) as $m) {
            $s = $scopeOf($m[0][1]);
            preg_match_all(self::FLOW_PLAIN_VAR, $m[1][0], $gv);
            foreach ($gv[1] as $g) $globalsIn[$s][$g] = true;
        }
        $key = function (int $scope, string $name, bool $prop) use ($globalsIn): string {
            if ($prop) return 'P:' . $name;
            if ($scope !== -1 && isset($globalsIn[$scope][$name])) $scope = -1;
            return 's' . $scope . ':' . $name;
        };
        $refs = function (string $text, int $at) use ($scopeOf, $key): array {
            $s = $scopeOf($at);
            $out = [];
            preg_match_all(self::FLOW_VAR, $text, $vm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
            foreach ($vm as $v) {
                if ($v[2][0] === 'this') continue;
                $prop = $v[1][0] === '$this->'
                     || ($v[0][1] >= 2 && substr($text, $v[0][1] - 2, 2) === '::');
                $out[$key($s, $v[2][0], $prop)] = true;
            }
            preg_match_all(self::FLOW_CALL, $text, $cm);
            foreach ($cm[1] as $c) $out['R:' . $c] = true;
            return $out;
        };
        $nRec = 0; $nRef = 0; $work = 0;
        $rec = function (string $lhs, string $text, int $at, ?string $name = null) use ($refs, $content, $key, $scopeOf, &$nRec, &$nRef): array {
            $rf = $refs($text, $at);
            // One assignment can stand for very many: 150 names in a list(),
            // or a call to a name that 1,000 functions share. Counted here,
            // where each one is made, so no source shape gets round it.
            $nRef += count($rf);
            if (++$nRec > self::FLOW_RECS || $nRef > self::FLOW_REFS) self::flowOver('too many assignments');
            $raw = (string) substr($content, $at, strlen($text));
            $fill = $name !== null && preg_match(self::FLOW_TPL_FILL, $raw, $fm) === 1 && $fm[1] === $name;
            $rbk = preg_match(self::FLOW_READBACK, $raw, $rm) === 1 ? $key($scopeOf($at), $rm[2], $rm[1] !== '') : null;
            return [$lhs, $rf,
                    preg_match(self::FLOW_SRC, $text) === 1,
                    preg_match(self::FLOW_DECODE, $text) === 1,
                    preg_match(self::FLOW_PHP_SRC, $text) === 1,
                    preg_match(self::FLOW_PHP_PATH, $text) === 1,
                    preg_match(self::FLOW_CFG_PATH, $text) === 1,
                    preg_match(self::FLOW_OWN_TPL, $raw) === 1,
                    preg_match(self::FLOW_DEFINE_LINE, $raw) === 1,
                    $fill, $rbk, $raw];
        };

        $recs = [];
        foreach (self::flowEach(self::FLOW_ASSIGN, $code) as $m) {
            $prop = $m[1][0] === '$this->'
                 || ($m[0][1] >= 2 && substr($code, $m[0][1] - 2, 2) === '::');
            $recs[] = $rec($key($scopeOf($m[0][1]), $m[2][0], $prop), $m[3][0], $m[3][1], $prop ? null : $m[2][0]);
        }
        foreach (self::flowEach(self::FLOW_LIST, $code) as $m) {
            $s = $scopeOf($m[0][1]);
            preg_match_all(self::FLOW_PLAIN_VAR, $m[1][0], $lv);
            foreach ($lv[1] as $v) $recs[] = $rec($key($s, $v, false), $m[2][0], $m[2][1]);
        }
        foreach (self::flowEach(self::FLOW_FOREACH, $code) as $m) {
            $s = $scopeOf($m[0][1]);
            foreach ([2, 3] as $g) {
                if (isset($m[$g]) && $m[$g][1] >= 0 && $m[$g][0] !== '') {
                    $recs[] = $rec($key($s, $m[$g][0], false), $m[1][0], $m[1][1]);
                }
            }
        }
        foreach (self::flowEach(self::FLOW_RETURN, $code) as $m) {
            $s = $scopeOf($m[0][1]);
            if ($s !== -1 && $fns[$s][2] !== '') $recs[] = $rec('R:' . $fns[$s][2], $m[1][0], $m[1][1]);
        }
        $byName = [];
        foreach ($fns as $i => $f) {
            if ($f[2] !== '') $byName[$f[2]][] = $i;
            foreach ($f[5] as $v) {         // closure use($v): the outer variable flows in
                $recs[] = $rec($key($i, $v, false), '$' . $v, $f[4]);
            }
        }
        foreach (self::flowEach(self::FLOW_CALL, $code) as $m) {
            $targets = $byName[$m[1][0]] ?? null;
            $st = $m[0][1];
            $lo = max(0, $st - 24);
            if (!$targets || preg_match(self::FLOW_DECL_BEFORE, substr($code, $lo, $st - $lo))) continue;
            $o = $st + strlen($m[0][0]) - 1;
            $c = self::flowClose($code, $o, self::FLOW_ARGS_MAX);
            if ($c < 0) continue;
            $args = self::flowSplit(substr($code, $o + 1, $c - $o - 1));
            $offs = []; $at = $o + 1;
            foreach ($args as $a) { $offs[] = $at; $at += strlen($a) + 1; }
            foreach ($targets as $fi) {
                foreach ($fns[$fi][3] as $pi => $pname) {
                    if ($pname !== null && $pi < count($args) && trim($args[$pi], self::FLOW_WS) !== '') {
                        $recs[] = $rec('s' . $fi . ':' . $pname, $args[$pi], $offs[$pi]);
                    }
                }
            }
        }

        // $taintedCfg: as $tainted, except that a define('NAME', '$v'); line
        // carries nothing. Used only where the target is wp-config.php.
        $phpSrc = []; $phpPath = []; $cfgPath = []; $tpl = []; $readbacks = [];
        foreach ($recs as $r) {
            if ($r[4]) $phpSrc[$r[0]]  = true;
            if ($r[5]) $phpPath[$r[0]] = true;
            if ($r[6]) $cfgPath[$r[0]] = true;
            if ($r[7]) $tpl[$r[0]]     = true;
            if ($r[10] !== null) $readbacks[$r[10]] = true;
        }
        // $tpl: every assignment is the own-template read or a fill of itself.
        foreach ($recs as $r) { if (!$r[7] && !$r[9]) unset($tpl[$r[0]]); }
        for ($pass = 0; $pass < self::FLOW_MAX_PASSES; $pass++) {
            $changed = false;
            foreach ($recs as [$lhs, $rf]) {
                if (!isset($phpPath[$lhs]) && array_intersect_key($rf, $phpPath)) {
                    $phpPath[$lhs] = true; $changed = true;
                }
                if (!isset($cfgPath[$lhs]) && array_intersect_key($rf, $cfgPath)) {
                    $cfgPath[$lhs] = true; $changed = true;
                }
            }
            if (!$changed) break;
        }

        // [tainted, decoded, taintedCfg]. taintedCfg is tainted except that a
        // define('NAME', '$v'); line carries nothing (used only where the
        // target is wp-config.php). $readbackOf: the target variable of an
        // in-place rewrite; file_get_contents() of it carries none of its
        // path's taint.
        $propagate = function (?string $readbackOf) use ($recs, &$work): array {
            if (($work += count($recs)) > self::FLOW_WORK) self::flowOver('too many rewritten files');
            $t = []; $d = []; $tc = []; $rs = [];
            foreach ($recs as $r) {
                if ($readbackOf !== null && $r[10] === $readbackOf) continue;
                $rs[] = $r;
                if ($r[2]) $t[$r[0]] = true;
                if ($r[2] && !$r[8]) $tc[$r[0]] = true;
            }
            for ($pass = 0; $pass < self::FLOW_MAX_PASSES; $pass++) {
                $changed = false;
                foreach ($rs as [$lhs, $rf, $src, $dec, , , , , $dline]) {
                    if (!$dline && !isset($tc[$lhs]) && ($src || array_intersect_key($rf, $tc))) {
                        $tc[$lhs] = true; $changed = true;
                    }
                    if (!($src || array_intersect_key($rf, $t))) continue;
                    if (!isset($t[$lhs])) { $t[$lhs] = true; $changed = true; }
                    if (($dec || array_intersect_key($rf, $d)) && !isset($d[$lhs])) {
                        $d[$lhs] = true; $changed = true;
                    }
                }
                if (!$changed) break;
            }
            return [$t, $d, $tc];
        };
        $base = $propagate(null);

        // An in-place rewrite only if the path variable is assigned once (i06:
        // reassigned to a mu-plugin path, it is a copy) and nothing assigned
        // along the read content's flow decodes (i02: decoded in a separate
        // statement and written back).
        $inPlace = function (string $tk) use ($recs, &$work): bool {
            if (($work += count($recs)) > self::FLOW_WORK) self::flowOver('too many rewritten files');
            $n = 0; $content = [];
            foreach ($recs as $r) {
                if ($r[0] === $tk) $n++;
                if ($r[10] === $tk) $content[$r[0]] = true;
            }
            if ($n > 1) return false;
            for ($pass = 0; $pass < self::FLOW_MAX_PASSES; $pass++) {
                $more = false;
                foreach ($recs as $r) {
                    if (!isset($content[$r[0]]) && array_intersect_key($r[1], $content)) { $content[$r[0]] = true; $more = true; }
                }
                if (!$more) break;
            }
            foreach ($recs as $r) { if ($r[3] && isset($content[$r[0]])) return false; }
            return true;
        };

        // [is include, raw, refs, scope] of everything in the file that runs or renames a file.
        $operands = function () use ($content, $code, $codeN, $refs, $scopeOf): array {
            $bare = (string) preg_replace_callback(self::FLOW_MASK, function (array $m): string {
                return (string) preg_replace('/[^\n]/', ' ', $m[0]);
            }, $content);
            $ops = [];
            preg_match_all(self::FLOW_RUN_INC, $bare, $im, PREG_OFFSET_CAPTURE);
            foreach ($im[0] ?? [] as [$t, $off]) {
                $b = $off + strlen($t);
                $len = self::flowOperandEnd($bare, $b) - $b;
                $ops[] = [true, (string) substr($content, $b, $len), $refs((string) substr($codeN, $b, $len), $b), $scopeOf($off)];
            }
            foreach ([[self::FLOW_RUN_MOVE, true], [self::FLOW_RUN_EVAL, false]] as [$rx, $move]) {
                preg_match_all($rx, $bare, $im, PREG_OFFSET_CAPTURE);
                foreach ($im[0] ?? [] as [$t, $off]) {
                    $b = $off + strlen($t);
                    $e = self::flowClose($code, $b - 1, self::FLOW_ARGS_MAX);
                    if ($e < 0) continue;
                    $len = $e - $b;
                    if ($move) {
                        $a = self::flowSplit((string) substr($code, $b, $len));
                        if (count($a) < 2 || preg_match(self::FLOW_NONEXEC, rtrim($a[1], self::FLOW_WS))) continue;   // still a data file
                        $len = strlen($a[0]);
                    }
                    $ops[] = [false, (string) substr($content, $b, $len), $refs((string) substr($codeN, $b, $len), $b), $scopeOf($off)];
                }
            }
            return $ops;
        };
        // Could this include be of any file at all?
        $dynamic = function (string $raw, int $scope) use ($recs, $key): bool {
            if (preg_match(self::FLOW_FIXED, self::flowText($raw))) return false;
            if (!preg_match(self::FLOW_ONLY_VAR, trim($raw, self::FLOW_WS . '()'), $v)) return true;
            $k = $key($scope, $v[1], false);
            $seen = false;
            foreach ($recs as $r) {
                if ($r[0] !== $k) continue;
                $seen = true;
                if (!preg_match(self::FLOW_FIXED, self::flowText($r[11]))) return true;
            }
            return !$seen;
        };
        // Is the literally named data file written at $at run by this file?
        $ops = null; $ran = []; $texts = [];
        $runs = function (string $target, int $at) use (&$ops, &$ran, &$texts, $operands, $dynamic, $recs, $scopeOf): bool {
            $rx = self::flowNameRx($target);
            if ($rx === null) return true;
            $s = $scopeOf($at);
            if (isset($ran["$s $rx"])) return $ran["$s $rx"];
            if (count($ran) >= self::FLOW_RUN_MAX) return $ops !== [];
            if ($ops === null) {
                $ops = $operands();
                foreach ($recs as $r) $texts[] = [$r[0], self::flowText($r[11])];
            }
            $w = [];
            foreach ($texts as [$k, $t]) { if (preg_match($rx, $t)) $w[$k] = true; }
            for ($pass = 0; $pass < self::FLOW_MAX_PASSES; $pass++) {
                // A whole pass at a time, as Python does it.
                $more = [];
                foreach ($recs as $r) { if (!isset($w[$r[0]]) && array_intersect_key($r[1], $w)) $more[$r[0]] = true; }
                if (!$more) break;
                $w += $more;
            }
            $hit = false;
            foreach ($ops as [$inc, $raw, $rf, $sc]) {
                if (array_intersect_key($rf, $w) || preg_match($rx, self::flowText($raw))
                    || ($inc && $sc === $s && $dynamic($raw, $sc))) { $hit = true; break; }
            }
            return $ran["$s $rx"] = $hit;
        };

        foreach (self::flowEach(self::FLOW_SINK, $code) as $m) {
            [$txt, $off] = $m[0];
            $o = $off + strlen($txt) - 1;
            $c = self::flowClose($code, $o, self::FLOW_ARGS_MAX);
            if ($c < 0) continue;
            $args = self::flowSplit(substr($code, $o + 1, $c - $o - 1));
            if (count($args) < 2) continue;
            [$target, $body] = [$args[0], $args[1]];
            // A literal .json/.txt/... name: not code, unless this file runs it.
            $inert = preg_match(self::FLOW_NONEXEC, rtrim($target, self::FLOW_WS)) === 1;
            if ($inert !== $reviewDataTargets) continue;
            $tRaw = (string) substr($content, $o + 1, strlen($target));
            $b0 = $o + 2 + strlen($target);
            $raw = (string) substr($content, $b0, strlen($body));
            if (self::flowExec($raw)) {
                $body = (string) substr($codeN, $b0, strlen($body));   // serialisers embed, not neutralise
            }
            $dv = $refs($body, $o + 1);
            $tv = $refs($target, $o + 1);
            $tk = preg_match(self::FLOW_TARGET_VAR, $target, $tm) === 1
                ? $key($scopeOf($o), $tm[2], $tm[1] !== '') : null;
            [$tainted, $decoded, $taintedCfg] = ($tk !== null && isset($readbacks[$tk]) && $inPlace($tk))
                ? $propagate($tk)       // rewriting the file it read
                : $base;
            $dec = preg_match(self::FLOW_DECODE, $body) === 1 || (bool)array_intersect_key($dv, $decoded);
            if ($dec && preg_match(self::FLOW_MU, $target)) {
                if (!$inert || $runs($tRaw, $o)) return true;
                continue;
            }
            $toCfg = preg_match(self::FLOW_CFG_PATH, $target) === 1 || (bool)array_intersect_key($tv, $cfgPath);
            if ($toCfg && preg_match(self::FLOW_DEFINE_LINE, $raw) === 1) continue;   // define('NAME', '$v'); into wp-config.php
            if (!(preg_match(self::FLOW_SRC, $body) === 1
                  || array_intersect_key($dv, $toCfg ? $taintedCfg : $tainted))) continue;
            if ($dec) {
                if (!$inert || $runs($tRaw, $o)) return true;
                continue;
            }
            if (preg_match(self::FLOW_ONLY_VAR, $body, $ov) === 1
                && isset($tpl[$key($scopeOf($o), $ov[1], false)])
                && stripos($txt, 'file_put_contents') === 0
                && preg_match(self::FLOW_ADV_CACHE, $target) === 1) continue;   // exactly the plugin's own template, filled in, not decoded
            if (preg_match(self::FLOW_PHP_SRC, $body) === 1
                || preg_match(self::FLOW_PHP_PATH, $target) === 1
                || array_intersect_key($dv, $phpSrc) || array_intersect_key($tv, $phpPath)) {
                if (!$inert || $runs($tRaw, $o)) return true;
            }
        }
        return false;
    }

    /*
     * THE BOUNDS OF THE DATA-FLOW CHECK (SERV-72).
     *
     * A 400 KB file of short assignments held 80,000 of them at about 2 KB
     * each, passed PHP's 128 MB, and PHP cannot catch that: the scan process
     * died, the job stayed "running" and no file after it was read. Matches
     * are now read one at a time, and what is kept is counted. Over a bound
     * the rule says it could not read the file, never that the file is clean.
     *
     * FLOW_RECS is above the densest file in the 50 pinned plugin, theme and
     * WordPress releases. Kept in step with monitor.py.
     */
    private const FLOW_BYTES = 8388608;   // masking holds four copies of the file
    private const FLOW_RECS  = 20000;     // assignments, and functions
    private const FLOW_REFS  = 100000;    // variables and calls named in them
    private const FLOW_BRACES = 200000;
    private const FLOW_HEREDOCS = 2000;   // each unfinished one is searched 64 KB ahead
    private const FLOW_WORK  = 2000000;   // assignments visited for files rewritten in place

    /** @return never */
    private static function flowOver(string $why): void
    {
        throw new \OverflowException('its data flow could not be followed: ' . $why);
    }

    /** preg_match_all(SET_ORDER | OFFSET_CAPTURE), one match in memory at a time. */
    private static function flowEach(string $rx, string $subject): \Generator
    {
        $at = 0; $n = strlen($subject); $rx = PhpFlow::fast($rx, $subject);
        while ($at <= $n) {
            $r = preg_match($rx, $subject, $m, PREG_OFFSET_CAPTURE, $at);
            if ($r === false) self::flowOver('a pattern gave up on it');
            if ($r === 0) return;
            $at = max($at + 1, $m[0][1] + strlen($m[0][0]));
            yield $m;
        }
    }

    /** Strings, comments and inline HTML masked; null on a regex error. */
    private static function flowMask(string $content): ?string
    {
        $out = preg_replace_callback(self::FLOW_MASK, function (array $m): string {
            $s = $m[0];
            if ($s[0] === '/' || $s[0] === '#' || $s[0] === '?') {
                return (string)preg_replace('/[^\n]/', ' ', $s);
            }
            return strtr($s, ';{}()[],', '        ');
        }, $content);
        return is_string($out) ? $out : null;
    }

    /**
     * Does the code this expression generates run something? An
     * approximation of the generated text: string escapes decoded (\x, \u{},
     * octal, \$, \\, \n...), adjacent literals joined ("ev" . "al("), and
     * comments dropped, then searched for code-running forms.
     */
    private static function flowExec(string $raw): bool
    {
        return preg_match(self::FLOW_EXEC, self::flowText($raw)) === 1;
    }

    /** Escapes decoded, adjacent literals joined, comments dropped. */
    private static function flowText(string $raw): string
    {
        $t = preg_replace_callback(self::FLOW_ESC, function (array $m): string {
            if (isset($m[1]) && $m[1] !== '') return chr(hexdec($m[1]));
            if (isset($m[2]) && $m[2] !== '') { $c = hexdec($m[2]); return $c < 0x80 ? chr($c) : '?'; }
            if (isset($m[3]) && $m[3] !== '') return chr(octdec($m[3]) & 0xff);
            if (isset($m[4]) && $m[4] !== '') return $m[4];
            return ' ';
        }, $raw);
        if (!is_string($t)) $t = $raw;
        $t = preg_replace(self::FLOW_JOIN, '', $t) ?? $t;
        return preg_replace(self::FLOW_CCOMMENT, ' ', $t) ?? $t;
    }

    /** End of the expression starting at $at: ; { } or a top-level , ) ]. */
    private static function flowOperandEnd(string $bare, int $at): int
    {
        $end = min(strlen($bare), $at + self::FLOW_ARGS_MAX);
        $depth = 0;
        for ($i = $at; $i < $end; $i++) {
            $i += strcspn($bare, ';{}()[],', $i, $end - $i);
            if ($i >= $end) break;
            $c = $bare[$i];
            if ($c === '(' || $c === '[') { $depth++; }
            elseif (($c === ')' || $c === ']') && $depth) { $depth--; }
            elseif ($c !== ',' || !$depth) { return $i; }
        }
        return $end;
    }

    /** A pattern for the file name that ends this literal write target. */
    private static function flowNameRx(string $target): ?string
    {
        if (!preg_match(self::FLOW_NAME_END, self::flowText($target), $m)) return null;
        $name = $m[2];
        if (strpos($m[1], '$') !== false) $name = (string) strrchr($name, '.');   // "{$dir}/x$n.css": only the extension is literal
        return '/' . ($name[0] === '.' ? '' : '(?<![\w.\-])') . preg_quote($name, '/') . '(?![\w.\-])/';
    }

    // ── auth_cookie_from_request: is the login token used once? ─────────────

    private const TOK_CALL   = '/\b(get|delete|update|add)_user_meta\s*\(/i';
    private const TOK_NOBODY = '/\A(?:0+|\'\'|""|null|false)\z/i';
    private const TOK_REQ    = '/\$_(?:GET|POST|REQUEST|COOKIE)\b/';
    private const TOK_LIT    = '/\A([\'"])([^\'"$]*)\1\z/';
    private const TOK_VAR    = '/\A\$([A-Za-z_\x80-\xff][\w\x80-\xff]*)\z/';
    private const TOK_USERS  = '/usermeta|\bget_users\s*\(|\bWP_User_Query\b/i';
    private const TOK_LOOKUP = '/\bmeta_key\b|\bmeta_value\b|\bprepare\s*\(/i';

    /** What a variable holds when it is a key: literals, class constants, properties, constants. */
    private const TOK_HELD   = '/\'[^\'$]{1,255}\'|"[^"$]{1,255}"|[A-Za-z_\\\\][\w\\\\]{0,255}::\$?\w{1,255}|\$this->\w{1,255}'
        . '|(?<![\w$])[A-Z_][A-Z0-9_]{1,255}(?![\w(:])/';

    /** User-meta calls read per file. */
    private const TOK_MAX = 512;

    /** A meta-key argument as text that compares equal however it is spaced or split. */
    private static function tokNorm(string $arg): string
    {
        return str_replace('"', "'", (string) preg_replace('/\s+/', '', self::flowText($arg)));
    }

    /** Is this key an argument in the normalised text, rather than an array index or name? */
    private static function tokIn(string $key, string $t): bool
    {
        $q = preg_quote($key, '/');
        $rx = preg_match(self::TOK_LIT, $key)
            ? '/' . $q . '(?!=>|\])/'
            : '/(?<![\w$\x80-\xff])' . $q . '(?![\w\x80-\xff])/';
        return preg_match($rx, $t) === 1;
    }


    /**
     * False when the login token is used once: the key that is looked up is
     * the key that is deleted.
     *
     * A magic link reads its token, deletes it and sets the cookie. A
     * backdoor's token is its persistence, so it stays. The rule used to
     * excuse any file that called delete_user_meta() at all, and one call on
     * an unrelated key was enough to hide a kit from both engines. Now:
     *
     *   - a delete on user 0, '' or null deletes nothing and does not count;
     *   - if the user is found BY a meta value that the request carries, the
     *     key deleted must be one that lookup uses;
     *   - otherwise it must be a key the file reads with get_user_meta().
     *
     * Not followed: whether the delete is reached, and lookups or deletes in
     * another file. Kept in step with unconsumed_login_token() in monitor.py.
     */
    public static function unconsumedLoginToken(string $content): bool
    {
        if (!self::withinReviewBudget($content)) return false;
        if (!PhpFlow::has('/delete_user_meta\s*\(/i', $content)) return true;
        $code = self::flowMask($content);
        if ($code === null) return false;
        $read = []; $gone = []; $rest = $code;
        PhpFlow::all(self::TOK_CALL, $code, $cm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach (array_slice($cm, 0, self::TOK_MAX) as $m) {
            $o = $m[0][1] + strlen($m[0][0]) - 1;
            $c = self::flowClose($code, $o, self::FLOW_ARGS_MAX);
            if ($c < 0) continue;
            $rest = substr_replace($rest, str_repeat(' ', $c - $o - 1), $o + 1, $c - $o - 1);
            $args = self::flowSplit((string) substr($code, $o + 1, $c - $o - 1));
            $k = count($args) > 1 ? self::tokNorm($args[1]) : '';
            if ($k === '' || $k === "''") continue;
            $verb = strtolower($m[1][0]);
            if ($verb === 'get') {
                $read[$k] = $k;
            } elseif ($verb === 'delete' && !preg_match(self::TOK_NOBODY, self::tokNorm($args[0]))) {
                $gone[$k] = $k;
            }
        }
        // delete_user_meta($u, $k) in a loop or after $k = ...: what $k holds.
        $held = [];
        foreach ($gone as $k) { if (preg_match(self::TOK_VAR, (string) $k, $v)) $held[$v[1]] = true; }
        if ($held) {
            $src = [];
            PhpFlow::all(self::FLOW_ASSIGN, $code, $am, PREG_SET_ORDER);
            foreach ($am as $m) { if ($m[1] === '$' && isset($held[$m[2]])) $src[] = $m[3]; }
            PhpFlow::all(self::FLOW_FOREACH, $code, $em, PREG_SET_ORDER);
            foreach ($em as $m) { if (isset($held[$m[3]])) $src[] = $m[1]; }
            foreach (array_slice($src, 0, self::TOK_MAX) as $x) {
                preg_match_all(self::TOK_HELD, $x, $qm);
                foreach ($qm[0] as $q) { $q = self::tokNorm($q); $gone[$q] = $q; }
            }
        }
        // A user found BY the token the request carries: that token is the one
        // that has to go, whatever other meta the file reads and deletes.
        if (preg_match('/\bmeta_value\b/i', $rest) && preg_match(self::TOK_USERS, $rest)) {
            $fed = [];
            preg_match_all(self::FLOW_ASSIGN, $rest, $am, PREG_SET_ORDER);
            foreach ($am as $m) { if (preg_match(self::TOK_REQ, $m[3])) $fed[$m[2]] = true; }
            $look = preg_grep(self::TOK_LOOKUP, preg_split('/[;{}]/', $rest) ?: []) ?: [];
            $byRequest = false;
            foreach ($look as $x) {
                preg_match_all(self::FLOW_PLAIN_VAR, $x, $vm);
                if (preg_match(self::TOK_REQ, $x) || array_intersect_key(array_flip($vm[1]), $fed)) { $byRequest = true; break; }
            }
            if ($byRequest) {
                $t = self::tokNorm(implode(';', $look));
                foreach ($gone as $k) { if (self::tokIn((string) $k, $t)) return false; }
                return true;
            }
        }
        return !array_intersect_key($gone, $read);
    }

    /** Blank the arguments of every call matching $rx. */
    private static function flowBlankArgs(string $code, string $rx): string
    {
        $b = $code;
        if (PhpFlow::all($rx, $code, $m, PREG_OFFSET_CAPTURE)) {
            foreach ($m[0] as [$txt, $off]) {
                $o = $off + strlen($txt) - 1;
                $c = self::flowClose($code, $o, 4096);
                if ($c > $o) $b = substr_replace($b, str_repeat(' ', $c - $o - 1), $o + 1, $c - $o - 1);
            }
        }
        return $b;
    }

    /**
     * Blank what cannot carry a payload: numeric-call arguments, and a cast
     * with its operand. Serialisers are blanked separately (FLOW_SERIAL).
     */
    private static function flowNeutralize(string $code): string
    {
        $b = self::flowBlankArgs($code, self::FLOW_NUMERIC);
        if (PhpFlow::all(self::FLOW_CAST, $code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $x) {
                $start = $x[0][1];
                $end = $start + strlen($x[0][0]);
                if (isset($x[1]) && $x[1][1] >= 0 && $x[1][0] !== '') {
                    $c = self::flowClose($code, $end - 1, 4096);
                    if ($c < 0) continue;
                    $end = $c + 1;
                }
                $b = substr_replace($b, str_repeat(' ', $end - $start), $start, $end - $start);
            }
        }
        return $b;
    }

    /** Offset of the bracket closing the one at $open, or -1 within $limit bytes. */
    private static function flowClose(string $code, int $open, int $limit): int
    {
        $end = min(strlen($code), $open + $limit);
        $depth = 0;
        for ($i = $open; $i < $end; $i++) {
            $i += strcspn($code, '()[]', $i, $end - $i);
            if ($i >= $end) break;
            $c = $code[$i];
            if ($c === '(' || $c === '[') {
                $depth++;
            } else {
                $depth--;
                if ($depth === 0) return $i;
            }
        }
        return -1;
    }

    /** Split at commas outside brackets (strings are already masked). */
    private static function flowSplit(string $text): array
    {
        $out = []; $depth = 0; $start = 0;
        $n = strlen($text);
        for ($i = 0; $i < $n; $i++) {
            $c = $text[$i];
            if ($c === '(' || $c === '[') { $depth++; }
            elseif ($c === ')' || $c === ']') { $depth--; }
            elseif ($c === ',' && $depth === 0) { $out[] = substr($text, $start, $i - $start); $start = $i + 1; }
        }
        $out[] = (string)substr($text, $start);
        return $out;
    }

    private static function flowBisectLeft(array $a, int $x): int
    {
        $lo = 0; $hi = count($a);
        while ($lo < $hi) { $mid = ($lo + $hi) >> 1; if ($a[$mid] < $x) $lo = $mid + 1; else $hi = $mid; }
        return $lo;
    }

    private static function flowBisectRight(array $a, int $x): int
    {
        $lo = 0; $hi = count($a);
        while ($lo < $hi) { $mid = ($lo + $hi) >> 1; if ($x < $a[$mid]) $hi = $mid; else $lo = $mid + 1; }
        return $lo;
    }

    /**
     * Drop-ins present in an install, with a verdict on each.
     *
     * Presence is not a finding — Redis and Memcached object caches are real,
     * and Query Monitor ships a db.php. But these files load before every
     * plugin on every request, so the operator should be told they exist and
     * which ones look like somebody else's work.
     *
     * @return array<int,array{file:string,path:string,suspicious:bool,why:string}>
     */
    public static function auditDropins(string $wpRoot): array
    {
        $out = [];
        foreach (self::DROPINS as $name) {
            $p = rtrim($wpRoot, '/') . '/wp-content/' . $name;
            if (!is_file($p)) continue;

            $size    = (int)@filesize($p);
            $content = $size > 0 && $size <= SCAN_MAX_SIZE ? (string)AccountRead::contents($p) : '';
            $verdict = $content !== '' ? self::evaluate($p, $content) : null;

            $out[] = [
                'file'       => $name,
                'path'       => $p,
                'size'       => $size,
                'mtime'      => (int)@filemtime($p),
                'suspicious' => $verdict !== null,
                'why'        => $verdict['why']
                    ?? 'Loads before every plugin on every request — confirm you installed it',
            ];
        }
        return $out;
    }
}
