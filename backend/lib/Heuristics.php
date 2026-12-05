<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LearnedSignatures.php';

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
    /**
     * Paths never examined, built in.
     *
     * WHY OTHER SECURITY TOOLS ARE ON THIS LIST.
     *
     * On a live server this product reported five HIGH threats against
     * ai-bolit — Imunify360's own malware scanner, shipped by CloudLinux. Every
     * one was `SG.RT.eval_base64`, and every one was correct in the narrow
     * sense: those files really do contain `eval(base64_decode(...))`, because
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
    ];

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
            // `@system($_REQUEST[c])` was dropped into the server's default web
            // root in the December 2026 compromise: 30 bytes, too small to learn
            // a fingerprint from, and missed by every existing rule.
            [
                'name'     => 'request_to_exec_oneliner',
                'severity' => 'critical',
                'why'      => 'Passes a value from the web request straight to a system command - '
                            . 'anyone who knows the URL can run commands on the server',
                'all'      => ['/(?:system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[/i'],
            ],

            // -- Injected gambling SEO -----------------------------------------
            // Legitimate SEO stays on the site's own topic, in its own language,
            // written through its CMS. Injected spam is a gambling doorway page
            // titled with slot/togel terms, usually Indonesian, on a site that has
            // nothing to do with gambling. Medium: quarantined with a copy, never
            // deleted, because the file is a customer's page.
            [
                'name'     => 'seo_gambling_doorway',
                'severity' => 'medium',
                'report_only' => true,
                'why'      => 'A page titled as an online-gambling doorway - injected SEO spam '
                            . 'that ranks the attacker\'s gambling site on this domain',
                'all'      => ['/<title>[^<]{0,300}(?:gacor|slot\s*online|situs\s*slot|togel|judi\s*online|maxwin|rtp\s*slot|scatter\s*hitam|sbobet|bandar\s*(?:togel|judi|slot)|slot88|casino\s*online)/i', '/daftar/i', '/login|masuk/i'],
                'any'      => ['/(?:gacor|maxwin|rtp|slot88|scatter|bonus\s*new\s*member)/i'],
            ],
            [
                'name'     => 'seo_gambling_stuffed',
                'severity' => 'medium',
                'report_only' => true,
                'why'      => 'Three or more commercial online-gambling terms (gacor, maxwin, RTP slot...) in one page - '
                            . 'keyword stuffing typical of injected SEO spam',
                'any'      => ['/gacor/i', '/maxwin/i', '/scatter\s*hitam/i', '/rtp\s*slot/i', '/slot88/i', '/situs\s*slot/i', '/sbobet/i', '/bocoran\s*(?:rtp|slot)/i'],
                'min_hits' => 3,
            ],
            [
                'name'     => 'seo_cloaking',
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
                'severity' => 'critical',
                'why'      => 'Downloads PHP from a remote server and runs it - '
                            . 'the attacker can change what this file does at any time',
                'all'      => ['/eval\s*\(\s*[\'"]\?>[\'"]\s*\./i'],
                'any'      => [
                    '/curl_exec\s*\(/i',
                    '/file_get_contents\s*\(\s*[\'"]?https?:/i',
                    '/fopen\s*\(\s*[\'"]https?:/i',
                ],
            ],
            [
                'name'     => 'eval_encoded_close_tag',
                'severity' => 'critical',
                'why'      => 'Evals code behind an escaped "?>" - written so the eval '
                            . 'and its payload never appear in plain text',
                'all'      => ['/eval\s*\(\s*"(?:\\\\77\\\\x3e|\\\\x3f\\\\76|\\\\x3f\\\\x3e|\\\\77\\\\76)"/i'],
            ],
            [
                'name'     => 'goto_flattened_dropper',
                'severity' => 'critical',
                'why'      => 'Opens with a chain of goto jumps between random labels - '
                            . 'control flow scrambled to defeat reading and signatures',
                'all'      => ['/\A\s*<\?php\s+goto\s+[A-Za-z0-9_]{4,8};\s*[A-Za-z0-9_]{4,8}:\s*\$/'],
            ],
            [
                'name'     => 'xncrypt_packed',
                'severity' => 'critical',
                'why'      => 'Packed with xNcrypt, a tool used to hide web shells',
                'all'      => ['/Protection by xNcrypt/i'],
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

            // GIF89a emitted from PHP as an escape sequence. A real image is
            // never produced this way; this is camouflage so a request for the
            // backdoor returns something that looks like a picture.
            [
                'name'     => 'upload_backdoor_gifmask',
                'severity' => 'critical',
                'why'      => 'PHP emitting a hand-built GIF89a header — camouflage so the '
                            . 'backdoor returns a fake image to anything that probes it',
                'all'      => [
                    '/\\\\x47\\\\x49\\\\x46\\\\x38\\\\x39\\\\x61/',
                ],
            ],

            // ── Authentication bypass ───────────────────────────────────────
            //
            // The health-monitor.php family: clean code, no obfuscation, and
            // undetectable by signature. Caught on behaviour and location.
            [
                'name'     => 'auth_cookie_from_request',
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
                'none'     => [
                    '/wp_verify_nonce\s*\(|check_admin_referer\s*\(/i',
                ],
            ],

            // Narrower but unconditional: a drop-in or mu-plugin has no reason
            // to authenticate anyone, nonce or not.
            [
                'name'     => 'auth_cookie_in_dropin',
                'severity' => 'critical',
                'why'      => 'A WordPress drop-in or mu-plugin that sets an auth cookie — '
                            . 'these load before every plugin and must never log anyone in',
                'path'     => '#/wp-content/mu-plugins/|'
                            . '/wp-content/(?:db|object-cache|advanced-cache)\.php$#',
                'all'      => [
                    '/wp_set_auth_cookie\s*\(|wp_set_current_user\s*\(/i',
                ],
            ],

            // ── Rogue administrators ────────────────────────────────────────
            [
                'name'     => 'admin_creator',
                'severity' => 'critical',
                'why'      => 'Creates an administrator account in code',
                'all'      => [
                    '/wp_insert_user\s*\(|wp_create_user\s*\(/i',
                    '/[\'"]administrator[\'"]/i',
                ],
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
            ],

            [
                'name'     => 'session_cookie_harvest',
                'severity' => 'critical',
                'why'      => 'Reads WordPress authentication cookies or session tokens and '
                            . 'has a way to send them out — account takeover without a password',
                'all'      => [ self::EXFIL ],
                'any'      => [
                    '/SECURE_AUTH_COOKIE|LOGGED_IN_COOKIE|AUTH_COOKIE/',
                    '/[\'"]session_tokens[\'"]/',
                ],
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
            [
                'name'     => 'self_healing_dropper',
                'severity' => 'critical',
                'why'      => 'Reads a stored payload and writes PHP files to disk — '
                            . 'a self-healing loader that rebuilds itself after deletion',
                'all'      => [
                    '/get_option\s*\(|get_post_meta\s*\(|get_transient\s*\(/i',
                    '/file_put_contents\s*\(|fwrite\s*\(/i',
                ],
                'any'      => [
                    '/[\'"]<\?php/',
                    '/base64_decode\s*\(/i',
                    '/gzinflate\s*\(|gzuncompress\s*\(/i',
                    '/openssl_decrypt\s*\(/i',
                ],
                'path'     => self::WP_EXEC_PATH,
                'none'     => [
                    // Caching and minification plugins write generated PHP.
                    // They do it from a known plugin directory, under a
                    // plugin header, and they do not decrypt it first.
                    '#/wp-content/plugins/(?:w3-total-cache|wp-super-cache|'
                    . 'litespeed-cache|wp-rocket|autoptimize|wp-optimize)/#',
                ],
            ],

            // A script that removes itself after running. The droppers that
            // planted login tokens did this — 118 of them across 56 accounts,
            // every one gone by the time any scheduled scan would have run.
            // Near-zero legitimate use outside of installers.
            [
                'name'     => 'self_deleting_script',
                'severity' => 'critical',
                'why'      => 'Deletes itself after executing — a dropper covering its tracks',
                'all'      => [
                    '/@?unlink\s*\(\s*__FILE__\s*\)/i',
                ],
                'not_path' => '#/(?:wp-admin/includes/upgrade|wp-admin/install)\.php$#',
            ],

            // Planting the login token the auth-bypass loader looks for.
            [
                'name'     => 'login_token_plant',
                'severity' => 'critical',
                'why'      => 'Writes a long secret into usermeta against an administrator — '
                            . 'planting the key for a password-free login backdoor',
                'all'      => [
                    '/update_user_meta\s*\(|add_user_meta\s*\(/i',
                    '/[\'"][A-Za-z0-9_\-]{20,}[\'"]/',
                ],
                'any'      => [
                    '/[\'"]administrator[\'"]/i',
                    '/WHERE\s+meta_key|usermeta/i',
                ],
                'path'     => self::WP_EXEC_PATH,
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
            // eval(...) regex in the old list.
            [
                'name'     => 'charmap_obfuscation',
                'severity' => 'high',
                'why'      => 'A long literal decoded through a substitution table and called '
                            . 'as a variable function — obfuscation built to miss eval() rules',
                'all'      => [
                    '/[\'"][^\'"]{2000,}[\'"]/s',
                    '/strtr\s*\(|str_replace\s*\(\s*(?:array|\[)/i',
                    '/\$[a-zA-Z_][a-zA-Z0-9_]*\s*\(\s*\$/',
                ],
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
        ];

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
        if (self::isExcluded($path))              return false;

        // The kit's php.ini and .htaccess. Read for the kit rules and the
        // learned exact match only (see evaluate()), and never above 1 MiB:
        // the 6,088 copies of the kit's php.ini were the one part of it no
        // scan ever opened.
        if (self::kitConfigName($path) !== null) {
            return $size <= self::KIT_CONFIG_MAX;
        }

        $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        if (in_array($ext, ['php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'phps'], true)) {
            return true;
        }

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
         * this server lived in /home/officialwebspace/.cache/, re-executed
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
            'node_modules and vendor dependency trees, at any depth',
            'Any directory named cache or .cache, at any depth -- INCLUDING '
          . 'inside an account home. Malware has been found in .cache on this '
          . 'kind of server, so this is a known blind spot, not a safe '
          . 'assumption',
            '/home/virtfs and other bind-mounted copies (.snapshot, .zfs, '
          . '.cagefs), which would otherwise be walked once per account',
        ];
    }

    /**
     * Evaluate every rule against one file.
     *
     * Returns the highest-severity match, or null. One finding per file is
     * enough — the operator acts on the file, not on each rule it tripped —
     * but the rest are returned in 'also' so a report can show why.
     *
     * @return array{name:string,severity:string,why:string,also:array<int,string>}|null
     */
    public static function evaluate(string $path, string $content, bool $kitOnly = false): ?array
    {
        $order = ['low' => 0, 'medium' => 1, 'high' => 2, 'critical' => 3];
        $hits  = [];

        // A php.ini or .htaccess is judged by the kit rules and nothing else.
        // Admitting these files must not let forty PHP-shaped regexes loose on
        // every site's rewrite rules.
        if (self::kitConfigName($path) !== null) {
            $hits = self::kitConfig($path, $content);
        } else {
            foreach (self::rules() as $rule) {
                // $kitOnly: the ClamAV walk, which runs the kit rules alone.
                if ($kitOnly && !in_array($rule['name'], self::KIT_RULES, true)) continue;
                if (self::matches($rule, $path, $content)) $hits[] = $rule;
            }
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
        }
        if (!$hits) return null;

        // Highest severity first; at equal severity a rule that acts beats one
        // that only reports, so a report-only match never hides an actionable one.
        usort($hits, fn($a, $b) => [$order[$b['severity']], empty($b['report_only'])]
                                   <=> [$order[$a['severity']], empty($a['report_only'])]);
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

    /** The rules the ClamAV walk runs as well, beside the config rules and the chain. */
    public const KIT_RULES = ['fake_well_known', 'kit_upload_stub'];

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

    private static function isPhpName(string $path): bool
    {
        return in_array(strtolower(pathinfo($path, PATHINFO_EXTENSION)),
                        ['php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'phps'], true);
    }

    /** The kit's config rules against a php.ini or .htaccess. @return array<int,array> hits */
    private static function kitConfig(string $path, string $content): array
    {
        if (strlen($content) > self::KIT_CONFIG_MAX) return [];
        if (self::kitConfigName($path) === 'php.ini') {
            $ini = self::kitPhpIni($content);
            if ($ini === null) return [];
            return [[
                'name'     => 'kit_php_ini',
                'severity' => 'high',
                'why'      => 'php.ini switching exec/shell_exec on or lifting disable_functions and '
                            . 'open_basedir - written by a web-shell kit so its shell can run commands',
                // Whether it may be removed is decided at policy time, on the
                // file as it is then: see Scanner::applyThreatPolicy().
            ]];
        }
        $h = self::kitHtaccess($content);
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
                'why'      => '.htaccess that blocks every PHP file except index.php - a lock '
                            . 'protecting a backdoor index.php beside it from being replaced',
            ]];
        }
        return [];
    }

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
        $c = @file_get_contents($path);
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
     * "suspected", AND a FilesMatch allowing only ^(index.php)$. "suspected" is
     * the suffix other scanners rename shells to; only a lock written to keep
     * one running lists it. A security plugin's "no PHP in uploads" has neither.
     */
    public static function kitHtaccess(string $content): ?string
    {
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
            if (strtolower(preg_replace('/[\s^$()\\\\]/', '', $pat)) === 'index.php' && ($allowAll || $granted)) {
                $indexOnly = true;
            }
        }
        if ($phpGranted && $scriptsAllowed) return 'kit_htaccess';
        if ($lockDeny && $indexOnly)        return 'lock_htaccess';
        return null;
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
        if (!self::isPhpName($path)) return false;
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
            $c = @file_get_contents($f);
            if ($c === false) continue;
            if ($name === 'php.ini' ? self::kitPhpIni($c) !== null : self::kitHtaccess($c) !== null) {
                $found = true;
                break;
            }
        }
        return self::$kitDirs[$dir] = $found;
    }

    /** Does one rule fire on this file? */
    public static function matches(array $rule, string $path, string $content): bool
    {
        // Path gates first: they are cheap and they reject the most.
        $norm = str_replace('\\', '/', $path);
        if (isset($rule['path'])     && !preg_match($rule['path'], $norm))    return false;
        if (isset($rule['not_path']) &&  preg_match($rule['not_path'], $norm)) return false;

        foreach ($rule['all'] ?? [] as $re) {
            if (!preg_match($re, $content)) return false;
        }

        if (!empty($rule['any'])) {
            $need = (int)($rule['min_hits'] ?? 1);
            $got  = 0;
            foreach ($rule['any'] as $re) {
                if (preg_match($re, $content)) $got++;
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
            if (preg_match($re, $subject)) return false;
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
            $content = $size > 0 && $size <= SCAN_MAX_SIZE ? (string)@file_get_contents($p) : '';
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
