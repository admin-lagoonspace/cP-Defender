<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/PhpFlow.php';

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
            // `@system($_REQUEST[c])` was dropped into the server's default web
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
                // Three hits need at least one term other than "rtp slot" and
                // "situs slot", so one of these six literals must be present.
                'pre'      => ['gacor', 'maxwin', 'hitam', 'slot88', 'sbobet', 'bocoran'],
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
            // eval(...) regex in the old list.
            [
                'name'     => 'charmap_obfuscation',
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
            $lower = strtolower($content);
            foreach (self::rules() as $rule) {
                // $kitOnly: the ClamAV walk, which runs the kit rules alone.
                if ($kitOnly && !in_array($rule['name'], self::KIT_RULES, true)) continue;
                if (self::matches($rule, $path, $content, $lower)) $hits[] = $rule;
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
            // The December 10 reinfection rules (SERV-45). Code, not table
            // rows, because most of them need the file name as well as the
            // content. They run in the ClamAV walk too ($kitOnly).
            foreach (self::preventHits($path, $content, $lower) as $ph) { $hits[] = $ph; }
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
        $h = self::kitHtaccess($content, $path);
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
            if ($codeDir && $denied && self::phpCaseForms($pat) >= 3) $lockDeny = true;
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
                                  'sql_admin_creator', 'packed_web_shell'];

    /** Rules that only report. Kept in step with monitor.py REPORT_ONLY. */
    public const PREVENT_REPORT = ['hidden_numeric_php', 'hex_dir_php', 'wp_root_typosquat',
                                   'sql_admin_creator_review', 'packed_code_review', 'foreign_owner_php'];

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
    public const WP_ROOT_CORE = ['wp-activate.php', 'wp-blog-header.php', 'wp-comments-post.php',
        'wp-config-sample.php', 'wp-cron.php', 'wp-links-opml.php', 'wp-load.php', 'wp-login.php',
        'wp-mail.php', 'wp-settings.php', 'wp-signup.php', 'wp-trackback.php', 'wp-config.php'];

    /** @return array<int,array<string,mixed>> */
    public static function preventHits(string $path, string $content, ?string $lower = null): array
    {
        $lower = $lower ?? strtolower($content);
        $p    = str_replace('\\', '/', $path);
        $base = basename($p);
        $php  = self::isPhpName($p);
        $open = strpos($content, '<?') !== false && (bool) preg_match('/<\?(?:php|=|\s)/i', $content);
        $hits = [];

        // 1.2 ALFA: the family's own identifiers, which its loader carries in
        // the clear even when the body is packed.
        // Each content regex below is behind a strpos/stripos of a literal it
        // cannot match without: these rules run on every PHP file, and as
        // plain regexes they cost +11% of the whole engine (SERV-46 finding 4).
        if ($open && strpos($lower, 'alfa') !== false && preg_match('/__ALFA_(?:SHELL_CODE|VERSION__|UPDATE__|SAFEMODE__|SECURE_LOGIN__)'
                              . '|\bALFA_DATA\b|alfacgiapi|\bAlfaTeam\b/', $content)) {
            $hits[] = ['name' => 'alfa_web_shell', 'severity' => 'critical',
                       'why'  => 'Carries the ALFA web-shell family\'s own identifiers - a full '
                               . 'file manager and command shell for whoever knows its URL'];
        }

        // 1.2 Unpacked file-manager shells, by what they do together. Not in
        // plugin, theme or vendor code: WP File Manager does every one of these.
        if ($open && $php && strpos($lower, 'move_uploaded_file') !== false
            && !preg_match('#/wp-content/(?:plugins|themes)/|/vendor/|/node_modules/#', $p)
            && preg_match('/\$_(?:POST|REQUEST|GET|COOKIE)\s*\[/', $content)
            && preg_match('/(?<![\w>:$])(?:shell_exec|passthru|proc_open|popen|system|exec)\s*\(/i', $content)
            && preg_match('/(?<![\w>:$])move_uploaded_file\s*\(/i', $content)
            && preg_match('/(?<![\w>:$])(?:scandir|opendir)\s*\(/i', $content)
            && preg_match('/(?<![\w>:$])(?:php_uname|posix_getpwuid|get_current_user|disk_free_space)\s*\(/i', $content)
            && preg_match('/(?<![\w>:$])(?:unlink|rmdir|chmod|rename)\s*\(/i', $content)) {
            $hits[] = ['name' => 'file_manager_shell', 'severity' => 'critical',
                       'why'  => 'Lists directories, uploads, deletes and runs system commands on '
                               . 'request, outside any plugin or theme - a web shell'];
        }

        // 1.3 The fake plugin.
        if ($open && ((strpos($lower, 'm3fd') !== false
                       && preg_match('#Plugin\s+URI\s*:\s*\S*github\.com/m3fd/c332d#i', $content))
            || ($base === 'connects.php' && preg_match('/Plugin\s+Name\s*:\s*WP\s+Super\s+Cache\b/i', $content)
                && strpos($p, '/wp-content/plugins/wp-super-cache/') === false))) {
            $hits[] = ['name' => 'fake_plugin_dropper', 'severity' => 'critical',
                       'why'  => 'A backdoor dressed as a plugin: its header names a plugin it is not '
                               . '(WP Super Cache) or the attacker\'s own repository'];
        }

        // SERV-68: an administrator written straight into the database.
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
            if (preg_match('/\$_(?:GET|POST|REQUEST)\s*\[/', $content)
                && preg_match('/(?<![\w>:$])mail\s*\(|fsockopen\s*\(|stream_socket_client\s*\(|\bSMTP\b|PHPMailer/i', $content)) {
                $hits[] = ['name' => 'hidden_numeric_mailer', 'severity' => 'critical',
                           'why'  => 'A hidden PHP file named only with digits that sends mail to an '
                                   . 'address taken from the request - a spam relay'];
            } else {
                $hits[] = ['name' => 'hidden_numeric_php', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'A hidden PHP file named only with digits, the name the spam '
                                   . 'mailers used; it does not send mail itself, so it is left for review'];
            }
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
            && preg_match('/add_(?:action|filter)\s*\(\s*[\'"](?:wp_footer|wp_head|wp_body_open|the_content|wp_meta|get_footer)[\'"]/i', $content)
            && ((preg_match('/wp_remote_get\s*\(|wp_remote_retrieve_body\s*\(|file_get_contents\s*\(\s*[\'"]https?:|curl_init\s*\(/i', $content)
                 && preg_match('/\b(?:echo|print|printf)\b/i', $content))
                || (preg_match('/<a\s[^>]*href\s*=\s*\\\\?[\'"]https?:\/\//i', $content)
                    && preg_match('/display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|(?:left|top|text-indent)\s*:\s*-\d{3,}/i', $content)))) {
            $hits[] = ['name' => 'mu_link_injector', 'severity' => 'high',
                       'why'  => 'A must-use plugin that prints hidden links or fetched remote content '
                               . 'into every page - link spam injected into the site'];
        }

        // 1.10 A wp*.php beside wp-load.php that WordPress does not ship.
        if ($php && strncasecmp($base, 'wp', 2) === 0 && preg_match('/^wp[\w.-]*\.php$/i', $base)
            && !in_array(strtolower($base), self::WP_ROOT_CORE, true)) {
            $dir = dirname($p);
            if (@is_file($dir . '/wp-load.php') && @is_dir($dir . '/wp-includes')) {
                $hits[] = ['name' => 'wp_root_typosquat', 'severity' => 'medium', 'report_only' => true,
                           'why'  => 'A file named like a WordPress core file (' . $base . ') in the site root '
                                   . 'that WordPress does not ship; it is left for review unless its content also matches'];
            }
        }
        return $hits;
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
     * decoder directly inside eval(), which this family does not write.
     *
     * 'act' needs two more things read out of the code: what eval() runs IS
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
        if (!preg_match('/(?<![\w>:$])(?:eval|assert|create_function)\s{0,16}\(/', $lower)) { return null; }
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
        if (!preg_match('/_(?:GET|POST|REQUEST|COOKIE)\b/', $content) || preg_match(self::SQLA_SKIP, $p)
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

    /** Is the packed line what eval() runs, and only when the request says so? */
    private static function packedOnRequest(string $c): bool
    {
        if (strpos($c, 'SGPACKEDBLOB') === false || preg_match(self::PACKED_SOLD, $c)) { return false; }
        $mk = PhpFlow::masks($c);
        if ($mk === null) { return false; }
        $f = new PhpFlow($mk[0], $mk[1], function (string $e): bool { return strpos($e, 'SGPACKEDBLOB') !== false; });
        if (!$f->ok) { return false; }
        $req = '/\$_(?:GET|POST|REQUEST|COOKIE)\b/';
        preg_match_all('/(?<![\w>:$])(?:eval|assert|create_function)\s*\(/i', $mk[1], $m, PREG_OFFSET_CAPTURE);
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
        '/(?<![\w>:$])(?:file_get_contents|file|fopen|token_get_all|readfile|php_strip_whitespace)\s*\(|SplFileObject/i',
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
    private const SQLA_HUNT  = '/(?<![\w>:$])(?:glob|scandir|opendir)\s*\(|\bnew\s+\\\\?(?:Recursive|Filesystem)?(?:Directory|Glob)?Iterator/i';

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
        preg_match_all('/(?<!\w)(\w+)\s*=\s*(?:\[|array\s*\(|explode\s*\()(?=\s*[\'"][^\'"]{0,400}[\'"]\s*,\s*[\'"])/i', $txt, $m);
        foreach ($m[1] as $v) { $lists[$v] = true; }
        if (!$lists) { return false; }
        $mixed = [];
        preg_match_all('/(?<![\w$>:])shuffle\s*\(\s*\$(\w+)/i', $code, $m);
        foreach ($m[1] as $v) { $mixed[$v] = true; }
        $rand = '/(?<![\w>:$])(?:mt_rand|rand|random_int|array_rand)\s*\(/i';
        $f = new PhpFlow($txt, $code, function (string $e, PhpFlow $f, int $fn, int $before) use ($lists, $mixed, $rand): bool {
            preg_match_all('/(?<!\w)(\w+)\s*\[([^\[\];]{1,120})\]/', $e, $m, PREG_SET_ORDER);
            foreach ($m as [, $name, $at]) {
                if (!isset($lists[$name])) { continue; }
                if (isset($mixed[$name]) || preg_match($rand, $at)) { return true; }
                preg_match_all('/\$(\w+)/', $at, $v);
                foreach ($v[1] as $x) { if (preg_match($rand, $f->lastValue($x, $fn, $before))) { return true; } }
            }
            return preg_match('/(?<![\w>:$])array_rand\s*\(\s*array_flip\s*\(\s*(?:\$|\w+::)?(\w+)/i', $e, $m) === 1 && isset($lists[$m[1]]);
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
                              || preg_match('/\bpreg_match\w*\s*\([^;]{0,400}\$' . $x . '\b/i', $code);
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
        preg_match_all('/\b(?:INSERT|REPLACE)\s|[\'"]user_login[\'"]\s*=>/i', $txt, $m, PREG_OFFSET_CAPTURE);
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
                    if (!preg_match('/\bexecute\s*\(/i', $code, $b, PREG_OFFSET_CAPTURE, $end)) { continue; }
                    $used = $run = $b[0][1];
                }
            }
            if (!preg_match($send, $head)) {
                if (!preg_match('/\$(\w+)\s*\.?=/', $head, $v)
                    || !preg_match('/\b(?:query|exec|prepare|execute)\s*\([^;]{0,200}\$' . $v[1] . '\b/i', $code, $b, PREG_OFFSET_CAPTURE, $end)) { continue; }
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

        // A data-flow condition, run last because it is the dearest. An
        // unknown flow name is a rule-authoring bug: refuse to fire rather
        // than quarantine on a check that never ran.
        if (isset($rule['flow'])) {
            if ($rule['flow'] === 'stored_payload_to_file') {
                if (!self::storedPayloadToFile($content)) return false;
            } elseif ($rule['flow'] === 'stored_data_target') {
                if (!self::storedPayloadToFile($content, true)) return false;
            } elseif ($rule['flow'] === 'unconsumed_login_token') {
                if (!self::unconsumedLoginToken($content)) return false;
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
    private const FLOW_RUN_EVAL = '/(?<!->)(?<!::)(?<![\w$\x80-\xff])(?:eval|assert|create_function)\s*\(/i';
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
     * also runs code (FLOW_EXEC), where `"<?php eval(" . var_export($v, true)`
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
        $code = self::flowMask($content);
        if ($code === null) return false;
        $codeN = self::flowNeutralize($code);
        $code = self::flowBlankArgs($codeN, self::FLOW_SERIAL);
        $n = strlen($code);

        // Function bodies: pair the braces.
        $pair = []; $stack = [];
        for ($i = strcspn($code, '{}'); $i < $n; $i += 1 + strcspn($code, '{}', $i + 1)) {
            if ($code[$i] === '{') { $stack[] = $i; }
            elseif ($stack) { $pair[array_pop($stack)] = $i; }
        }
        $opens = array_keys($pair);
        sort($opens);

        if (preg_match_all(self::FLOW_FN, $code, $fm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) return false;
        $fns = [];
        foreach ($fm as $m) {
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
            if (preg_match(self::FLOW_USE, $code, $u, PREG_OFFSET_CAPTURE, $pc + 1)
                && $u[0][1] + strlen($u[0][0]) <= $bo) {
                preg_match_all(self::FLOW_PLAIN_VAR, $u[1][0], $uv);
                $uses = $uv[1];
            }
            $name = (isset($m[1]) && $m[1][1] >= 0) ? $m[1][0] : '';
            $fns[] = [$bo, $pair[$bo], $name, $params, $m[0][1], $uses];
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
        if (preg_match_all(self::FLOW_GLOBAL, $code, $gm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) return false;
        foreach ($gm as $m) {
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
        $rec = function (string $lhs, string $text, int $at, ?string $name = null) use ($refs, $content, $key, $scopeOf): array {
            $raw = (string) substr($content, $at, strlen($text));
            $fill = $name !== null && preg_match(self::FLOW_TPL_FILL, $raw, $fm) === 1 && $fm[1] === $name;
            $rbk = preg_match(self::FLOW_READBACK, $raw, $rm) === 1 ? $key($scopeOf($at), $rm[2], $rm[1] !== '') : null;
            return [$lhs, $refs($text, $at),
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
        if (preg_match_all(self::FLOW_ASSIGN, $code, $am, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) return false;
        foreach ($am as $m) {
            $prop = $m[1][0] === '$this->'
                 || ($m[0][1] >= 2 && substr($code, $m[0][1] - 2, 2) === '::');
            $recs[] = $rec($key($scopeOf($m[0][1]), $m[2][0], $prop), $m[3][0], $m[3][1], $prop ? null : $m[2][0]);
        }
        if (preg_match_all(self::FLOW_LIST, $code, $lm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) return false;
        foreach ($lm as $m) {
            $s = $scopeOf($m[0][1]);
            preg_match_all(self::FLOW_PLAIN_VAR, $m[1][0], $lv);
            foreach ($lv[1] as $v) $recs[] = $rec($key($s, $v, false), $m[2][0], $m[2][1]);
        }
        if (preg_match_all(self::FLOW_FOREACH, $code, $em, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) return false;
        foreach ($em as $m) {
            $s = $scopeOf($m[0][1]);
            foreach ([2, 3] as $g) {
                if (isset($m[$g]) && $m[$g][1] >= 0 && $m[$g][0] !== '') {
                    $recs[] = $rec($key($s, $m[$g][0], false), $m[1][0], $m[1][1]);
                }
            }
        }
        if (preg_match_all(self::FLOW_RETURN, $code, $rm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) return false;
        foreach ($rm as $m) {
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
        if (preg_match_all(self::FLOW_CALL, $code, $cm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE) === false) return false;
        foreach ($cm as $m) {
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
        $propagate = function (?string $readbackOf) use ($recs): array {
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
        $inPlace = function (string $tk) use ($recs): bool {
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

        if (preg_match_all(self::FLOW_SINK, $code, $sm, PREG_OFFSET_CAPTURE) === false) return false;
        foreach ($sm[0] as [$txt, $off]) {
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
        if (!preg_match('/delete_user_meta\s*\(/i', $content)) return true;
        $code = self::flowMask($content);
        if ($code === null) return false;
        $read = []; $gone = []; $rest = $code;
        preg_match_all(self::TOK_CALL, $code, $cm, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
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
            preg_match_all(self::FLOW_ASSIGN, $code, $am, PREG_SET_ORDER);
            foreach ($am as $m) { if ($m[1] === '$' && isset($held[$m[2]])) $src[] = $m[3]; }
            preg_match_all(self::FLOW_FOREACH, $code, $em, PREG_SET_ORDER);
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
        if (preg_match_all($rx, $code, $m, PREG_OFFSET_CAPTURE)) {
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
        if (preg_match_all(self::FLOW_CAST, $code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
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
