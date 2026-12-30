<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
// Rendered into the config writeConfig() generates. Requires only
// Database and Logger, so no cycle.
require_once __DIR__ . '/WAFExclusions.php';
require_once __DIR__ . '/WAFScanBlock.php';
require_once __DIR__ . '/VisitorBlock.php';
require_once __DIR__ . '/WAFAppExceptions.php';
// SERV-248: setMode() refreshes the stored health check (WAFHealth requires this file back; neither extends the other, so the cycle is safe).
require_once __DIR__ . '/WAFHealth.php';

/**
 * ServerScrub — ModSecurity + OWASP CRS provisioning
 *
 * Installs and configures the WAF engine so the operator does not have to.
 * WAF.php reads ModSecurity's configuration and audit log; without ModSecurity
 * present it reports status and nothing else, which made the WAF page look
 * complete while providing no protection.
 *
 * ── WHY MODSECURITY RATHER THAN OUR OWN FILTER ───────────────────────────────
 * Request filtering has to sit in the request path. Writing our own would mean
 * either an Apache module (C, and a crash takes the web server with it) or a PHP
 * auto_prepend_file, which only sees PHP requests and adds latency to every one.
 * ModSecurity is already in that path, is battle-tested, and OWASP CRS is a
 * maintained ruleset we would otherwise have to reproduce and keep current.
 *
 * ── SAFETY ───────────────────────────────────────────────────────────────────
 * A WAF that blocks legitimate traffic is worse than none, because the operator
 * finds out from customers. So a fresh install is deployed in DetectionOnly and
 * must be switched to blocking deliberately, after the audit log has been
 * reviewed. Apache config is validated BEFORE any reload — an invalid include
 * would otherwise take the web server down on restart, taking every hosted site
 * with it.
 */

if (!defined('SG_ROOT')) { die('Direct access denied'); }

class WAFInstaller
{
    /**
     * Command runner, replaceable by tests.
     *
     * Every write path in this class ends in a shell command against nft,
     * iptables, csf or apachectl. None of those exist on a development machine,
     * so none of this code could be executed before it reached a customer's
     * server -- which is exactly how the write paths came to be the last
     * untested part of the product. Injecting the runner makes the decision
     * logic testable without pretending the tools are present.
     *
     * @var (callable(string):array{out:string,code:int})|null
     */
    private static $runner = null;

    /** @param (callable(string):array{out:string,code:int})|null $runner */
    public static function setRunner(?callable $runner): void
    {
        self::$runner = $runner;
    }

    /** Run a command through the injected runner when one is set. */
    private static function sh(string $cmd): array
    {
        if (self::$runner !== null) {
            return (self::$runner)($cmd);
        }
        $out = [];
        $code = 0;
        @exec($cmd . ' 2>&1', $out, $code);
        return ['out' => implode("\n", $out), 'code' => $code];
    }

    const CRS_VERSION = '4.7.0';
    const CRS_URL     = 'https://github.com/coreruleset/coreruleset/archive/refs/tags/v%s.tar.gz';
    const SG_CONF_DIR = '/etc/serverscrub/waf';

    /**
     * Where our WAF config is written. Overridable so the write paths can be
     * exercised without writing into /etc on a developer's machine — the reason
     * these paths had never been run before reaching a customer.
     */
    private static ?string $confDir = null;

    /**
     * Where the Apache include is dropped. Overridable for the same reason as
     * confDir(): the write path is otherwise unreachable without a real Apache.
     */
    private static ?string $includeDir = null;

    /**
     * Where the OWASP CRS tree is, when it is not where crsPath() would look.
     *
     * Same reason as confDir() and includeDir(): without it, the only code
     * path that reads real rule files could not be pointed at a tree a test
     * controls.
     */
    private static ?string $crsPathOverride = null;

    public static function setCrsPath(?string $dir): void { self::$crsPathOverride = $dir; }

    public static function setConfDir(?string $dir): void { self::$confDir = $dir; }

    /** Where our config tells ModSecurity to write its audit log: MODSEC_AUDIT, unchanged by SERV-178. */
    public static function auditLogTarget(): string
    {
        return defined('MODSEC_AUDIT') ? MODSEC_AUDIT : '/var/log/modsec_audit.log';
    }
    public static function setIncludeDir(?string $dir): void { self::$includeDir = $dir; }
    public static function confDir(): string { return self::$confDir ?? self::SG_CONF_DIR; }

    // ── Status ───────────────────────────────────────────────────────────────

    /**
     * What the engine does, from status(): ok | warn | off | unknown and why
     * (panel review H1/H5). Scanner blocking and the mode selector are
     * ModSecurity rules, so they do nothing unless this is ok or warn.
     * @return array{state:string,reason:string,running:bool}
     */
    public static function engineState(array $w): array
    {
        $r = function (string $s, string $why): array { return ['state' => $s, 'reason' => $why, 'running' => in_array($s, ['ok', 'warn'], true)]; };
        if ((string) ($w['not_available'] ?? '') !== '') { return $r('off', 'Not running: ' . $w['not_available']); }
        if (empty($w['modsecurity_installed'])) { return $r('off', 'Not running: ModSecurity is not installed'); }
        if (empty($w['rules_loaded'])) { return $r('off', 'Not running: no rule files are loaded'); }
        if (array_key_exists('include_present', $w) && !$w['include_present']) {
            return $r('off', 'Not running: Apache does not load ServerScrub\'s WAF configuration');
        }
        switch ((string) ($w['mode'] ?? 'unknown')) {
            case 'on':            return $r('ok', 'Enforcing: matching requests are blocked');
            case 'detectiononly': return $r('warn', 'Watching only: attacks are logged, not blocked');
            case 'off':           return $r('off', 'Switched off');
        }
        return $r('unknown', 'Its mode could not be read from the configuration');
    }

    public static function status(): array
    {
        $modsec = self::modsecPresent();
        $crs    = self::crsPath();
        // Our config file is only read by Apache if the include that points at
        // it exists. currentMode() parses the config and knows nothing about
        // that, so a mode of "on" with the include gone is a blocking WAF
        // filtering exactly no requests -- which install()'s failure path
        // produces, because disableConfig() unlinks the include and leaves the
        // config. Reported so the panel can qualify the mode instead of
        // claiming protection the server is not delivering.
        $inc = self::includePath();

        /* WHAT IS ACTUALLY LOADED, not what is merely present.
         *
         * crs_installed was `crsPath() !== null`, which tests only that a
         * DIRECTORY exists. An empty CRS tree -- the state f1844fb existed to
         * clean up -- therefore read as installed, `ready` became true, and
         * the panel asserted "ModSecurity is installed and logging matches"
         * with nothing on the server to match against. That is the same shape
         * as setMode() reporting success for a config Apache had rejected,
         * which took 132 accounts down for two minutes on 7 Nov: a protection
         * claim with nothing behind it.
         *
         * A rule engine with no rules is not a rule engine. The claim this
         * card makes now follows from the rule FILES. */
        $ruleFiles   = $crs !== null ? self::crsRuleFileCount($crs) : 0;
        $rulesLoaded = $ruleFiles > 0;
        $ready       = $modsec && $rulesLoaded;

        return [
            'modsecurity_installed' => $modsec,
            'modsecurity_version'   => $modsec ? self::modsecVersion() : null,
            'crs_installed'         => $crs !== null && $rulesLoaded,
            'crs_tree_present'      => $crs !== null,
            'crs_rule_files'        => $ruleFiles,
            'rules_loaded'          => $rulesLoaded,
            'ready'                 => $ready,
            'claim'                 => self::notAvailable() !== '' ? self::notAvailable() : self::engineClaim(
                                           $modsec, $crs, $ruleFiles,
                                           self::currentMode(),
                                           is_file(self::confDir() . '/serverscrub-waf.conf'),
                                           $inc !== null && is_file($inc),
                                           self::server() === 'nginx' ? 'nginx' : 'Apache'),
            'crs_path'              => $crs,
            'crs_version'           => $crs ? self::crsVersion($crs) : null,
            'mode'                  => self::currentMode(),
            'apache'                => self::apacheFlavour(),
            // Which web server the engine runs in (SERV-143), and on nginx the
            // module's own state as the build script recorded it.
            'server'                => self::server(),
            'engine'                => self::engineName(),
            'nginx_module'          => self::server() === 'nginx' ? self::nginxModule() : null,
            'regex_jit'             => self::regexJit(),
            'package_manager'       => self::pkgManager(),
            'can_install'           => (self::server() === 'nginx' || self::pkgManager() !== null) && self::notAvailable() === '',
            'apache_present'        => self::apachePresent(),
            'distro_crs'            => self::distroCrs() !== null,
            'not_available'         => self::notAvailable(),
            'managed_by_us'         => is_file(self::confDir() . '/serverscrub-waf.conf'),
            'include_path'          => $inc,
            'include_present'       => $inc !== null && is_file($inc),
            'validator'             => self::server() === 'nginx' ? self::nginxBinary() : self::validatorBinary(),
            'inspection'            => self::inspectionLimits(),
            // SERV-249/252/263: hand copies of the shipped exceptions in
            // modsec2.user.conf, reported and never edited.
            'hand_exception_notes'  => WAFAppExceptions::handCopyNotes(),
        ];
    }

    /**
     * How many RULE files a CRS tree holds.
     *
     * crs-setup.conf is configuration, not rules: a tree holding only that
     * file blocks and detects exactly nothing, and it was reading as a working
     * ruleset. Two single-directory reads, no recursion -- a CRS release holds
     * around thirty files in rules/, and this runs on every panel load.
     */
    public static function crsRuleFileCount(?string $dir): int
    {
        if ($dir === null || $dir === '' || !is_dir($dir)) { return 0; }
        $n = 0;
        foreach ([$dir . '/rules/*.conf', $dir . '/*.conf'] as $glob) {
            $hits = glob($glob);
            if (!is_array($hits)) { continue; }
            foreach ($hits as $f) {
                $base = basename($f);
                // Setup and the operator's own exclusion stubs are not rules.
                if (strcasecmp($base, 'crs-setup.conf') === 0) { continue; }
                if (!is_file($f) || filesize($f) === 0) { continue; }
                $n++;
            }
        }
        return $n;
    }

    /**
     * The sentence the panel shows, composed here rather than in the browser.
     *
     * It was assembled in app.js from `modsecurity_installed && crs_installed`
     * and nothing else, so it could not take account of a tree with no rules
     * in it, and it ignored include_present entirely -- a mode of "on" with
     * our include gone is a blocking WAF filtering no requests, which is
     * exactly what install()'s failure path leaves behind. In PHP it is one
     * sentence, in one place, that a test can hold to the evidence.
     */
    public static function engineClaim(bool $modsec, ?string $crs, int $ruleFiles,
                                       string $mode, bool $managedByUs,
                                       bool $includePresent, string $server = 'Apache'): string
    {
        if (!$modsec) {
            return 'No web application firewall engine is active on this '
                 . 'server. ServerScrub can install and configure ModSecurity '
                 . 'with the OWASP Core Rule Set.';
        }
        if ($crs === null) {
            return 'ModSecurity is installed but no OWASP Core Rule Set was '
                 . 'found, so no rule can match and nothing is being '
                 . 'inspected.';
        }
        if ($ruleFiles === 0) {
            return 'ModSecurity is installed and a rule set directory exists ('
                 . $crs . ') but it holds NO RULE FILES, so nothing is being '
                 . 'inspected, nothing is being logged and nothing is being '
                 . 'blocked. This is not protection.';
        }
        if ($managedByUs && !$includePresent) {
            return 'ModSecurity is installed with ' . $ruleFiles . ' rule file(s), '
                 . 'but our configuration is NOT included by ' . $server . ', so the mode '
                 . 'shown is not in force and no request is being filtered. '
                 . 'Re-apply the mode to write the include.';
        }
        if ($mode === 'on') {
            return 'ModSecurity is enforcing the OWASP Core Rule Set ('
                 . $ruleFiles . ' rule file(s))' . ($server === 'nginx' ? ' in nginx' : '') . '.';
        }
        if ($mode === 'detectiononly') {
            return 'THE WAF IS ONLY WATCHING, NOT BLOCKING: ModSecurity logs matches against '
                 . $ruleFiles . ' rule file(s) and is not blocking them. Only ServerScrub\'s own '
                 . 'critical rules (the PEAR installer, ../ in template parameters) still block. '
                 . 'Switch the mode to Blocking to enforce the rule set.';
        }
        if ($mode === 'off') {
            return 'ModSecurity is installed with ' . $ruleFiles . ' rule '
                 . 'file(s), and the rule engine is OFF: nothing is being '
                 . 'inspected.';
        }
        // currentMode() could not read a mode. That is not "detection only".
        return 'ModSecurity is installed with ' . $ruleFiles . ' rule file(s), '
             . 'but the rule engine mode could not be read from its '
             . 'configuration, so what it is doing with them is unknown.';
    }

    private static function modsecPresent(): bool
    {
        if (self::server() === 'nginx') { return self::nginxModule()['loaded']; }
        // cPanel/EA4 ships it as ea-apache24-mod_security2; the module file is
        // the reliable signal because the package name differs per platform.
        foreach ([
            '/etc/apache2/modules/mod_security2.so',
            '/usr/lib64/httpd/modules/mod_security2.so',
            '/usr/lib/apache2/modules/mod_security2.so',
        ] as $p) {
            if (file_exists(self::$root . $p)) { return true; }
        }
        if (self::$root !== null) { return false; }
        $o = (string)@shell_exec('httpd -M 2>/dev/null || apache2ctl -M 2>/dev/null');
        return stripos($o, 'security2_module') !== false;
    }

    private static function modsecVersion(): ?string
    {
        if (self::server() === 'nginx') {
            $v = self::nginxModule()['libmodsecurity'];
            return preg_match('/^[0-9][0-9.]*$/', $v) ? $v : null;
        }
        foreach (['/etc/apache2/conf.d/modsec/modsecurity.conf',
                  '/etc/httpd/conf.d/mod_security.conf'] as $f) {
            if (is_readable($f)) {
                if (preg_match('/ModSecurity\s+v?([\d.]+)/i', (string)@file_get_contents($f), $m)) {
                    return $m[1];
                }
            }
        }
        /* rpm's EXIT CODE, and a shape check on what it printed.
         *
         * `rpm -q` prints "package ea-apache24-mod_security2 is not installed"
         * on STDOUT and exits 1. `2>/dev/null` redirects the wrong stream, the
         * exit code was never looked at, and that sentence was returned as the
         * version -- so the panel rendered "ModSecurity  installed package
         * ea-apache24-mod_security2 is not installed" as a version field. Any
         * command whose stdout is passed through as a value needs its exit
         * code checked and its output shaped; this one needed both. */
        $out = [];
        $rc  = 0;
        @exec('rpm -q --qf "%{VERSION}" ea-apache24-mod_security2 2>/dev/null',
              $out, $rc);
        $o = trim(implode('', $out));
        if ($rc === 0 && $o !== '' && preg_match('/^[0-9][0-9A-Za-z._-]*$/', $o)) {
            return $o;
        }
        // Present, version unknown. Saying "installed" is honest; saying rpm's
        // error message is not.
        return null;
    }

    /**
     * Where the OWASP CRS rule files are, or null when none are installed.
     *
     * Public because WAF::getRuleCategories() reports category counts read
     * from these files. It used to return a hardcoded array of sixteen
     * categories with exact rule counts and Active/Disabled flags, which
     * rendered identically on a server with CRS 4.7.0, with CRS 3.x and with
     * no CRS at all.
     */
    public static function crsPath(): ?string
    {
        /* The override wins outright, and only a tree that is really there is
         * returned -- a test that silently fell through to the system CRS
         * would be asserting against whatever the host happens to have.
         *
         * setConfDir() and setIncludeDir() exist so the write paths can be
         * exercised off /etc; this one was missing, so the category feature
         * could only be tested on a machine with NO system CRS -- and every
         * machine that resembles a cPanel server has one, at the vendor path
         * tried first below. That is the same shape as the scan_types test
         * defect, and it is why 13 assertions failed on the live-WAF image. */
        if (self::$crsPathOverride !== null) {
            return is_file(self::$crsPathOverride . '/crs-setup.conf')
                ? self::$crsPathOverride : null;
        }
        foreach ([
            // The vendor tree first, deliberately: on a cPanel server that is
            // the one Apache loads, so it is the one whose rules are live.
            self::$root . '/etc/apache2/conf.d/modsec_vendor_configs/OWASP3/crs-setup.conf',
            self::$root . '/etc/httpd/modsecurity.d/owasp-crs/crs-setup.conf',
            self::confDir() . '/coreruleset/crs-setup.conf',
        ] as $p) {
            if (is_file($p)) { return dirname($p); }
        }
        return null;
    }

    /**
     * The CRS version of the tree at $dir.
     *
     * Public because WAF::getRuleCategories() reports the version beside
     * counts read from that same tree, and its own getCRSVersion() looks at a
     * different path entirely -- so the panel could show counts from one
     * ruleset and a version from another, or "Not installed" beside 214 rules.
     */
    public static function crsVersion(string $dir): string
    {
        $f = $dir . '/crs-setup.conf';
        $body = is_readable($f) ? (string) @file_get_contents($f) : '';

        /* What CRS 4.7.0 actually writes, on one line, is
         *
         *     #    ver:'OWASP_CRS/4.7.0',\
         *
         * so "ver" comes BEFORE the name and the number follows a slash. The
         * pattern here expected the opposite order and matched nothing against
         * the real file: a tree we installed ourselves survived on the
         * .crs-version marker installCrs() writes, and any tree we did not
         * install -- cPanel's vendor OWASP3 tree, a distro package, a
         * hand-installed one -- reported "unknown", which the panel rendered
         * as the literal "vunknown".
         *
         * Both orders are tried, because the 3.x files write
         * "# OWASP_CRS ver.3.3.4" and some packagers rewrite the header. The
         * capture starts on a digit either way: `.*?([\d.]+)` used to take the
         * separator with it and read ".4.7.0". */
        foreach (['#OWASP_CRS/(\d[\d.]*)#',
                  '#OWASP_CRS.*?ver[^\d\n]*(\d[\d.]*)#i'] as $re) {
            if ($body !== '' && preg_match($re, $body, $m)) {
                return rtrim($m[1], '.');
            }
        }
        return is_file($dir . '/.crs-version')
            ? trim((string)@file_get_contents($dir . '/.crs-version'))
            : 'unknown';
    }

    public static function currentMode(): string
    {
        $f = self::confDir() . '/serverscrub-waf.conf';
        if (is_readable($f)) {
            $c = (string)@file_get_contents($f);
            if (preg_match('/^\s*SecRuleEngine\s+(\w+)/mi', $c, $m)) {
                return strtolower($m[1]);   // on | detectiononly | off
            }
        }
        return 'unknown';
    }

    /** Tests only: a directory standing in for / when looking for Apache. */
    private static $root = null;
    public static function setRoot(?string $dir): void { self::$root = $dir; }

    private static function apacheFlavour(): ?string
    {
        $r = (string) self::$root;
        // EasyApache 4 only on cPanel. install.sh creates
        // /etc/apache2/conf.d/modsec_vendor_configs wherever it finds a
        // ModSecurity config, so on plain httpd that folder exists too, and an
        // include written there is never read (testlinux, 16 Dec: "WAF active",
        // and a PEAR installer request answered 200).
        if (is_dir("$r/etc/apache2/conf.d") && is_dir("$r/usr/local/cpanel")) { return 'ea4'; }   // cPanel
        if (is_dir("$r/etc/httpd/conf.d"))    { return 'httpd';    }  // RHEL
        if (is_dir("$r/etc/apache2/conf-available")) { return 'debian'; }
        if (is_dir("$r/etc/apache2/conf.d"))  { return 'ea4';      }  // EasyApache without the cPanel tree
        return null;
    }

    /**
     * Is there an Apache to load ModSecurity into? Its layout AND its binary:
     * the WAF needs Apache, and ServerScrub never installs a web server
     * (Shakaal 1, 16 Dec: with no Apache the panel offered the engine, and
     * installing it pulled in apache2-bin before failing).
     */
    private static function apachePresent(): bool
    {
        if (self::apacheFlavour() === null) { return false; }
        foreach (['/usr/sbin/httpd', '/usr/sbin/apache2', '/usr/local/apache/bin/httpd'] as $b) {
            if (is_file(self::$root . $b)) { return true; }
        }
        return false;
    }

    /**
     * The distribution's own rule set (Debian and Ubuntu: modsecurity-crs).
     * Apache refuses a second copy of the same rules, so ServerScrub's WAF is
     * not enabled beside it (4.41.1).
     */
    private static function distroCrs(): ?string
    {
        foreach (['/usr/share/modsecurity-crs/rules', '/etc/modsecurity/crs/rules'] as $d) {
            $g = @glob(self::$root . $d . '/*.conf');
            if ($g) { return self::$root . $d; }
        }
        return null;
    }

    /** Why the engine cannot be offered here, or '' when it can. */
    private static function notAvailable(): string
    {
        if (self::server() === 'nginx') { return self::nginxNotAvailable(); }
        if (!self::apachePresent()) {
            return 'The WAF is not available on this server: it needs Apache or nginx, and neither is '
                 . 'installed. ServerScrub does not install a web server. The rest of ServerScrub works.';
        }
        if (self::distroCrs() !== null && !is_file(self::confDir() . '/serverscrub-waf.conf')) {
            return 'ModSecurity and the distribution\'s rule set (the modsecurity-crs package) are '
                 . 'installed and in use. ServerScrub\'s WAF is not enabled beside it, because Apache '
                 . 'refuses two copies of the same rules. Running both is not supported yet; no release is promised. Apache is left as it is.';
        }
        return '';
    }

    private static function pkgManager(): ?string
    {
        foreach (['dnf', 'yum', 'apt-get'] as $p) {
            if (trim((string)@shell_exec('command -v ' . $p . ' 2>/dev/null')) !== '') { return $p; }
        }
        return null;
    }

    // ── Install ──────────────────────────────────────────────────────────────

    /**
     * @return array{success:bool,steps:array,error?:string}
     */
    public static function install(): array
    {
        $steps = [];
        $ok = static function (string $m) use (&$steps) { $steps[] = ['ok' => true,  'message' => $m]; };
        $no = static function (string $m) use (&$steps) { $steps[] = ['ok' => false, 'message' => $m]; };

        $why = self::notAvailable();
        if ($why !== '') {
            return ['success' => false, 'steps' => $steps, 'error' => $why];
        }
        // On nginx the module is already built (notAvailable() refused
        // otherwise) and nothing below installs a package.
        $pm = self::server() === 'nginx' ? 'none' : self::pkgManager();
        if ($pm === null) {
            return ['success' => false, 'steps' => $steps,
                    'error' => 'No supported package manager (dnf/yum/apt-get) found.'];
        }

        // 1. ModSecurity. On nginx the module is built by the installer
        //    (backend/install/nginx-waf.sh); notAvailable() above has already
        //    refused if it is not loaded, so there is nothing to install here.
        if (self::server() === 'nginx') {
            $ok('ModSecurity ' . (self::modsecVersion() ?? '3') . ' module loaded into nginx '
                . self::nginxModule()['nginx_version']);
        } elseif (self::modsecPresent()) {
            $ok('ModSecurity already installed — leaving it alone');
        } else {
            $pkg = self::apacheFlavour() === 'ea4' ? 'ea-apache24-mod_security2'
                 : ($pm === 'apt-get' ? 'libapache2-mod-security2' : 'mod_security');
            @exec(sprintf('%s install -y %s 2>&1', $pm, escapeshellarg($pkg)), $o, $c);
            if ($c !== 0 || !self::modsecPresent()) {
                return ['success' => false, 'steps' => $steps,
                        'error' => 'Could not install ' . $pkg . ': ' . implode(' ', array_slice($o, -3))];
            }
            $ok('Installed ' . $pkg);
        }

        // 2. OWASP CRS
        $crs = self::crsPath();
        if ($crs !== null) {
            /* "Already present" was accepted without being read. The
             * production tree was already present AND already defined 913100
             * twice, so every install and every mode change after 6 Oct wrote
             * a config that Apache could not parse, and the installer said
             * the ruleset was fine. */
            $dups = self::duplicateRuleIds($crs);
            if ($dups) {
                $no('The OWASP CRS tree at ' . $crs . ' defines the same rule id more than once');
                return ['success' => false, 'steps' => $steps,
                        'error' => 'The OWASP CRS tree already at ' . $crs . ' is corrupt: it '
                                 . 'defines the same rule id more than once, which Apache refuses '
                                 . 'with "Found another rule with the same id" — so no config was '
                                 . 'written and nothing was reloaded. Duplicates: '
                                 . self::describeDuplicates($dups) . '. Move that directory aside '
                                 . 'and run the install again to fetch a clean copy.'];
            }
            $ok('OWASP CRS already present at ' . $crs . ' — no duplicate rule ids');
        } else {
            $r = self::installCrs();
            if (!$r['success']) {
                return ['success' => false, 'steps' => $steps, 'error' => $r['error']];
            }
            $ok('Installed OWASP CRS ' . self::CRS_VERSION);
            $crs = self::crsPath();
        }

        // 3. Our config, in the mode the operator chose. DetectionOnly only on
        //    a server that never had one: this wrote DetectionOnly over every
        //    chosen mode, and prod sat in it after each install (4.40.4).
        $keep = self::modeToKeep();
        $cap  = ['on' => 'On', 'detectiononly' => 'DetectionOnly', 'off' => 'Off'][$keep];
        $r = self::writeConfig($cap, $crs);
        if (!$r['success']) {
            return ['success' => false, 'steps' => $steps, 'error' => $r['error']];
        }
        $ok('Wrote ServerScrub WAF config (' . $cap . ')');

        // 4. Validate BEFORE reloading. A bad include would otherwise take
        //    the web server down on restart, and with it every site on it.
        $srv = self::server() === 'nginx' ? 'nginx' : 'Apache';
        if ($srv === 'nginx') { $v = self::validateNginx(); } else { $v = self::validateApache(); }
        if (!$v['ok']) {
            self::disableConfig();
            // "Could not check" is not "checked and rejected". Saying the
            // second when the first happened sends the operator looking for a
            // syntax error that no program has ever reported.
            return ['success' => false, 'steps' => $steps,
                    'error' => ($v['ran']
                        ? $srv . ' rejected the configuration, so it was removed and '
                          . 'nothing was reloaded: '
                        : 'No ' . $srv . ' syntax check could be run, so the configuration was '
                          . 'removed and nothing was reloaded rather than arming a WAF this '
                          . 'server cannot be asked about: ') . $v['output']];
        }
        $ok($srv . ' configuration validated');

        // Said only if it happened: a reload that failed leaves the old
        // configuration running, which is not "WAF active".
        if (self::reloadServer()) {
            $ok($srv . ' reloaded — WAF active in ' . $cap);
        } elseif ($srv === 'nginx') {
            self::disableConfig();
            return ['success' => false, 'steps' => $steps,
                    'error' => 'nginx accepted the configuration (nginx -t) but did not take it on reload, '
                             . 'so the WAF is not running; its switch was removed again. See the nginx error log.'];
        } else {
            $no($srv . ' did not reload: the WAF takes effect at its next reload or restart');
        }

        Database::setSetting('waf_managed', '1');
        Database::setSetting('waf_mode', $keep);
        return ['success' => true, 'steps' => $steps,
                'note' => $keep === 'detectiononly'
                    ? 'Running in DetectionOnly: the rule set logs and does not block; ServerScrub\'s own '
                      . 'critical rules still block. Review the audit log, then switch to blocking.'
                    : 'Running in the mode chosen before: ' . $cap . '.'];
    }

    /**
     * Every ModSecurity rule id that is defined more than once in a CRS tree.
     *
     * ── WHY THIS EXISTS ──────────────────────────────────────────────────────
     *
     * On the production server /etc/serverscrub/waf/coreruleset held TWO
     * definitions of rule 913100. Apache refused the whole configuration:
     *
     *     AH00526: Syntax error on line 56 of REQUEST-913-SCANNER-DETECTION.conf
     *     ModSecurity: Found another rule with the same id
     *
     * so the WAF had not loaded once since 6 Oct while the panel reported it
     * armed. A clean re-extraction of the identical 4.7.0 tarball parsed
     * fine — the tree was the fault, not the ruleset, and installCrs()
     * extracted over whatever was already there and assumed it had worked.
     *
     * One duplicate id anywhere in the tree costs every site on the server at
     * the next Apache restart, so it is worth reading the files to find out.
     *
     * ── BOUNDS ───────────────────────────────────────────────────────────────
     *
     * Deliberately not a walk: rules/*.conf one level down plus the two setup
     * files, at most $maxFiles of them, and nothing over 4 MB is read. CRS
     * 4.7.0 is ~35 files of ~40 KB. confDir() is under /etc and this must not
     * become able to read an arbitrary tree on a 132-account box.
     *
     * Commented-out lines are stripped first: CRS ships example rules in
     * comments, and counting those would reject a perfectly good ruleset.
     *
     * @return array<string,array<int,string>> id => the files defining it
     */
    public static function duplicateRuleIds(string $dir, int $maxFiles = 400): array
    {
        $seen = self::collectRuleIds(self::crsRuleFiles($dir, $maxFiles));

        $dups = [];
        foreach ($seen as $id => $where) {
            // Counted BEFORE de-duplicating the file names: the production
            // fault was one id in two files, but the same id twice inside one
            // file is the identical error from Apache, and uniquing first
            // hides it.
            if (count($where) > 1) { $dups[(string) $id] = array_values(array_unique($where)); }
        }
        return $dups;
    }

    /**
     * The rule files in one CRS tree: exactly what the generated config
     * includes, and nothing else.
     *
     * rules/*.conf one level down plus the setup files. A leftover that does
     * not end in .conf is not loaded by Apache, so it is not a second
     * definition of anything -- reporting it would refuse an install over a
     * file Apache never reads.
     *
     * @return string[]
     */
    private static function crsRuleFiles(string $dir, int $maxFiles = 400): array
    {
        $files = glob($dir . '/rules/*.conf') ?: [];
        foreach (['crs-setup.conf', 'REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf'] as $extra) {
            if (is_file($dir . '/' . $extra)) { $files[] = $dir . '/' . $extra; }
        }
        sort($files);
        return array_slice($files, 0, $maxFiles);
    }

    /**
     * id => the files that define it, across the given files.
     *
     * Comment lines are stripped first: CRS ships example rules commented out,
     * and counting those would condemn a perfectly good ruleset. Nothing over
     * 4 MB is read, because this runs on a production box.
     *
     * @param string[] $files
     * @return array<string,array<int,string>>
     */
    private static function collectRuleIds(array $files, bool $fullPaths = false): array
    {
        $seen = [];
        foreach ($files as $f) {
            $size = @filesize($f);
            if ($size === false || $size > 4194304) { continue; }
            $body = preg_replace('/^[ \t]*#.*$/m', '', (string) @file_get_contents($f));
            if (!preg_match_all('/(?:^|[,"\s])id:[\'"]?(\d+)/m', (string) $body, $m)) { continue; }
            foreach ($m[1] as $id) {
                $seen[$id][] = $fullPaths ? $f : basename($f);
            }
        }
        return $seen;
    }

    /**
     * Where else on this host a ModSecurity ruleset might be loaded from.
     *
     * Not a search: a fixed list of the places the platforms we support put
     * one, so this cannot turn into a walk of /etc on a 132-account box. One
     * level of subdirectory under the cPanel vendor directory, because that is
     * how cPanel stores a vendor ruleset (modsec_vendor_configs/<vendor>/).
     *
     * @return string[] globs
     */
    const FOREIGN_RULE_GLOBS = [
        '/etc/apache2/conf.d/modsec_vendor_configs/*/*.conf',
        '/etc/apache2/conf.d/modsec_vendor_configs/*/rules/*.conf',
        '/etc/httpd/modsecurity.d/*.conf',
        '/etc/httpd/modsecurity.d/*/*.conf',
        '/etc/httpd/modsecurity.d/*/rules/*.conf',
        '/etc/modsecurity/*.conf',
        '/etc/apache2/modsecurity.d/*.conf',
    ];

    /**
     * Where to look for a second ModSecurity ruleset, overridable.
     *
     * The same seam as setCrsPath() and Scanner::setCpanelUsersDir(), and for
     * the same reason: four tests in a row have been written on a bare
     * developer machine and then failed on the container that is deliberately
     * shaped like a cPanel server, because the thing they assumed was absent
     * is exactly what a real server has. A test that needs "no other ruleset
     * on this host" can now say so -- setForeignRuleGlobs([]) -- instead of
     * depending on the machine it runs on.
     *
     * An empty array means look nowhere, and duplicateIdExplanation() reports
     * what it searched, so an operator still sees that nothing was searched
     * rather than that nothing was found.
     */
    private static ?array $foreignGlobs = null;

    public static function setForeignRuleGlobs(?array $globs): void
    {
        self::$foreignGlobs = $globs;
    }

    /** @return string[] */
    public static function foreignRuleGlobs(): array
    {
        return self::$foreignGlobs ?? self::FOREIGN_RULE_GLOBS;
    }

    /**
     * Rule ids that OUR tree defines and some OTHER ruleset on this host
     * defines too.
     *
     * ── WHY ──────────────────────────────────────────────────────────────────
     *
     * duplicateRuleIds() checks a tree against itself. It cannot see a second
     * CRS that Apache already loads from somewhere else, and cPanel ships a
     * vendor ruleset, so that configuration is one to expect on a customer's
     * server. Both trees are individually valid; loaded together Apache says
     *
     *     AH00526: Syntax error on line 818 of .../crs-setup.conf:
     *     ModSecurity: Found another rule with the same id
     *
     * and refuses the whole configuration -- which sends the operator looking
     * for the fault inside our tree, where there is none. This is what the
     * message needs in order to be actionable.
     *
     * The rollback is what keeps the server safe; this is only about saying
     * something true about why. It is best-effort by nature: it reads a fixed
     * list of locations, not Apache's resolved configuration, so a ruleset
     * included from somewhere unusual will not be found. Callers must say so
     * rather than implying our tree is clean when they did not look everywhere
     * -- see duplicateIdExplanation().
     *
     * @return array<string,array<int,string>> id => the foreign files defining it
     */
    public static function foreignRuleIdCollisions(string $ourDir, int $maxFiles = 600): array
    {
        $ours = self::collectRuleIds(self::crsRuleFiles($ourDir));
        if (!$ours) { return []; }

        $ourReal = realpath($ourDir);
        $confReal = realpath(self::confDir());

        $foreign = [];
        foreach (self::foreignRuleGlobs() as $glob) {
            foreach (glob($glob) ?: [] as $f) {
                $real = realpath($f);
                if ($real === false) { continue; }
                // Never count our own tree, or anything else under our own
                // config directory, as a foreign definition.
                if ($ourReal !== false && strpos($real, $ourReal) === 0) { continue; }
                if ($confReal !== false && strpos($real, $confReal) === 0) { continue; }
                $foreign[$real] = true;
                if (count($foreign) >= $maxFiles) { break 2; }
            }
        }
        if (!$foreign) { return []; }

        $theirs = self::collectRuleIds(array_keys($foreign), true);

        $clash = [];
        foreach ($theirs as $id => $where) {
            if (isset($ours[(string) $id])) {
                $clash[(string) $id] = array_values(array_unique($where));
            }
        }
        ksort($clash);
        return $clash;
    }

    /**
     * The sentence to add when Apache has refused a config for a duplicate
     * rule id. Says which other ruleset defines it, or says plainly that it
     * could not be identified and where it looked -- "could not find it" must
     * not read as "our tree is at fault".
     */
    public static function duplicateIdExplanation(?string $crsDir = null): string
    {
        $dir = $crsDir ?? self::crsPath();
        if ($dir === null) { return ''; }

        $clash = self::foreignRuleIdCollisions($dir);
        if ($clash) {
            $parts = [];
            foreach (array_slice($clash, 0, 5, true) as $id => $where) {
                $parts[] = $id . ' (also defined in ' . implode(', ', $where) . ')';
            }
            return ' ANOTHER MODSECURITY RULESET ON THIS SERVER DEFINES THE SAME RULE ID: '
                 . implode('; ', $parts)
                 . (count($clash) > 5 ? ' and ' . (count($clash) - 5) . ' more' : '')
                 . '. Each ruleset is valid on its own; Apache cannot load both, because a '
                 . 'rule id has to be unique across the whole configuration. Disable one of '
                 . 'them -- on cPanel, the vendor ruleset is switched off in WHM > '
                 . 'ModSecurity Vendors -- and set the mode again. Nothing in '
                 . $dir . ' defines an id twice.';
        }

        $dups = self::duplicateRuleIds($dir);
        if ($dups) {
            return ' The tree at ' . $dir . ' itself defines the same id more than once: '
                 . self::describeDuplicates($dups) . '.';
        }

        return ' Apache reports a duplicate rule id, and the tree at ' . $dir
             . ' defines each of its own ids exactly once, so the second definition is in a '
             . 'ruleset this check could not identify. It looked in: '
             . implode(', ', self::foreignRuleGlobs()) . '. A second OWASP CRS loaded by '
             . 'Apache is the usual cause (cPanel ships a vendor ruleset); `apachectl -t` '
             . 'names the file it was reading when it stopped.';
    }

    /** "913100 (REQUEST-913-...conf, REQUEST-913-...conf)" for each duplicate. */
    private static function describeDuplicates(array $dups): string
    {
        $parts = [];
        foreach ($dups as $id => $where) {
            $parts[] = $id . ' (' . implode(', ', $where) . ')';
        }
        return implode('; ', $parts);
    }

    /**
     * Download, stage, check, then swap the CRS tree into place.
     *
     * It used to extract straight into confDir() over whatever was there and
     * report success without looking at the result. Two things follow from
     * that, and both happened: tar MERGES over an existing tree, so a renamed
     * or removed rule file from a previous version stays behind next to the new
     * one — which is how one tree came to define 913100 twice — and a failed
     * or partial download replaced a working ruleset with a broken one.
     *
     * So: a fresh staging directory per attempt, a duplicate-id check on the
     * staged tree BEFORE it goes anywhere near Apache, an atomic rename into
     * place (replacing, never merging), the previous tree kept aside until the
     * new one is known good, and — when our config already points at the tree,
     * so a syntax check is actually a check of it — `apachectl -t` with the
     * swap undone if Apache says no.
     */
    private static function installCrs(): array
    {
        $dir = self::confDir();
        @mkdir($dir, 0750, true);
        $target = $dir . '/coreruleset';

        $stage = $dir . '/.crs-stage-' . getmypid() . '-' . substr(sha1(uniqid('', true)), 0, 8);
        if (!@mkdir($stage, 0750, true)) {
            return ['success' => false, 'error' => 'Could not create a CRS staging directory at ' . $stage];
        }
        $rmStage = static function () use ($stage) { @exec('rm -rf ' . escapeshellarg($stage)); };

        $tgz = $stage . '/crs.tar.gz';
        $url = sprintf(self::CRS_URL, self::CRS_VERSION);

        @exec(sprintf('curl -fsSL --max-time 120 -o %s %s 2>&1',
              escapeshellarg($tgz), escapeshellarg($url)), $o, $c);
        if ($c !== 0 || !is_file($tgz) || filesize($tgz) < 10000) {
            $rmStage();
            return ['success' => false, 'error' => 'Could not download OWASP CRS: ' . implode(' ', $o)];
        }

        @exec(sprintf('tar -xzf %s -C %s 2>&1', escapeshellarg($tgz), escapeshellarg($stage)), $o2, $c2);
        if ($c2 !== 0) {
            $rmStage();
            return ['success' => false, 'error' => 'Could not extract CRS: ' . implode(' ', $o2)];
        }
        @unlink($tgz);

        $extracted = glob($stage . '/coreruleset-*');
        if (!$extracted || !is_dir($extracted[0])) {
            $rmStage();
            return ['success' => false, 'error' => 'CRS archive had unexpected contents'];
        }
        $tree = $extracted[0];

        // crs-setup.conf.example must be copied to crs-setup.conf — CRS ships
        // the example so a package upgrade cannot overwrite local edits.
        if (is_file($tree . '/crs-setup.conf.example') && !is_file($tree . '/crs-setup.conf')) {
            @copy($tree . '/crs-setup.conf.example', $tree . '/crs-setup.conf');
        }
        @file_put_contents($tree . '/.crs-version', self::CRS_VERSION);

        // Does the staged tree even look like CRS? 4.7.0 ships ~35 rule files.
        $ruleFiles = glob($tree . '/rules/*.conf') ?: [];
        if (count($ruleFiles) < 10) {
            $rmStage();
            return ['success' => false,
                    'error' => 'The extracted CRS tree has only ' . count($ruleFiles)
                             . ' rule file(s), so it was not installed. Nothing was changed.'];
        }

        // The 7 Nov check. Done on the staged tree, so a corrupt extraction
        // never reaches the directory Apache reads.
        $dups = self::duplicateRuleIds($tree);
        if ($dups) {
            $rmStage();
            return ['success' => false,
                    'error' => 'The extracted CRS tree defines the same rule id more than once, '
                             . 'which Apache refuses with "Found another rule with the same id" '
                             . 'and which takes every site on this server down at its next '
                             . 'restart. It was NOT installed and nothing was changed. Duplicates: '
                             . self::describeDuplicates($dups)];
        }

        // Swap, never merge. tar extracting over a live tree is what left two
        // copies of 913100 behind.
        $old = null;
        if (is_dir($target)) {
            $old = $target . '.replaced-' . time();
            if (!@rename($target, $old)) {
                $rmStage();
                return ['success' => false,
                        'error' => 'Could not move the existing CRS tree aside to ' . $old
                                 . ', so the new one was not installed. Nothing was changed.'];
            }
        }
        if (!@rename($tree, $target)) {
            if ($old !== null) { @rename($old, $target); }
            $rmStage();
            return ['success' => false,
                    'error' => 'Could not move the new CRS tree into ' . $target
                             . '. The previous tree was put back.'];
        }
        $rmStage();

        /* If our config already includes this tree then a syntax check is a
         * check OF this tree, and it is worth the seconds it costs. During a
         * first install the config does not exist yet, so there is nothing for
         * apachectl to read it from -- install() validates after writeConfig()
         * and rolls back there. */
        if (is_file(self::confDir() . '/serverscrub-waf.conf')) {
            if (self::server() === 'nginx') { $v = self::validateNginx(); } else { $v = self::validateApache(); }
            if ($v['ran'] && !$v['ok']) {
                /* Explained BEFORE the swap is undone, while the tree Apache
                 * objected to is still on disk to be read. A new CRS colliding
                 * with a ruleset the host already loads is the likeliest
                 * failure here -- cPanel ships a vendor ruleset -- and it is
                 * the one whose raw message points at the wrong file. */
                $extra = stripos((string) $v['output'], 'same id') !== false
                    ? self::duplicateIdExplanation($target) : '';
                @exec('rm -rf ' . escapeshellarg($target));
                if ($old !== null) { @rename($old, $target); }
                return ['success' => false,
                        'error' => 'Apache rejected the configuration with the new CRS tree, so '
                                 . 'the previous one was put back: ' . $v['output'] . $extra];
            }
        }

        if ($old !== null) { @exec('rm -rf ' . escapeshellarg($old)); }
        return ['success' => true, 'rule_files' => count($ruleFiles)];
    }

    /** Write our include, and reference it from Apache. */
    /**
     * How much of a request the WAF inspects (SERV-148).
     *
     * ModSecurity 2 on cPanel (EA4) and on EL8 has no PCRE JIT, and several
     * CRS 4.7 rules cost roughly the square of a field's length. With the old
     * limits (10 MB of form data inspected), on AlmaLinux 8, mod_security
     * 2.9.6, our ruleset: a 455 KB form body took 15-26 s and a 455 KB
     * single value more than 60 s; a 455 KB text field in a multipart upload
     * more than 70 s. Each one holds an Apache worker and a CPU for that
     * long, and anyone can send them -- no login needed.
     *
     * Bounded now, measured on the same box (every crafted body 0.65 s or
     * less, 455 KB and 2.1 MB):
     *  - form/JSON bodies: read to MULTIPART_TEXT_CAP (30101, ProcessPartial
     *    past it); the WHOLE body still reaches the site, so no save is
     *    refused for its size. Cutting at BODY_CAP instead let anything
     *    behind 20 KB of padding pass every rule (Shakaal 4.42.1 #74);
     *  - uploads (multipart): files up to 128 MB, and MULTIPART_TEXT_CAP
     *    (10 MB, as before SERV-148) of form text. ModSecurity 2 cannot
     *    inspect part of a multipart body (a truncated one is a parse error:
     *    the upload failed with 500), so an upload with more text, or one it
     *    cannot parse, is refused (413) in Blocking mode and logged in
     *    Watching mode. SERV-148 set this to 32 KB and refused in every mode:
     *    a classic-editor save with a multipart field plugin, or a ticket
     *    with an attachment and a long message, got 400/413 even in Watching
     *    (Shakaal 4.42.1 #71).
     *  - past BODY_CAP bytes of form data, any body: the CRS attack rules
     *    930-944 stand down for the request (30104, 30107), quadratic in a
     *    field's length (#73, 455 KB = 106 s); by rule range, not target
     *    removal, which cost 12 s on 9990 fields (#76). libinjection
     *    (30105/30106) and our traversal+shell (30108) and PHP-tag (30114)
     *    rules read every field instead. JSON is parsed up to 2 MB (30141);
     *    past that it cannot be checked and 30144 refuses it (#77). Floods
     *    -- runs of "&", > 25000 fields, > 1000 fields with > 1 MB, a name
     *    > 1 KB -- are refused first (30140/30116/30143/30142+30117).
     *    Exact editor saves excuse the page field from XSS checks only
     *    (30145/30148/30149, #79/#81). No rule
     *    trusts a cookie (#75). Every 10 MB shape measured: 1.4 s or less,
     *    but bare "&" x 10 MB, which ModSecurity splits into ten million
     *    fields before phase 2 (1.2-3.3 s with no rule loaded).
     *  - regexes: SecPcreMatchLimit / Recursion 1500, ModSecurity's own
     *    built-in default, set explicitly so a build without it is bounded.
     */
    const BODY_CAP = 16384;

    /**
     * OWASP rules outside the XSS family that refused ordinary Elementor and
     * block-editor page content (Shakaal 4.42.1 #79, measured in Docker on
     * Elementor/Elementor Pro and Gutenberg request shapes). Excused only on
     * the page field of an exact editor save (30145/30148/30149, #81).
     */
    const EDITOR_FP_RULES = ['932370', '934100'];
    // SERV-184: two more that refuse ordinary Elementor saves, on Elementor's
    // page field only (its JSON, not Gutenberg's HTML). 942190 reads the JSON
    // "field_type":"select" of any form widget as SQL ("select"), 932130 reads
    // text such as <p>(416) 555-0101</p> as a shell expression (">(...)"). A
    // Pro popup with a form and a page with a phone number were refused in
    // Blocking mode. SQL injection in that field is still read by
    // libinjection (30150), shell commands by 30108, PHP code by 30114.
    const ELEMENTOR_FP_RULES = ['932130', '942190'];
    // #82: OWASP libinjection SQLi read a quoted link in block HTML
    // (<a href="/x/">) as SQL. Gutenberg's page field only; our 30151 reads it instead.
    // 942240 cannot finish on a page of a few dozen paragraphs ("PCRE limits
    // exceeded"): it checked nothing and wrote an error for every save.
    const GUTENBERG_FP_RULES = ['942100', '942240'];
    const MULTIPART_TEXT_CAP = 10485760;
    const CAP_MIN = 8192;
    const CAP_MAX = 10485760;

    /** @return array{body:int,multipart_text:int,uploads:int,text:string} */
    public static function inspectionLimits(): array
    {
        $clamp = function (string $key, int $def): int {
            $v = (int) Database::setting($key, (string) $def);
            return max(self::CAP_MIN, min(self::CAP_MAX, $v));
        };
        $body = $clamp('waf_body_cap', self::BODY_CAP);
        $mp   = max($body, $clamp('waf_multipart_text_cap', self::MULTIPART_TEXT_CAP));
        $kb = function (int $b): string { return (int) round($b / 1024) . ' KB'; };
        return ['body' => $body, 'multipart_text' => $mp, 'uploads' => 134217728,
                'text' => 'What the WAF checks: URLs, headers and cookies in full; form bodies up to '
                        . '2048 KB, and up to ' . $kb($mp) . ' in a save from the WordPress editors (Elementor, the '
                        . 'classic editor, menus; a larger form body elsewhere is refused in Blocking mode and '
                        . 'passed unchecked, and logged, in Watching mode); JSON bodies up to '
                        . '2048 KB (a larger one cannot be checked, so it is refused in Blocking mode and '
                        . 'logged in Watching mode); uploads up to 128 MB, with at most ' . $kb($mp) . ' of form '
                        . 'text (an upload with more is refused in Blocking mode and logged in Watching mode, '
                        . 'because its fields cannot be checked). Past ' . $kb($body) . ' of form data the OWASP '
                        . 'attack rules stand down for that request: every field is still checked by '
                        . 'ServerScrub\'s own rules, by libinjection for XSS and SQL injection, and for path '
                        . 'traversal, shell commands and PHP code; the OWASP checks for remote file inclusion, '
                        . 'Java, Node.js and session fixation are not replaced. In an Elementor or block-editor '
                        . 'save (the exact editor request, nothing else) the page content is not checked for '
                        . 'XSS, because pages carry HTML and scripts; it is still checked for PHP code, SQL '
                        . 'injection (in a block-editor save, where SQL words appear as well), path traversal '
                        . 'and shell commands. A body of more than 25000 '
                        . 'fields, of more than 1000 fields with over 1 MB of data, or with a field name over '
                        . '1 KB, is refused in Blocking mode and logged in Watching mode. In our tests these '
                        . 'bounds kept a request under two seconds of WAF time, except a body of millions of '
                        . 'empty fields sent to one of those editor screens, which ModSecurity itself takes up '
                        . 'to about three seconds to split (longer on a busy server) before any rule can run; '
                        . 'the OWASP rules alone held a CPU for over a minute on one '
                        . 'large field.'
                        . (self::server() === 'nginx' ? ' On nginx a form body over ' . $kb($mp) . ' is refused in '
                        . 'Blocking mode and passed unchecked, and logged, in Watching mode, and a large upload is held '
                        . 'in memory while it is checked.' : '')];
    }

    private static function writeConfig(string $mode, ?string $crsDir): array
    {
        @mkdir(self::confDir(), 0750, true);
        $conf = self::confDir() . '/serverscrub-waf.conf';

        /* Fail rather than write a config missing an exclusion. An
         * exclusion silently dropped here means a rule the operator
         * switched off is armed against a live site -- the exact
         * outcome the exclusion was added to prevent. Refusing the
         * mode change is the safe failure. */
        try {
            $excl = WAFExclusions::render();
            $exclEarly = WAFExclusions::renderEarly();
        } catch (Throwable $e) {
            return ['success' => false,
                    'error'   => 'Could not render the WAF rule exclusions, so the '
                                 . 'config was not written: ' . $e->getMessage()];
        }

        $scan = WAFScanBlock::render();
        // SERV-223/249/252/263: the shipped exceptions. The PURGE one needs this
        // server's addresses, read now, so install, update and every mode
        // change pick up an address added since.
        try { $own = WAFScanBlock::serverAddresses(); } catch (Throwable $e) { $own = []; }
        $appExc = WAFAppExceptions::render($own);
        try { $visitor = VisitorBlock::render(); } catch (Throwable $e) {
            $visitor = "    # Visitor blocks (30170-30172): not written: " . str_replace("\n", ' ', $e->getMessage()) . "\n";
        }

        $rules = '';
        if ($crsDir) {
            $rules = "IncludeOptional " . $crsDir . "/crs-setup.conf\n"
                   . "IncludeOptional " . $crsDir . "/rules/*.conf\n";
        }

        $lim = self::inspectionLimits();
        $capBody = $lim['body'];
        // #79/#81: the non-XSS OWASP rules that refused genuine editor HTML,
        // excused on the page field only (see 30145).
        $editorFp = implode(', ', self::EDITOR_FP_RULES);
        $fpCtl = function (string $field): string {
            $o = '';
            foreach (self::EDITOR_FP_RULES as $id) { $o .= ',ctl:ruleRemoveTargetById=' . $id . ';ARGS:' . $field; }
            return $o;
        };
        $fpActions = $fpCtl('actions');
        foreach (self::ELEMENTOR_FP_RULES as $id) { $fpActions .= ',ctl:ruleRemoveTargetById=' . $id . ';ARGS:actions'; }
        $fpContent = $fpCtl('content');
        foreach (self::GUTENBERG_FP_RULES as $id) { $fpContent .= ',ctl:ruleRemoveTargetById=' . $id . ';ARGS:content'; }
        $capMp   = $lim['multipart_text'];
        // Follows the mode (Shakaal 4.42.1 #71): refused in Blocking, logged
        // in Watching. Forcing it in every mode with a 32 KB cap refused
        // ordinary saves. Past the no-files limit ModSecurity does not parse
        // the fields, so in Watching mode such an upload passes unseen -- at
        // 10 MB of form text, not 32 KB. Matched on REQBODY_ERROR, not its
        // message: in DetectionOnly ModSecurity 2.9.6 leaves the message empty.
        $mpAction = 'deny,status:413,log,auditlog';
        // Shakaal 4.42.1 #84: the mark that refuses the error page is set on
        // the LAST link of a chain -- ModSecurity runs a link's setenv as soon
        // as that link matches, and "REQBODY_PROCESSOR is URLENCODED" or
        // "TX:SG_OWN is 1" matches ordinary posts; WordPress's rewrite to
        // index.php then saw REDIRECT_SG_WAF_DENIED and Apache refused every
        // form post to a pretty URL. And only in Blocking: in Watching nothing
        // is refused, so nothing may mark the request as refused.
        $den = $mode === 'On' ? ',setenv:SG_WAF_DENIED=1' : '';
        // SERV-178: no request or response body in the audit log (parts I, J,
        // E and C are gone): a numeric Host header tripped an OWASP rule and
        // every refused request wrote its whole body, about 1 GB per 100 test
        // requests. Headers, rule matches and the verdict stay (A B F H Z),
        // which is all the events page reads. Size capped by WAF::rotateAuditLog().
        $auditLog = self::auditLogTarget();
        // The WordPress editor screens whose saves may exceed 2 MB (#85).
        $edRx = '^/(?:[A-Za-z0-9_-]+/)*wp-admin/(?:admin-ajax|post|nav-menus)\.php(?:\?[^#]*)?$';
        $denBare = $mode === 'On' ? ' "setenv:SG_WAF_DENIED=1"' : '';
        // 30155 in Watching only: the oversized form body is not read, so not
        // split (#85). Never in Blocking, where 30155 refuses it, and where no
        // rule may switch body inspection off (#75).
        $offW = $mode === 'On' ? '' : ',ctl:requestBodyAccess=Off';
        /* The block editor's two save routes, each written twice. A firewall
         * gap was closed here (SERV-188). */
        $gutRule = [
            '30148' => function (string $id, string $len) use ($fpContent): string { return <<<CONF
    SecRule REQUEST_METHOD "@streq POST" \
        "id:{$id},phase:1,pass,nolog,t:none,chain"
        SecRule REQUEST_URI_RAW "@rx ^/(?:[A-Za-z0-9_-]+/)*wp-json/wp/v2/(?!(?:users|comments|settings|plugins|themes|media)/)[a-z0-9_-]+/[0-9]+(?:/autosaves)?/?(?:\?_locale=user)?$" "chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/json" "chain"
        {$len} "setvar:tx.sg_own=1,setvar:tx.sg_editor=1,ctl:ruleRemoveTargetById=941000-941999;ARGS:content{$fpContent}"

CONF;
            },
            '30149' => function (string $id, string $len) use ($fpContent): string { return <<<CONF
    SecRule REQUEST_METHOD "@streq POST" \
        "id:{$id},phase:1,pass,nolog,t:none,chain"
        SecRule REQUEST_URI_RAW "@rx ^/(?:[A-Za-z0-9_-]+/)*(?:index\.php)?\?rest_route=[^&#]*(?:&_locale=user)?$" "chain"
        SecRule REQUEST_FILENAME "@rx ^/(?:[A-Za-z0-9_-]+/)*(?:index\.php)?$" "chain"
        SecRule &ARGS_GET:rest_route "@eq 1" "chain"
        SecRule ARGS_GET:rest_route "@rx ^/wp/v2/(?!(?:users|comments|settings|plugins|themes|media)/)[a-z0-9_-]+/[0-9]+(?:/autosaves)?/?$" "chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/json" "chain"
        {$len} "setvar:tx.sg_own=1,setvar:tx.sg_editor=1,ctl:ruleRemoveTargetById=941000-941999;ARGS:content{$fpContent}"

CONF;
            },
        ];
        $gut = [];
        foreach (['30148' => '30162', '30149' => '30163'] as $gid => $twin) {
            $gut[$gid] = $gutRule[$gid]((string) $gid, 'SecRule REQUEST_HEADERS:Content-Length "@le 2097152"')
                       . $gutRule[$gid]($twin, 'SecRule &REQUEST_HEADERS:Content-Length "@eq 0"');
        }
        $panelApi = str_replace('\\', '/', SG_ROOT) . '/backend/api';
        $body = <<<CONF
# ServerScrub — WAF configuration
# Generated automatically. Change the mode from the dashboard, not here:
# edits are overwritten whenever the mode is changed.

<IfModule security2_module>
    SecRuleEngine {$mode}
    SecRequestBodyAccess On
    SecResponseBodyAccess Off

    # Body limits. Memory is bounded by SecRequestBodyInMemoryLimit -- bodies
    # past 128 KB spool to SecTmpDir -- not by these two, so they are sized
    # for real sites, not as a memory guard.
    #  - 128 MB total: ea-nginx's own default, so the WAF is never the
    #    tighter of the two layers in front of an upload.
    #  - 10 MB without files: page builders (Elementor, Gutenberg) save a
    #    whole page as one JSON/form body. At the old 128 KB every save of a
    #    mid-sized page was rejected with a 413 (usefulblogs.com, 4.37.0).
    #  How much is inspected (SERV-148; WAFInstaller::inspectionLimits()):
    #  without PCRE JIT -- EA4 and EL8 have none -- a 455 KB form took 15-26 s
    #  and a 455 KB value over 60 s, per request, for anyone. Form/JSON bodies
    #  are read to {$capMp} bytes (30101; a cut at 16 KB let one padding field
    #  hide any payload, #74) and delivered whole past that (ProcessPartial);
    #  past {$capBody} bytes the CRS stands down (30104). Uploads keep
    #  128 MB (30102): a truncated multipart body is a parse error, and the
    #  upload failed. Their form text is bounded by the no-files limit (30103).
    SecRequestBodyLimit 134217728
    SecRequestBodyNoFilesLimit {$capMp}
    SecRequestBodyInMemoryLimit 131072
    SecRequestBodyLimitAction ProcessPartial
    SecPcreMatchLimit 1500
    SecPcreMatchLimitRecursion 1500
    SecAction "id:30101,phase:1,pass,nolog,ctl:requestBodyLimit={$capMp}"
    SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^multipart/form-data" \
        "id:30102,phase:1,pass,nolog,ctl:requestBodyLimit=134217728"
    # A form body over 2 MB is refused in phase 1, before ModSecurity splits
    # it (Shakaal 4.42.1 #85): the split runs before any phase-2 rule, and
    # 10 MB of bare "&" -- ten million empty fields -- cost 1.2-3.3 s of
    # httpd CPU alone and 9.6 s under load, unauthenticated, per request.
    # Except the three WordPress editor screens whose saves can be that
    # large (Elementor's admin-ajax.php, the classic editor's post.php, the
    # menu editor); there the split stays, and with it that cost. In
    # Watching nothing is refused: the body is not read, and the log says so.
    # A site excused from it (WAF > Exclusions, rule 30155 with a site or
    # path: an ACF options page, a page builder that is not one of these
    # three) is excused here, before it (4.42.2).
{$exclEarly}    SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*application/x-www-form-urlencoded" \
        "id:30155,phase:1,deny,status:413,log,auditlog,t:none,chain,msg:'ServerScrub: a form body over 2 MB outside the WordPress editors; refused before it is split (in Watching: passed, not inspected)'"
        SecRule REQUEST_HEADERS:Content-Length "@gt 2097152" "chain"
        SecRule REQUEST_URI_RAW "!@rx {$edRx}" "t:none{$offW}{$den}"
    # The same body sent chunked has no Content-Length for 30155 to read
    # (Shakaal 4.42.1, minor b): 10 MB of "a=&" cost 2.2 s in Watching. Such a
    # body is read only to 2 MB (30157), and one that reached that is refused
    # (30156, the first phase-2 rule) or, in Watching, logged as read in part.
    SecRule REQUEST_HEADERS:Transfer-Encoding "@contains chunked" \
        "id:30157,phase:1,pass,nolog,t:none,t:lowercase,chain"
        SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^\s*application/x-www-form-urlencoded" "chain"
        SecRule REQUEST_URI_RAW "!@rx {$edRx}" "t:none,setvar:tx.sg_chunk_cap=1,ctl:requestBodyLimit=2097152"
    # A JSON body up to 2 MB is parsed into fields (#74, #77), so every rule
    # that reads fields reads it -- before, nothing set the JSON processor
    # and a 62-byte JSON SQL injection passed. Needs ModSecurity built with
    # yajl (EL8's is). The parser is superlinear (2 MB 0.5 s, 10 MB 5 s), and
    # libinjection only fingerprints the start of what it is given, so it
    # cannot check a raw document: JSON past 2 MB cannot be checked, and 30144
    # refuses it in Blocking mode and logs it in Watching mode.
    SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/(?:[\w.+-]*\+)?json" \
        "id:30141,phase:1,pass,nolog,t:none,chain"
        SecRule REQUEST_HEADERS:Content-Length "@le 2097152" "ctl:requestBodyProcessor=JSON"
    # A firewall gap was closed here (SERV-188).
    SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/(?:[\w.+-]*\+)?json" \
        "id:30161,phase:1,pass,nolog,t:none,chain"
        SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "t:none,ctl:requestBodyProcessor=JSON,ctl:requestBodyLimit=2097153"
    SecRule REQUEST_HEADERS:Content-Type "!@rx (?i)^multipart/" \
        "id:30139,phase:1,pass,nolog,t:none,chain"
        SecRule REQUEST_HEADERS:Content-Length "@gt {$capBody}" "ctl:forceRequestBodyVariable=On"
    # The first phase-2 rules: a body no rule can read in bounded time (#74).
    # Every field is a loop over every rule -- 3.5 million ("a=&a=&...",
    # 10 MB) held Apache for minutes -- and a field NAME is copied whole for
    # every rule that checks it, so one 10 MB name cost 6 s even with the
    # OWASP targets removed. PHP itself reads 1000 fields (max_input_vars);
    # real names are short. EL8's ModSecurity 2.9.6 has no SecArgumentsLimit.
    # Refused in Blocking; in both modes the rest of this phase is skipped,
    # and in Watching nothing is refused anyway.
    # Counting is itself a pass over every field: 10 MB of bare "&" is ten
    # million empty fields and cost 4.9 s before 30116 could answer, "a&a&"
    # 2 s. No form sends 64 fields in a row of two characters or less (a
    # value's own "&" is %26), so that is refused first, from the raw body.
    # Possessive and 64 long, so a match stays far inside the 1500 PCRE limit.
    SecRule TX:SG_CHUNK_CAP "@eq 1" \
        "id:30156,phase:2,deny,status:413,log,auditlog,t:none,ctl:auditLogParts=-I,chain,msg:'ServerScrub: a chunked form body over 2 MB outside the WordPress editors (in Watching: read only to 2 MB)'"
        SecRule REQUEST_BODY_LENGTH "@ge 2097152" "t:none{$den}"
    SecRule REQBODY_PROCESSOR "@streq URLENCODED" \
        "id:30140,phase:2,deny,status:413,log,auditlog,t:none,ctl:auditLogParts=-I,skipAfter:SERVERSCRUB_PHASE2_END,chain,msg:'ServerScrub: a form body of empty or one-letter fields'"
        SecRule REQUEST_BODY "@rx (?:[^&]{0,2}+&){64}" "t:none{$den}"
    # 25000 fields: a WordPress menu of 900 items is 10,817 (Shakaal 4.42.1
    # #80), and PHP needs max_input_vars raised to that size anyway.
    SecRule &ARGS "@gt 25000" \
        "id:30116,phase:2,deny,status:413{$den},log,auditlog,t:none,ctl:auditLogParts=-I,skipAfter:SERVERSCRUB_PHASE2_END,msg:'ServerScrub: more than 25000 form fields in one request'"
    # Many fields AND much data (#76): 9990 fields with 1 KB names cost 12 s
    # of CPU, 9000 fields of 1.1 KB values 4.9 s -- every rule reads every
    # field. A form of over 1000 fields (PHP's default max_input_vars) is a
    # menu or a bulk list, made of short values; with over 1 MB of data it is
    # refused. One large field (an editor save) is a single field.
    SecRule &ARGS "@gt 1000" \
        "id:30143,phase:2,deny,status:413,log,auditlog,t:none,ctl:auditLogParts=-I,skipAfter:SERVERSCRUB_PHASE2_END,chain,msg:'ServerScrub: more than 1000 form fields and more than 1 MB of form data in one request'"
        SecRule ARGS_COMBINED_SIZE "@gt 1048576" "t:none{$den}"
    # A field name over 1 KB. Found by 30142 and refused by 30117 on the TX
    # flag, because a refusal matched on the name itself logs the name, and
    # ModSecurity cut that line before the rule id (Shakaal 4.42.1 #78).
    SecRule ARGS_NAMES "@gt 1024" \
        "id:30142,phase:2,pass,nolog,t:none,t:length,setvar:tx.sg_longname=1"
    SecRule TX:SG_LONGNAME "@eq 1" \
        "id:30117,phase:2,deny,status:413{$den},log,auditlog,t:none,ctl:auditLogParts=-I,skipAfter:SERVERSCRUB_PHASE2_END,msg:'ServerScrub: a form field name longer than 1 KB'"
    SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/(?:[\w.+-]*\+)?json" \
        "id:30144,phase:2,deny,status:413,log,auditlog,t:none,ctl:auditLogParts=-I,chain,msg:'ServerScrub: a JSON body over 2 MB, which the WAF cannot check'"
        SecRule REQUEST_BODY_LENGTH "@gt 2097152" "t:none{$den}"

    SecAuditEngine RelevantOnly
    SecAuditLogRelevantStatus "^(?:5|4(?!04))"
    SecAuditLogParts ABFHZ
    SecAuditLogType Serial
    SecAuditLog {$auditLog}

    SecTmpDir /tmp
    SecDataDir /tmp
    SecDebugLog /var/log/modsec_debug.log
    SecDebugLogLevel 0

    # The panel's API must never be filtered: a false positive would lock the
    # operator out of the tool needed to turn the WAF off. Tied to the API's
    # own directory. A firewall gap was closed here (SERV-187).
    <Directory "{$panelApi}">
        SecRuleEngine Off
    </Directory>

    # These four switch the engine on for the request they match
    # (a ctl action setting ruleEngine to On) and deny, in DetectionOnly too: 4.40.4 on prod sat in
    # DetectionOnly and they only warned, a 200 for "?+config-create+...". The
    # CRS stays in the mode the operator chose.
    # PEAR's installer reached through a file include (3 Dec 2026): a theme
    # included pearcmd.php via "pagename=templates%252f%252e%252e%252f...",
    # and "/?+config-create+/<?=...?>+/path/x.php" wrote a web shell. No site
    # names pearcmd/peclcmd in a request, and PHP only reads a query string as
    # PEAR's argv when it has no "=", so a bare query starting with a PEAR
    # command is never a real page. Each one is in our own config, so it holds
    # whatever the CRS tree has.
    SecRule REQUEST_URI|ARGS|ARGS_NAMES "@rx (?i)(?:pear|pecl)cmd(?:\.php)?" \
        "id:30110,phase:2,ctl:ruleEngine=On,deny,status:403,setenv:SG_WAF_DENIED=1,log,auditlog,t:none,t:urlDecodeUni,t:urlDecodeUni,msg:'ServerScrub: PEAR pearcmd/peclcmd named in a request'"
    SecRule QUERY_STRING|REQUEST_BODY "@rx (?i)^[+\s]*(?:config-create|install|download|upgrade|channel-discover|run-scripts|remote-install)[+\s]" \
        "id:30111,phase:2,ctl:ruleEngine=On,deny,status:403,setenv:SG_WAF_DENIED=1,log,auditlog,t:none,t:urlDecodeUni,t:urlDecodeUni,msg:'ServerScrub: PEAR command line in a query string'"
    # PEAR's own syntax only: the value starts with config-create and then an
    # absolute path. Post text that mentions "config-create" is not refused
    # (Shakaal, 4.40.5: a classic-editor save got 403).
    SecRule ARGS|ARGS_NAMES "@rx (?i)^[+\s]*config-create[+\s]+/" \
        "id:30112,phase:2,ctl:ruleEngine=On,deny,status:403,setenv:SG_WAF_DENIED=1,log,auditlog,t:none,t:urlDecodeUni,t:urlDecodeUni,msg:'ServerScrub: PEAR config-create in a request'"
    # ../ in the parameters themes use to pick a template file, however many
    # times it was percent-encoded: ModSecurity decodes once, then four more.
    SecRule ARGS:pagename|ARGS:template|ARGS:page_template|ARGS:tpl|ARGS:layout|ARGS:view "@rx \.\.[\\\\/]" \
        "id:30113,phase:2,ctl:ruleEngine=On,deny,status:403,setenv:SG_WAF_DENIED=1,log,auditlog,t:none,t:urlDecodeUni,t:urlDecodeUni,t:urlDecodeUni,t:urlDecodeUni,msg:'ServerScrub: ../ in a template parameter'"

    # After our own four, before the CRS: multipart form text past the cap.
    # An upload ModSecurity could not read in full -- more than {$capMp} bytes
    # of form text, or a body it could not parse -- has fields nothing has
    # checked: refused in Blocking mode, logged in Watching mode.
    SecRule REQBODY_PROCESSOR "@streq MULTIPART" \
        "id:30103,phase:2,{$mpAction},t:none,chain,msg:'ServerScrub: an upload whose form fields could not be read (more than {$capMp} bytes of form text, or malformed)'"
        SecRule REQBODY_ERROR "!@eq 0"{$denBare}

    # A body with more than {$capBody} bytes of form data (Shakaal 4.42.1 #73,
    # #74). The OWASP CRS regexes cost the square of a field's length without
    # PCRE JIT: one unauthenticated 455 KB multipart field held Apache for
    # 106 s, and 2 MB for minutes (CRS 941140/941170 on 'aaaa...', others on
    # ' ', '<', 'a='). ModSecurity 2 cannot inspect part of a field. So the
    # WHOLE body is read (to {$capMp} bytes) and, past {$capBody} bytes, the
    # CRS stops reading the fields and the raw body and its XSS rules stand
    # down. In their place, over every field: libinjection (linear; the
    # engine of CRS 941100/942100) and linear stand-ins for the CRS classes
    # that go -- traversal and system files (930), shell commands (932), PHP
    # code (933) -- besides our own rules above, which read everything.
    # Cutting the body at 16 KB instead (the first version) let one padding
    # field hide any payload, ours included (#74). All follow the mode.
    # The audit log keeps no body (part I) for these requests: a 10 MB body
    # in every audit entry is 10 MB of disk per request, and rebuilding it
    # from millions of fields cost seconds.
    # An Elementor or block-editor save (Shakaal 4.42.1 #79, #81). The page is
    # one field -- "actions" (Elementor, a JSON string in a form) or
    # "content" (the REST API) -- and its ordinary HTML, links, iframes and
    # tracking scripts were refused by the OWASP XSS rules and a few others
    # ({$editorFp}) even under 16 KB. For that one field only, and only
    # those rules and our libinjection XSS check (30146 skips it) stand
    # aside. Our PHP-tag (30114), traversal and shell (30108) and SQL
    # injection (30106; 30151 on Gutenberg's field, #82) checks, and every
    # other OWASP rule but 942100 there, still read it.
    # The request must be EXACTLY the editor's: POST, to the path itself as
    # sent (REQUEST_URI_RAW: no PATH_INFO, no "//", no %-encoding, no "." in
    # a folder name), so /any-script.php/wp-admin/admin-ajax.php -- which
    # runs any-script.php -- does not qualify (#81). This is NOT a login
    # check; ModSecurity cannot see one and a cookie proves nothing (#75).
    # WordPress refuses these requests without a logged-in editor and nonce.
    # A query string is allowed (SERV-184): translation plugins (WPML,
    # Polylang) give admin-ajax.php a "?lang=xx", and without the exemption
    # a large Elementor save was refused by 30105 -- on prod a genuine save
    # fired it, and in Docker every Pro page with "?lang=en" was refused. A
    # query string cannot change the script that runs; its fields are still
    # read by every rule, and "actions" in it voids the exemption, so only
    # the page sent in the form body is excused.
    SecRule REQUEST_METHOD "@streq POST" \
        "id:30145,phase:2,pass,nolog,t:none,chain"
        SecRule REQUEST_URI_RAW "@rx ^/(?:[A-Za-z0-9_-]+/)*wp-admin/admin-ajax\.php(?:\?[^#]*)?$" "chain"
        SecRule &ARGS_GET:actions "@eq 0" "chain"
        SecRule &ARGS:action "@eq 1" "chain"
        SecRule ARGS_POST:action "@streq elementor_ajax" "chain"
        SecRule &ARGS "@lt 50" "setvar:tx.sg_own=1,setvar:tx.sg_editor=1,ctl:ruleRemoveTargetByTag=attack-xss;ARGS:actions{$fpActions}"
    # Gutenberg (Shakaal 4.42.1 #82): @wordpress/api-fetch adds ?_locale=user
    # to every call and sends an update as POST with X-HTTP-Method-Override:
    # PUT. Any post type's route (posts, pages, blocks, a custom type), not
    # users, comments, settings, plugins, themes or media. The query may be
    # that one argument and nothing else. Phase 1 (#84): a server that loads
    # the OWASP rules BEFORE this file runs all of their phase-2 rules first,
    # so an exemption made in phase 2 came too late and every save with a
    # link was refused there. Phase 1 precedes every phase-2 rule in either
    # order. The body is not read yet: JSON by its Content-Type, as 30141
    # decides, and no larger than the 2 MB JSON cap.
    # The OWASP XSS rules (941xxx) are named by id range, not by tag: a
    # removal is checked for every rule and field, and by tag it cost 2.6 s
    # more on a 24000-field body with the OWASP rules first; by range 1.1 s
    # (1.9 s without any exemption). A genuine save has a few dozen fields.
{$gut['30148']}    # Plain permalinks: the front controller with ONE rest_route naming the
    # same routes. Only / or /index.php -- not ?rest_route on any script.
{$gut['30149']}    # The same two Gutenberg requests carry X-HTTP-Method-Override: PUT,
    # which OWASP 920450 refuses as a restricted header. For them alone, and
    # only that one header name, 920450 stands aside; any other restricted
    # header, or this one on any other request, is still refused (#82).
    SecRule REQUEST_METHOD "@streq POST" \
        "id:30152,phase:1,pass,nolog,t:none,chain"
        SecRule REQUEST_HEADERS:X-HTTP-Method-Override "@rx ^(?:PUT|PATCH)$" "chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "chain"
        SecRule REQUEST_URI_RAW "@rx ^/(?:[A-Za-z0-9_-]+/)*wp-json/wp/v2/(?!(?:users|comments|settings|plugins|themes|media)/)[a-z0-9_-]+/[0-9]+(?:/autosaves)?/?(?:\?_locale=user)?$" "ctl:ruleRemoveTargetById=920450;REQUEST_HEADERS_NAMES:X-HTTP-Method-Override"
    SecRule REQUEST_METHOD "@streq POST" \
        "id:30153,phase:1,pass,nolog,t:none,chain"
        SecRule REQUEST_HEADERS:X-HTTP-Method-Override "@rx ^(?:PUT|PATCH)$" "chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "chain"
        SecRule REQUEST_URI_RAW "@rx ^/(?:[A-Za-z0-9_-]+/)*(?:index\.php)?\?rest_route=[^&#]*(?:&_locale=user)?$" "chain"
        SecRule REQUEST_FILENAME "@rx ^/(?:[A-Za-z0-9_-]+/)*(?:index\.php)?$" "chain"
        SecRule &ARGS_GET:rest_route "@eq 1" "chain"
        SecRule ARGS_GET:rest_route "@rx ^/wp/v2/(?!(?:users|comments|settings|plugins|themes|media)/)[a-z0-9_-]+/[0-9]+(?:/autosaves)?/?$" "ctl:ruleRemoveTargetById=920450;REQUEST_HEADERS_NAMES:X-HTTP-Method-Override"
    SecRule REQBODY_PROCESSOR "!@streq MULTIPART" \
        "id:30104,phase:2,pass,nolog,t:none,chain"
        SecRule REQUEST_BODY_LENGTH "@gt {$capBody}" "setvar:tx.sg_own=1,ctl:auditLogParts=-I,ctl:ruleRemoveById=930000-944999"
    SecRule REQBODY_PROCESSOR "@streq MULTIPART" \
        "id:30107,phase:2,pass,nolog,t:none,chain"
        SecRule ARGS_COMBINED_SIZE "@gt {$capBody}" "setvar:tx.sg_own=1,ctl:auditLogParts=-I,ctl:ruleRemoveById=930000-944999"
    SecRule TX:SG_OWN "@eq 1" \
        "id:30105,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: XSS in a large request body (libinjection)'"
        SecRule &TX:SG_EDITOR "@eq 0" "chain"
        SecRule ARGS|ARGS_NAMES|REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|REQUEST_COOKIES_NAMES|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@detectXSS" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls{$den}"
    SecRule TX:SG_EDITOR "@eq 1" \
        "id:30146,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: XSS in a large request body (libinjection)'"
        SecRule ARGS|!ARGS:actions|!ARGS:content|ARGS_NAMES|REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|REQUEST_COOKIES_NAMES|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@detectXSS" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:htmlEntityDecode,t:jsDecode,t:cssDecode,t:removeNulls{$den}"
    SecRule TX:SG_OWN "@eq 1" \
        "id:30106,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: SQL injection in a large request body (libinjection)'"
        SecRule &TX:SG_EDITOR "@eq 0" "chain"
        SecRule ARGS|ARGS_NAMES "@detectSQLi" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls{$den}"
    SecRule TX:SG_EDITOR "@eq 1" \
        "id:30150,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: SQL injection in a large request body (libinjection)'"
        SecRule ARGS|!ARGS:content|ARGS_NAMES "@detectSQLi" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls{$den}"
    # Gutenberg's page field: libinjection reads a quoted link in
    # ordinary HTML (<a href="/x/">) as SQL (#82), so there it must ALSO
    # find SQL words -- UNION SELECT, SLEEP(, a quote then OR/AND, a
    # stacked statement and the like.
    SecRule TX:SG_EDITOR "@eq 1" \
        "id:30151,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: SQL injection in an editor save (libinjection)'"
        SecRule ARGS:content "@detectSQLi" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls,chain"
            SecRule MATCHED_VAR "@rx (?i)\bunion\b[\s(]+(?:all\s+|distinct\s+)?select\b|\b(?:sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s*\(|\bwaitfor\s+delay\b|\binformation_schema\b|\binto\s+(?:out|dump)file\b|\b(?:drop|truncate)\s+table\b|\binsert\s+into\s+[\w\\x60.]+\s*(?:\(|values\b|select\b|set\b)|\bdelete\s+from\s+[\w\\x60.]+\s*(?:where\b|;|--|#|\$)|\(\s*select\b|[\\x22\\x27\\x60]\s*(?:;|\))?\s*select\b[^<>]{1,200}?\bfrom\b|[\\x22\\x27\\x60]\s*(?:or|and|xor|\|\||&&)\s*(?:[\\x22\\x27\\x60\d(]|true\b|false\b|not\b)[^<>]{0,40}?(?:=|\blike\b|\bbetween\b|\bregexp\b|--|#|/\*|\$)|;\s*(?:select\b[^<>]{1,200}?\bfrom\b|insert\s+into\b|update\s+[\w\\x60.]+\s+set\b|delete\s+from\b|drop\s+\w|shutdown\b)" "t:none{$den}"
    SecRule TX:SG_OWN "@eq 1" \
        "id:30108,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: path traversal, a system file or a shell command in a request body'"
        SecRule ARGS|ARGS_NAMES "@rx (?i)(?:\.\.[\\\\/]){2}|[\\\\/](?:etc[\\\\/](?:passwd|shadow|group|hosts)|proc[\\\\/]self[\\\\/]|windows[\\\\/]win\.ini)|(?:[;|`\\n]|&&|\\\$\()\s*+(?:cat|wget|curl|bash|sh|zsh|nc|ncat|netcat|python[23]?|perl|php|chmod|uname|whoami|id|base64|busybox|rm)\b(?:\s++(?:[-/.~$]|https?:)|\s*+(?:[;|`)]|\$))" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls{$den}"
    SecRule TX:SG_OWN "@eq 1" \
        "id:30118,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: an attack in a large body that has no fields (JSON past 2 MB, text)'"
        SecRule REQBODY_PROCESSOR "!@rx ^(?:URLENCODED|MULTIPART|JSON)$" "chain"
        SecRule REQUEST_BODY "@rx (?:\.\.[\\\\/]){2}|[\\\\/]etc[\\\\/](?:passwd|shadow)|(?:[;|`]|&&|\\\$\()\s*+(?:cat|wget|curl|bash|nc|python[23]?|perl|chmod|uname|whoami|base64)\b\s++(?:[-/.~\$]|https?:)|<\?(?:php\b|=)" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:jsDecode,t:removeNulls,t:lowercase{$den}"
    SecRule TX:SG_OWN "@eq 1" \
        "id:30119,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: XSS in a large body that has no fields (libinjection)'"
        SecRule REQBODY_PROCESSOR "!@rx ^(?:URLENCODED|MULTIPART|JSON)$" "chain"
        SecRule REQUEST_BODY "@detectXSS" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:jsDecode,t:htmlEntityDecode,t:removeNulls{$den}"
    SecRule TX:SG_OWN "@eq 1" \
        "id:30114,phase:2,deny,status:403,log,auditlog,t:none,chain,msg:'ServerScrub: PHP code in a large request body'"
        SecRule ARGS|ARGS_NAMES "@rx (?i)<\?(?:php\b|=)" "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls{$den}"

{$appExc}    # -- end of ServerScrub's own rules --
{$visitor}
{$scan}
{$rules}{$excl}
    SecMarker SERVERSCRUB_PHASE2_END
</IfModule>

# A refused request must never reach PHP through the error page (4.40.6).
# cPanel sets "ErrorDocument 403 /cpanel-error-pages/403.shtml"; where that is
# not a file in the site, WordPress's .htaccess (!-f, !-d -> /index.php) ran
# index.php as the error page, with the attacker's request line: on prod 40
# of 52 sites answered a refused PEAR attack "301 X-Redirect-By: WordPress".
# No .htaccess may rewrite cPanel's error pages; this covers the CRS's denies.
<Location "/cpanel-error-pages/">
    <IfModule rewrite_module>
        RewriteEngine Off
    </IfModule>
</Location>
# After one of ServerScrub's own denies (setenv SG_WAF_DENIED, seen by the
# error-page request as REDIRECT_SG_WAF_DENIED) the error page itself is
# refused before any handler runs, so a site's own "ErrorDocument 403
# /index.php" cannot run PHP for it either. The visitor still gets the 403.
<If "-n reqenv('REDIRECT_SG_WAF_DENIED')">
    Require all denied
</If>
# The error page for ANY 403 may only be a static page (4.41.0). In Blocking
# mode the CRS refuses first (949110) and leaves no mark, so a site's own
# "ErrorDocument 403 /index.php" ran PHP for 4 of 8 refused attacks and every
# CRS-only refusal (Shakaal, 4.40.6). A refused request has no business
# running the site's code, whoever refused it. REDIRECT_REDIRECT_STATUS: a
# missing static page that WordPress's .htaccess rewrites to index.php. The
# visitor still gets the 403; static and cPanel .shtml pages still show.
<If "(reqenv('REDIRECT_STATUS') == '403' || reqenv('REDIRECT_REDIRECT_STATUS') == '403') && %{REQUEST_URI} !~ m#\\.(?:s?html?|txt)\$#">
    Require all denied
</If>
CONF;
        // nginx gets the same rules, derived from the text above, so a fix
        // made there cannot be missing here (4.44.0: nginx still had #71-#86).
        if (self::server() === 'nginx') {
            return self::writeNginxConfig($mode, $crsDir, $scan, $excl, $body);
        }
        if (@file_put_contents($conf, $body) === false) {
            return ['success' => false, 'error' => 'Could not write ' . $conf];
        }
        @chmod($conf, 0644);

        $inc = self::includePath();
        if ($inc === null) {
            return ['success' => false, 'error' => 'Could not locate the Apache config directory'];
        }
        if (@file_put_contents($inc, "IncludeOptional {$conf}\n") === false) {
            return ['success' => false, 'error' => 'Could not write ' . $inc];
        }
        @chmod($inc, 0644);
        Database::setSetting('waf_include_path', $inc);
        return ['success' => true];
    }

    private static function disableConfig(): void
    {
        $inc = (string)Database::setting('waf_include_path', '');
        if ($inc !== '' && is_file($inc)) { @unlink($inc); }
    }

    /**
     * Where the Apache include is dropped.
     *
     * Resolved in one place because writeConfig() writes it and
     * restoreConfig() has to put it back. Returns null when there is no
     * Apache config directory to write into.
     */
    public static function includePath(): ?string
    {
        // apacheFlavour() returns null on a machine with no Apache, and using
        // null as an array offset is deprecated in PHP 8.1+ — it emitted a
        // notice on every call. Look the key up only when there is one.
        $flavour = self::apacheFlavour();
        $incDir  = self::$includeDir;
        if ($incDir === null && self::server() === 'nginx') {
            // conf.d is included inside http {} by every nginx layout we
            // support; nginxNotAvailable() refuses a server where it is not.
            $incDir = (string) self::$root . '/etc/nginx/conf.d';
        } elseif ($incDir === null && $flavour !== null) {
            $incDir = (string) self::$root . ([
                'ea4'    => '/etc/apache2/conf.d',
                'httpd'  => '/etc/httpd/conf.d',
                'debian' => '/etc/apache2/conf-enabled',
            ][$flavour] ?? '');
        }
        if ($incDir === null || !is_dir($incDir)) { return null; }
        // zz- prefix so our settings load last and win over earlier includes.
        return $incDir . '/zz-serverscrub-waf.conf';
    }

    /**
     * The contents of both files we own, before we touch them.
     *
     * null for a file that does not exist yet, which restoreConfig() turns
     * back into "not there" rather than into an empty file — an empty
     * SecRuleEngine config and no config are not the same thing.
     *
     * @return array<string,?string> path => contents, or path => null
     */
    private static function snapshotConfig(): array
    {
        $snap = [];
        // On nginx the body-size file is written with the config, so it is
        // rolled back with it (SERV-143).
        $limits = self::server() === 'nginx' ? self::nginxLimitsPath() : null;
        foreach ([self::confDir() . '/serverscrub-waf.conf', self::includePath(), $limits] as $p) {
            if ($p === null) { continue; }
            $snap[$p] = is_file($p) ? (string) @file_get_contents($p) : null;
        }
        return $snap;
    }

    /**
     * Put both files back exactly as snapshotConfig() found them, and report
     * whether every one of them is genuinely back.
     *
     * ── WHY THIS RETURNS A RESULT ────────────────────────────────────────────
     *
     * It used to be three unchecked statements — @file_put_contents, @chmod,
     * @unlink — and setMode() reported 'rolled_back' => true whatever they
     * did. That reaches the 7 Nov outage state through the fix for the 7 Nov
     * outage: the config Apache refuses is still on disk, the Apache include
     * still points at it, and the operator has a sentence in writing telling
     * them it was put back, so they stop looking.
     *
     * Everything that can defeat the restore happens inside the window
     * `apachectl -t` occupies, which on a 132-account box with the full CRS is
     * seconds, not milliseconds: /etc fills up, a config-management agent
     * re-asserts the file, `chattr +i` (several hardening guides apply it to
     * the Apache conf.d), or the filesystem remounts read-only after an I/O
     * error.
     *
     * So each path is checked, in this order, and none of it is assumed:
     *
     *   1. The byte count, from writeAll() rather than file_put_contents():
     *      a truncated config written and reported as a successful restore is
     *      exactly how this fails silently, and file_put_contents() answers a
     *      partial write with false and a suppressed warning, so the size of
     *      the truncation is lost. See writeAll().
     *   2. A read-back comparison, which is the check that does not depend on
     *      being right about any API's return value. Measured on a 64 KB
     *      tmpfs: a write that runs out of space LEAVES THE BYTES IT MANAGED
     *      on disk, so a caller that sees a failure and stops has still
     *      replaced a working config with half of one. The count says what the
     *      call believes it wrote; this says what the filesystem holds.
     *   3. For a file that did not exist before: unlink()'s return AND a
     *      file_exists() afterwards, because "restored" means absent, and an
     *      empty SecRuleEngine config is not the same thing as no config.
     *
     * Public because WAF::addCustomRule() writes a second file Apache loads
     * and must roll it back by the same verified mechanism. One restore
     * implementation, checked once.
     *
     * @param array<string,?string> $snap path => contents, or path => null
     * @return array{ok:bool,failed:array<int,array{path:string,reason:string}>}
     */
    public static function restoreConfig(array $snap): array
    {
        $failed = [];
        foreach ($snap as $p => $contents) {
            if ($contents === null) {
                // There was no file here before this change, so putting it
                // back means removing it.
                if (file_exists($p)) { @unlink($p); }
                clearstatcache(true, $p);
                if (file_exists($p)) {
                    $failed[] = ['path' => $p,
                                 'reason' => 'it did not exist before this change and could not be removed'];
                }
                continue;
            }

            $want = (string) $contents;
            $n = self::writeAll($p, $want);
            @chmod($p, 0644);
            clearstatcache(true, $p);

            if ($n === null) {
                $failed[] = ['path' => $p, 'reason' => 'it could not be opened for writing'];
                continue;
            }
            if ($n !== strlen($want)) {
                $failed[] = ['path' => $p, 'reason' => sprintf(
                    'only %d of its %d bytes were written, which is what a full filesystem does',
                    $n, strlen($want))];
                continue;
            }
            $back = is_file($p) ? (string) @file_get_contents($p) : null;
            if ($back !== $want) {
                $failed[] = ['path' => $p,
                             'reason' => 'what reads back from it is not what was there before this change'];
            }
        }
        return ['ok' => $failed === [], 'failed' => $failed];
    }

    /**
     * Write a file and report how many bytes of it landed.
     *
     * ── WHY NOT file_put_contents() ──────────────────────────────────────────
     *
     * Because it cannot tell a partial write from a failure. On a short write
     * it emits "Only 500 of 1080 bytes written, possibly out of free disk
     * space" and then returns FALSE -- and the warning is suppressed by the @
     * this code has to carry, so all that reaches the caller is "something
     * went wrong". That was measured, not assumed: a stream wrapper that
     * accepts half its input makes file_put_contents() return false, not a
     * count. (The widely repeated "it returns a short count" is true of
     * fwrite(), not of file_put_contents().)
     *
     * ENOSPC on /etc while rolling a WAF config back is one of the real
     * scenarios this exists for, and "only 500 of 1080 bytes were written" is
     * a different instruction to an operator than "it could not be written":
     * the first says the file on disk is now truncated and the filesystem is
     * full. fwrite() reports the count, so the count is what is reported.
     *
     * Bounded: the loop stops the moment a write makes no progress, so a
     * stream that keeps accepting zero bytes cannot spin.
     *
     * @return int|null bytes written, or null if the path could not be opened
     */
    private static function writeAll(string $path, string $data): ?int
    {
        $h = @fopen($path, 'wb');
        if ($h === false) { return null; }

        $len     = strlen($data);
        $written = 0;
        while ($written < $len) {
            $n = @fwrite($h, substr($data, $written));
            if ($n === false || $n <= 0) { break; }   // a full filesystem writes 0
            $written += $n;
        }
        @fflush($h);
        @fclose($h);
        return $written;
    }

    /**
     * Last resort when the rollback itself failed: leave Apache nothing of
     * ours that it cannot parse.
     *
     * A rejected config we cannot replace with the previous one is still a
     * config Apache will refuse at its next restart, and that is the outage.
     * No ServerScrub WAF config at all is a server with no WAF — worse than
     * the operator asked for, and infinitely better than a server that will
     * not start. So the include goes first, because removing it means Apache
     * never reads the config even if the config itself cannot be removed, and
     * it lives in a different directory from the config, so a full or
     * read-only filesystem under /etc/serverscrub does not necessarily stop
     * it.
     *
     * The mode bit is cleared first: a file that was made read-only (or whose
     * mode a hardening agent re-asserted) is ours to remove.
     *
     * @return array{ok:bool,removed:array<int,string>,left:array<int,string>}
     */
    private static function neutraliseConfig(): array
    {
        $removed = [];
        $left    = [];
        $limits = self::server() === 'nginx' ? self::nginxLimitsPath() : null;
        foreach ([self::includePath(), self::confDir() . '/serverscrub-waf.conf', $limits] as $p) {
            if ($p === null) { continue; }
            if (!file_exists($p)) { $removed[] = $p; continue; }
            @chmod($p, 0644);
            if (is_dir($p)) { @rmdir($p); } else { @unlink($p); }
            clearstatcache(true, $p);
            if (file_exists($p)) { $left[] = $p; } else { $removed[] = $p; }
        }
        return ['ok' => $left === [], 'removed' => $removed, 'left' => $left];
    }

    /**
     * What to tell an operator when the rollback itself failed.
     *
     * This is the most dangerous state the server can be in, and it is worse
     * than a failed mode change: a configuration Apache will not parse is on
     * disk, Apache is still serving the config it parsed at its last start, so
     * nothing looks wrong — and the next restart, whenever that is, fails.
     * On 7 Nov that was ten hours later, cPanel gave up after three retries,
     * and nginx returned 502 for all 132 accounts.
     *
     * So it names the file and says what to do with it, now.
     *
     * @param array{ok:bool,failed:array<int,array{path:string,reason:string}>} $rb
     */
    private static function restoreFailureText(array $rb, array $neu): string
    {
        $parts = [];
        foreach ($rb['failed'] as $f) {
            $parts[] = $f['path'] . ' (' . $f['reason'] . ')';
        }
        $why = 'The previous config could NOT be put back: ' . implode('; ', $parts) . '.';

        if ($neu['ok']) {
            return $why . ' Our WAF config and its Apache include were REMOVED instead, so Apache '
                 . 'will still start — but no ServerScrub WAF is loaded and no request is being '
                 . 'filtered. Removed: ' . implode(', ', $neu['removed']) . '. Fix the cause and '
                 . 'set the mode again.';
        }

        return 'EMERGENCY: ' . $why . ' It could not be removed either, so a config Apache has '
             . 'already refused is STILL ON DISK at ' . implode(', ', $neu['left']) . '. Apache is '
             . 'running on the configuration it parsed at its last start, so nothing will look '
             . 'wrong until it is next restarted — and then it will refuse to start and take every '
             . 'site on this server with it (132 accounts, 7 Nov, ten hours after the write). Move '
             . 'that file aside BY HAND, now, before anything restarts Apache.';
    }

    /**
     * Re-write the WAF config so a change to the exclusions takes effect.
     *
     * Adding or removing a row changes nothing on its own: Apache is serving the
     * config generated at the last mode change, so the config has to be written
     * again from the exclusions as they now stand.
     *
     * ── WHY THIS IS NOT JUST setMode(currentMode()) ──────────────────────────────
     *
     * Because that is what it was, and on a server where the WAF has never been
     * armed -- which is every server, the first time an operator uses this
     * feature -- currentMode() returns the literal 'unknown', setMode('unknown')
     * misses its map lookup, and the operator got:
     *
     *     applied:               no
     *     mode:                  unknown
     *     WARNING: the exclusion is recorded but Apache was not updated: Invalid mode
     *     Run `serverscrub waf exclude apply` once that is resolved.
     *
     * "Invalid mode" about a mode they never supplied -- the CLI generated the
     * value itself -- with advice to resolve something that is not broken, and a
     * non-zero exit for a command that had done exactly what was asked. The row
     * IS saved, and it takes effect the first time the mode is set, which is the
     * opposite of what the operator was just told.
     *
     * @return array{applied:bool,configured:bool,mode:string,message:?string}
     */
    /**
     * The mode an install or a re-apply writes: the operator's recorded choice
     * (waf_mode_operator, written only by setMode() from the panel or CLI);
     * else the mode in the config file; DetectionOnly only when there is none.
     */
    public static function modeToKeep(): string
    {
        $op = strtolower((string) Database::setting('waf_mode_operator', ''));
        if (in_array($op, ['on', 'detectiononly', 'off'], true)) { return $op; }
        $file = self::currentMode();
        return in_array($file, ['on', 'detectiononly', 'off'], true) ? $file : 'detectiononly';
    }

    public static function reapplyConfig(): array
    {
        $mode = self::currentMode() === 'unknown' ? 'unknown' : self::modeToKeep();

        if ($mode === 'unknown') {
            return ['applied' => false, 'configured' => false, 'mode' => $mode,
                    'message' => 'the WAF is not configured on this server yet, so there is '
                               . 'nothing to apply. The exclusion is saved and will be included '
                               . 'the first time the mode is set — run `serverscrub waf install`, '
                               . 'or `serverscrub waf mode detectiononly` if ModSecurity is '
                               . 'already installed.'];
        }

        $r = self::setMode($mode, false);
        return ['applied'    => !empty($r['success']),
                'configured' => true,
                'mode'       => $mode,
                'message'    => empty($r['success']) ? (string) ($r['error'] ?? 'unknown error') : null];
    }

    /**
     * Change enforcement mode: on | detectiononly | off.
     *
     * ── WHY THIS ROLLS BACK ───────────────────────────────────────
     *
     * This used to write the config, validate it, and on failure return an
     * error — leaving the rejected config on disk. Apache goes on serving the
     * configuration it has already parsed, so nothing looks wrong: the CLI
     * reports the failure, the operator reads it as "the mode did not change",
     * and the server keeps running.
     *
     * The next restart is what finds out. On the production server that was
     * ten hours later, and httpd refused to start:
     *
     *     AH00526: Syntax error on line 56 of .../REQUEST-913-SCANNER-DETECTION.conf
     *     ModSecurity: Found another rule with the same id
     *
     * cPanel retried three times, rebuilt httpd.conf, gave up. Every site on
     * the server returned 502 from nginx until the include was moved aside by
     * hand. 132 accounts, down, because a failed mode change left a file
     * behind.
     *
     * So a config Apache will not accept never survives this call.
     *
     * ── WHY NO SYNTAX CHECKER MEANS NO MODE CHANGE ───────────────────────────
     *
     * validateApache() has three outcomes, not two, and the one that was
     * missing is "could not check". With no apachectl on the box the old code
     * returned ok=false and this method rendered it as "Apache rejected the
     * change" — a verdict attributed to a program that was never executed,
     * sending the operator to look for a syntax error that does not exist.
     *
     * The deliberate decision: with no checker, the mode is NOT changed and
     * nothing is written. The alternative is to write an unvalidated
     * ModSecurity config to a server we cannot ask about it, and that is the
     * precise shape of the 7 Nov outage — it stays invisible until the next
     * restart, which is the worst possible time to find out. A host with no
     * apachectl also has no Apache, and therefore no ModSecurity for this
     * config to configure, so refusing costs nothing real. The check is made
     * BEFORE the write, so the config file is never touched at all in that
     * case and there is no window to roll back.
     */
    public static function setMode(string $mode, bool $byOperator = true): array
    {
        $map = ['on' => 'On', 'detectiononly' => 'DetectionOnly', 'off' => 'Off'];
        $m = $map[strtolower($mode)] ?? null;
        if ($m === null) { return ['success' => false, 'error' => 'Invalid mode']; }

        /* Cheap capability question: is there a binary to check WITH? It does
         * not run `-t`, which is seconds against the full CRS. Asked before
         * the write so that on a host with no Apache tools the config file is
         * never touched and there is no window at all.
         *
         * Skipped when a runner is injected, because then the caller is
         * supplying Apache's answers and the filesystem has nothing to say
         * about what that host has. The post-write branch below is the real
         * safety net and is what the suite exercises. */
        if (self::server() === 'nginx') {
            if (self::$runner === null && self::nginxBinary() === null) {
                return ['success' => false, 'applied' => false, 'rolled_back' => false,
                        'error' => 'nginx was not found, so the WAF mode was NOT changed.'];
            }
            /* No module, no mode: "modsecurity on" without the module loaded
             * is an unknown directive, nginx -t refuses it, and the operator
             * would be told nginx rejected a mode change when the real
             * answer is that the module is not there. */
            $why = self::nginxNotAvailable();
            if ($why !== '') {
                return ['success' => false, 'applied' => false, 'rolled_back' => false, 'error' => $why];
            }
        } elseif (self::$runner === null && self::validatorBinary() === null) {
            return ['success' => false, 'applied' => false, 'rolled_back' => false,
                    'error' => self::NO_CHECKER_ERR];
        }

        $snap = self::snapshotConfig();

        $r = self::writeConfig($m, self::crsPath());
        if (!$r['success']) {
            // writeConfig() writes the config first and the include second, so
            // a part-way failure can leave the config replaced and the include
            // missing. Roll back — and report it when the rollback fails too.
            $rb = self::restoreConfig($snap);
            $r['rolled_back'] = $rb['ok'];
            if (!$rb['ok']) {
                $neu = self::neutraliseConfig();
                $r['neutralised'] = $neu['ok'];
                $r['error'] = $r['error'] . ' | ' . self::restoreFailureText($rb, $neu);
                Logger::error('WAF config write failed and the rollback failed: ' . $r['error']);
            }
            return $r;
        }

        if (self::server() === 'nginx') { $v = self::validateNginx(); } else { $v = self::validateApache(); }
        if (!$v['ok']) {
            // Nothing is reloaded, and the config comes back off the disk.
            $rb = self::restoreConfig($snap);
            return self::rejected($v, $rb);
        }

        if (self::server() !== 'nginx') {
            self::reloadApache();
        } elseif (!self::reloadServer()) {
            /* Validated but not taken: the running nginx kept its old
             * configuration. The previous file goes back so what the panel
             * reads is what nginx is running. */
            $rb = self::restoreConfig($snap);
            return ['success' => false, 'applied' => false, 'rolled_back' => $rb['ok'],
                    'error' => 'nginx accepted the configuration (nginx -t) but did not take it on reload, '
                             . 'so it is still running the previous one; the previous mode was put back'
                             . ($rb['ok'] ? '' : ' (the rollback FAILED: ' . self::restoreFailureText($rb, self::neutraliseConfig()) . ')')
                             . '. See the nginx error log.'];
        }
        Database::setSetting('waf_mode', strtolower($mode));
        if ($byOperator) {
            // The choice install() and re-apply keep (modeToKeep()).
            Database::setSetting('waf_mode_operator', strtolower($mode));
            Logger::info('WAF mode set to ' . $m);
        } else {
            Logger::info('WAF config re-applied; mode kept: ' . $m);
        }
        // SERV-248: the WAF page's banner reads the stored health check. After
        // a switch to Blocking on production the card said "Blocking" while
        // the banner still said "only watching", from the hourly check run
        // before the switch. Re-check now, so both describe the engine as it is.
        $health = WAFHealth::refresh();
        return ['success' => true, 'mode' => strtolower($mode), 'health' => $health];
    }

    /**
     * The answer when the config we wrote did not survive validation.
     *
     * Split out of setMode() so the shape of the answer -- and the words in
     * it -- is in one place: which of the three things happened (Apache said
     * no / nothing could ask Apache / the rollback itself failed) is the only
     * thing an operator has to go on at 3am.
     */
    private static function rejected(array $v, array $rb): array
    {
        /* The verdict is reported as what it is. A checker that ran and said
         * no gives Apache's words, which is the only thing that tells the
         * operator what to fix. A checker that could not be run gives no
         * verdict at all, and attributing one to Apache sends them looking for
         * a syntax error that no program has ever reported. */
        $srv = self::server() === 'nginx' ? 'nginx' : 'Apache';
        $why = $v['ran']
            ? $srv . ' rejected the change'
            : 'no ' . $srv . ' syntax check could be run, so the change was not applied';

        /* "Found another rule with the same id" is the one Apache message an
         * operator cannot act on as it stands: it names the file it was
         * reading, which is usually ours, when the second definition is in a
         * different ruleset entirely. So this says which one, or says plainly
         * that it could not tell. */
        $explain = ($v['ran'] && stripos((string) $v['output'], 'same id') !== false)
            ? self::duplicateIdExplanation()
            : '';

        if (!$rb['ok']) {
            /* Deliberately does NOT contain the words "rolled back": nothing
             * was. It does not speculate about a pre-existing fault either,
             * which is what the old message did -- this call is what left the
             * file there, and sending the operator after an older problem
             * costs the one thing they do not have. */
            $neu  = self::neutraliseConfig();
            $text = self::restoreFailureText($rb, $neu);
            Logger::error('WAF mode change failed AND the rollback failed: ' . $text);
            return ['success' => false, 'rolled_back' => false, 'restored_ok' => false,
                    'neutralised' => $neu['ok'], 'left_on_disk' => $neu['left'],
                    'error' => $why . ': ' . $v['output'] . $explain . ' | ' . $text];
        }

        /* The explanation goes AFTER Apache's output, not inside $why. Spliced
         * into the clause it produced "…defines an id twice., so it was rolled
         * back:" -- a stray ".," in the middle of the one sentence an operator
         * reads at 3am. */
        $err = $why . ', so it was rolled back: ' . $v['output'] . $explain;

        // Validate AGAIN. If what we put back is also broken, the operator has
        // to learn that now rather than at the next reboot -- the whole point
        // of this rollback is that nobody discovers a bad config hours later.
        // Only meaningful because the restore above is confirmed: otherwise
        // this would blame a pre-existing fault for a file this call left behind.
        if ($srv === 'nginx') { $after = self::validateNginx(); } else { $after = self::validateApache(); }
        if ($after['ran'] && !$after['ok']) {
            $err .= ' | WARNING: the restored config does not validate either,'
                  . ' so ' . $srv . ' may already have been unable to restart before'
                  . ' this change: ' . $after['output'];
        }
        /* Read off the restore result, not written as a literal true, even
         * here where the branch above has already established it. A literal
         * is how 'rolled_back' => true came to be returned whatever the
         * restore did, and the next person to add a branch would copy it. */
        return ['success' => false, 'error' => $err, 'rolled_back' => $rb['ok'],
                'restored_ok' => $rb['ok'],
                'restored_validates' => $after['ran'] ? (bool) $after['ok'] : null];
    }

    /** @var string[] Candidates, in the order they are tried. */
    const VALIDATOR_BINS = [
        '/usr/sbin/apachectl', '/usr/sbin/httpd', '/usr/sbin/apache2ctl',
        'apachectl', 'apache2ctl', 'httpd',
    ];

    /** What an operator is told when nothing on the host can check a config. */
    const NO_CHECKER_ERR =
        'No Apache syntax checker was found on this server (looked for apachectl, apache2ctl '
        . 'and httpd), so the WAF mode was NOT changed and no config was written. Apache has '
        . 'said nothing about this configuration either way - this is not a rejection. '
        . 'Install the Apache tools so the config can be checked before it goes live.';

    /**
     * The first Apache binary on this host that can run a syntax check, or
     * null when there is none.
     *
     * Existence is asked of the filesystem, never inferred from output. The
     * old loop returned on the first candidate that printed ANYTHING, and
     * sh() folds stderr into out, so an absent binary's "No such file or
     * directory" counted as a verdict from Apache and every candidate after
     * the first was unreachable. On a Debian or Ubuntu host - which
     * includePath() claims to support - /usr/sbin/apachectl does not exist,
     * so apache2ctl was never reached and a WAF mode could never be set at
     * all, while the operator was told Apache had rejected their config.
     */
    private static function validatorBinary(): ?string
    {
        /* Memoised: status() reports it on every panel load and the bare-name
         * candidates cost a fork each. */
        static $cached = false;
        if ($cached !== false) { return $cached; }

        $found = null;
        foreach (self::VALIDATOR_BINS as $bin) {
            if (strpos($bin, '/') === 0) {
                if (is_file($bin) && is_executable($bin)) { $found = $bin; break; }
                continue;
            }
            $r = self::sh('command -v ' . escapeshellarg($bin));
            if ($r['code'] === 0 && trim($r['out']) !== '') { $found = $bin; break; }
        }
        return $cached = $found;
    }

    /**
     * Syntax check only - never reloads.
     *
     * Three outcomes, because "could not check" and "checked and rejected"
     * are different facts, and conflating them put words in Apache's mouth:
     *
     *   ran=true,  ok=true    Apache parsed the configuration and accepted it.
     *   ran=true,  ok=false   Apache parsed it and REJECTED it. $output is
     *                         Apache's own words, which is the only thing
     *                         that tells an operator what to fix.
     *   ran=false, ok=false   No syntax checker could be run. NOTHING may be
     *                         claimed on Apache's behalf, including failure.
     *
     * Every candidate is tried. A candidate that cannot be executed -
     * exit 127, or a shell "not found" on its output - is skipped rather than
     * believed, which is what made apache2ctl unreachable before.
     *
     * @return array{ok:bool,ran:bool,binary:?string,output:string}
     */
    public static function validateApache(): array
    {
        $absent = [];
        foreach (self::VALIDATOR_BINS as $bin) {
            $r   = self::sh(escapeshellarg($bin) . ' -t');
            $out = trim($r['out']);

            // 127 is the shell's own "command not found", and the message is
            // checked too because sh() folds stderr into out and some shells
            // exit 1 on it.
            if ($r['code'] === 127
                || preg_match('/(No such file or directory|command not found|not found$)/i', $out)) {
                $absent[] = $bin;
                continue;
            }

            return ['ok' => $r['code'] === 0, 'ran' => true, 'binary' => $bin,
                    'output' => $out === ''
                        ? ($r['code'] === 0
                            ? 'Syntax OK'
                            : $bin . ' -t exited ' . $r['code'] . ' without saying why')
                        : implode("
", array_slice(explode("
", $out), -5))];
        }

        return ['ok' => false, 'ran' => false, 'binary' => null,
                'output' => 'Could not run an Apache syntax check: none of '
                          . implode(', ', $absent) . ' could be run on this server'];
    }

    /**
     * Ask Apache to re-read its configuration, and say whether anything
     * actually did.
     *
     * It used to return void, so every caller assumed it had worked. A rule
     * that is on disk but not loaded is not protecting anything, and reporting
     * that as an applied change is the same false claim in a quieter place.
     * Public so WAF::addCustomRule() reloads the same way, having validated
     * the same way, rather than firing its own unchecked `service httpd
     * graceful`.
     */
    public static function reloadApache(): bool
    {
        foreach (['/scripts/restartsrv_httpd', '/usr/sbin/apachectl graceful',
                  '/usr/sbin/apache2ctl graceful', 'systemctl reload httpd',
                  'systemctl reload apache2'] as $cmd) {
            $r = self::sh($cmd);
            if ($r['code'] === 0) { return true; }
        }
        Logger::warn('Could not reload Apache: no reload command on this host succeeded');
        return false;
    }

    // ── nginx (SERV-143) ─────────────────────────────────────────────────────
    //
    // A server running nginx without Apache had no WAF: everything above looks
    // for Apache, and the panel said "it needs Apache". ModSecurity 3 with the
    // nginx connector runs the same rules. On AlmaLinux and Rocky nothing
    // packages the connector, so backend/install/nginx-waf.sh builds it for the
    // exact nginx installed and rebuilds it when nginx is updated, recording
    // what happened in state.json. Everything here READS that file and the
    // files nginx loads; none of it assumes the build worked.

    /**
     * Tests only: which server to act for. The nginx path has to be exercised
     * on a test box that also runs Apache, where server() would answer
     * 'apache'; root-prefixing (setRoot) cannot help there, because the real
     * nginx binary and /etc/nginx are what is being tested.
     */
    private static ?string $serverOverride = null;
    public static function setServer(?string $s): void { self::$serverOverride = $s; }

    /** Where the build script records the module's state. */
    public static function nginxStatePath(): string
    {
        return self::confDir() . '/nginx/state.json';
    }

    /** The build script, as installed. */
    public static function nginxScript(): string
    {
        return dirname(__DIR__) . '/install/nginx-waf.sh';
    }

    /**
     * 'apache', 'nginx' or null. Apache wins when both are present: on cPanel
     * nginx is the caching proxy in front of Apache, and the rules run in
     * Apache there, as before.
     */
    public static function server(): ?string
    {
        if (self::$serverOverride !== null) {
            return self::$serverOverride === '' ? null : self::$serverOverride;
        }
        if (self::apachePresent()) { return 'apache'; }
        return self::nginxBinary() !== null ? 'nginx' : null;
    }

    /** What the panel names as the engine, read from what is installed. */
    private static function engineName(): ?string
    {
        $s = self::server();
        if ($s === 'apache') { return 'ModSecurity 2 (Apache module)'; }
        if ($s === 'nginx') {
            $v = self::modsecVersion();
            return 'ModSecurity ' . ($v ?? '3') . ' (nginx module)';
        }
        return null;
    }

    public static function nginxBinary(): ?string
    {
        foreach (['/usr/sbin/nginx', '/usr/local/sbin/nginx', '/usr/local/nginx/sbin/nginx'] as $b) {
            if (is_file(self::$root . $b)) { return self::$root . $b; }
        }
        return null;
    }

    /**
     * The module as state.json describes it, and whether nginx is actually
     * told to load it.
     *
     * 'loaded' needs all three: the build said ok, the .so it names exists,
     * and a load_module line naming it is in a file nginx reads. The guard
     * that parks the WAF before nginx starts on a mismatched version empties
     * that line -- so after an nginx update this goes false at once, and the
     * panel stops saying "on" before anyone has to notice.
     *
     * @return array{state:string,reason:string,nginx_version:string,built_for:string,
     *               source:string,module:string,libmodsecurity:string,loaded:bool,at:int}
     */
    public static function nginxModule(): array
    {
        $raw = @file_get_contents(self::nginxStatePath());
        $j = is_string($raw) ? json_decode($raw, true) : null;
        $j = is_array($j) ? $j : [];
        $m = [];
        foreach (['state', 'reason', 'nginx_version', 'built_for', 'source', 'module', 'libmodsecurity', 'json'] as $k) {
            $m[$k] = isset($j[$k]) && is_scalar($j[$k]) ? (string) $j[$k] : '';
        }
        if ($m['state'] === '') { $m['state'] = 'none'; }
        $m['at'] = (int) ($j['at'] ?? 0);

        $so = $m['module'];
        $loaded = $m['state'] === 'ok' && $so !== '' && is_file($so);
        if ($loaded && $m['source'] !== 'packaged') {
            $loaded = false;
            foreach (self::nginxLoadFiles() as $lf) {
                $body = is_readable($lf) ? (string) @file_get_contents($lf) : '';
                if (preg_match('/^\s*load_module\s+' . preg_quote($so, '/') . '\s*;/m', $body)) {
                    $loaded = true;
                    break;
                }
            }
        }
        $m['loaded'] = $loaded;
        return $m;
    }

    /** Every place the build script may put the load_module line. */
    private static function nginxLoadFiles(): array
    {
        $r = (string) self::$root;
        return [
            $r . '/usr/share/nginx/modules/zz-serverscrub-modsecurity.conf',
            $r . '/etc/nginx/modules-enabled/zz-serverscrub-modsecurity.conf',
            self::confDir() . '/nginx/load-module.conf',
        ];
    }

    /** Where custom rules live on nginx; our config Includes it. */
    public static function nginxCustomRulesPath(): string
    {
        return self::confDir() . '/custom_rules.conf';
    }

    /**
     * One more than rule 30116 allows. ModSecurity 3 stops adding fields at
     * this limit and says nothing (Transaction::addArgument, 3.0.18), so a
     * lower one -- it was 1000 -- hides every field after it from every rule.
     */
    const NGINX_ARGS_LIMIT = 25001;

    /**
     * Whether ModSecurity 2 as packaged for Apache gains from JIT (SERV-143
     * decision 4). Measured on AlmaLinux 8, mod_security 2.9.6, SELinux
     * enforcing, same CRS: 455 KB bodies took the same time with
     * httpd_execmem off and on (14.8 s / 14.8 s, 26.4 s / 26.3 s), so the
     * boolean changes nothing there and is not offered for Apache.
     */
    const APACHE_MODSEC_USES_JIT = false;

    /**
     * PCRE JIT and SELinux (SERV-143 decision, 18 Dec 2026).
     *
     * SELinux enforcing with httpd_execmem off (the EL default) refuses the
     * executable memory JIT needs, silently -- no denial is logged -- and the
     * WAF falls back to the PCRE interpreter. On AlmaLinux 8, nginx: a
     * 147 KB page-builder save took 2.8 s instead of 0.08 s, 445 KB 25 s
     * instead of 0.26 s, 1 MB over a minute, with the worker (and every
     * connection on it) at full CPU. cPanel requires SELinux disabled, so
     * cPanel never meets this.
     *
     * ServerScrub never flips the boolean by itself: it lets every web
     * server process, PHP included, map writable+executable memory, which is
     * the administrator's call. What is checked is the same either way: the
     * first design read only 16 KB of a body without JIT, and anything after
     * that much padding passed unread (Shakaal 4.42.1 #74). The slow OWASP
     * rules now stand down past 16 KB of form data, as on Apache, which has
     * no JIT at all; without JIT 16 KB of one long value cost 0.34 s.
     *
     * @return array{applies:bool,blocked:bool,allowed:bool,server:?string,
     *               last_change:?array,message:string}
     */
    public static function regexJit(): array
    {
        $srv = self::server();
        $r   = (string) self::$root;
        $enf = trim((string) @file_get_contents($r . '/sys/fs/selinux/enforce'));
        $b   = trim((string) @file_get_contents($r . '/sys/fs/selinux/booleans/httpd_execmem'));
        $usesJit = $srv === 'nginx' || ($srv === 'apache' && self::APACHE_MODSEC_USES_JIT);
        $applies = $usesJit && $enf === '1' && $b !== '';
        $blocked = $applies && $b[0] === '0';
        $chg = json_decode((string) Database::setting('waf_regex_jit_change', ''), true);
        $name = $srv === 'nginx' ? 'nginx' : 'Apache';
        $msg = '';
        if ($blocked) {
            $msg = 'WAF regex acceleration off (SELinux): httpd_execmem is off, so the WAF checks '
                 . 'patterns without JIT, which is slower. Every request is checked in the same way '
                 . 'either way. Allowing it relaxes SELinux '
                 . 'for the web server (' . $name . ' and PHP may then use executable memory).';
        }
        return ['applies' => $applies, 'blocked' => $blocked, 'allowed' => $applies && !$blocked,
                'server' => $srv,
                'last_change' => is_array($chg) ? $chg : null, 'message' => $msg];
    }

    /** For WAFHealth: the regex-JIT warning, or ''. */
    public static function regexJitWarning(): string
    {
        return self::regexJit()['message'];
    }

    /**
     * The panel's one-click allow / undo. Only ever called from an admin's
     * click; nothing else in ServerScrub changes this boolean. Logged with
     * who and when, then the config is rewritten and the web server
     * reloaded, which recompiles the patterns -- with JIT once it is allowed.
     */
    public static function setRegexJit(bool $allow, string $who): array
    {
        $st = self::regexJit();
        if (!$st['applies']) {
            return ['success' => false, 'error' => 'SELinux is not enforcing here (or the WAF engine '
                  . 'does not use JIT), so there is nothing to allow or undo.'];
        }
        $want = $allow ? '1' : '0';
        $res = self::sh('setsebool -P httpd_execmem ' . $want);
        clearstatcache();
        $now = self::regexJit();
        if ($now['allowed'] !== $allow) {
            return ['success' => false, 'error' => 'setsebool did not change httpd_execmem: '
                  . trim((string) ($res['out'] ?? '')), 'jit' => $now];
        }
        $rec = ['allow' => $allow, 'who' => $who, 'at' => time()];
        Database::setSetting('waf_regex_jit_change', (string) json_encode($rec));
        Logger::warn('WAF regex JIT ' . ($allow ? 'ALLOWED (httpd_execmem on)' : 'undone (httpd_execmem off)')
                     . ' by ' . $who);
        $apply = self::reapplyConfig();
        return ['success' => true, 'jit' => self::regexJit(), 'apply' => $apply,
                'note' => $apply['applied'] ? null : ('The setting changed, but the WAF config was not '
                          . 'rewritten: ' . (string) ($apply['message'] ?? '') . ' Until the web server '
                          . 'is reloaded, patterns run as before.')];
    }

    /** The OWASP XSS rule ids (941100-941999) in this rule set, for nginx. @return int[] */
    private static function crsXssIds(?string $crsDir): array
    {
        $ids = [];
        foreach ($crsDir ? (glob($crsDir . '/rules/*941*.conf') ?: []) : [] as $f) {
            if (preg_match_all('/\bid:\s*(941[1-9]\d{2})\b/', (string) @file_get_contents($f), $m)) {
                foreach ($m[1] as $id) { $ids[(int) $id] = true; }
            }
        }
        $ids = array_keys($ids);
        sort($ids);
        return $ids;
    }

    /**
     * The error-page mark (setenv) taken off a rule text. It is read by the
     * Apache config's <If>; nothing reads it in nginx, whose module is patched
     * instead (nginx-waf.sh), and ModSecurity 3's setenv is setenv(3): it
     * would mark the whole worker process, not the request.
     */
    private static function noDenyMark(string $s): string
    {
        return str_replace([' "setenv:SG_WAF_DENIED=1"', ',setenv:SG_WAF_DENIED=1', 'setenv:SG_WAF_DENIED=1,'], '', $s);
    }

    /**
     * ServerScrub's own rules for ModSecurity 3, derived from the Apache
     * config text, so the two cannot drift apart: nginx once had a second,
     * hand-written copy, and it missed every fix of 4.42.1 (#71-#86).
     *
     * Changed, each because of how libmodsecurity 3.0.18 works (its source):
     *  - 30101, 30102, 30139 left out, ctl:requestBodyLimit taken off: there
     *    is no per-request body limit, and REQUEST_BODY is always kept. The
     *    whole body is read, to 128 MB. An unknown ctl refuses the config.
     *  - 30159 added: a form past the 10 MB text limit is not split into
     *    fields at all, so it is refused (Apache reads its first 10 MB).
     *  - 30158 added: JSON sent without a Content-Length is parsed too.
     *    30141 needs the header.
     *  - JSON fields are named json.<name>, not <name>: "content" becomes
     *    json.content, and 30113's parameters are read under both names.
     *  - ruleRemoveTargetById takes one id (a range is read as its first
     *    number): the OWASP XSS rules are named one by one, or by tag when
     *    their ids cannot be read. Ids cost less than tags on many fields.
     *  - 30151's second link reads the field itself. MATCHED_VAR is the last
     *    match only, so a second "content" could hide the first.
     *
     * @param int[] $xssIds
     */
    private static function nginxOwnRules(string $apache, array $xssIds): ?string
    {
        $end = strpos($apache, "    # -- end of ServerScrub's own rules --");
        if ($end === false) { return null; }
        $lines = [];
        foreach (explode("\n", str_replace("\r\n", "\n", substr($apache, 0, $end))) as $l) {
            $n = count($lines);
            if ($n && substr($lines[$n - 1], -1) === '\\') { $lines[] = '    ' . trim($l); continue; }
            if (preg_match('/^\s*Sec(?:Rule|Action)\s/', $l)) { $lines[] = trim($l); }
        }
        // One entry per rule: all its links, continuations included.
        $rules = []; $open = false; $cur = [];
        foreach ($lines as $l) {
            $cur[] = ($open && strncmp($l, 'Sec', 3) === 0 ? '    ' : '') . $l;
            if (substr($l, -1) === '\\') { continue; }
            $open = (bool) preg_match('/[",]chain[",]/', $l);
            if (!$open) { $rules[] = implode("\n", $cur); $cur = []; }
        }
        if ($cur) { return null; }

        $xss = function (string $field) use ($xssIds): string {
            if (!$xssIds) { return 'ctl:ruleRemoveTargetByTag=attack-xss;ARGS:' . $field; }
            return implode(',', array_map(function (int $id) use ($field): string {
                return 'ctl:ruleRemoveTargetById=' . $id . ';ARGS:' . $field;
            }, $xssIds));
        };
        $capMp = self::inspectionLimits()['multipart_text'];
        $out = [
            'SecRule REQUEST_HEADERS:Content-Type "@rx (?i)^application/(?:[\w.+-]*\+)?json" \\' . "\n"
            . '    "id:30158,phase:1,pass,nolog,t:none,chain"' . "\n"
            . '    SecRule &REQUEST_HEADERS:Content-Length "@eq 0" "ctl:requestBodyProcessor=JSON"',
            'SecRule REQBODY_PROCESSOR "@streq URLENCODED" \\' . "\n"
            . '    "id:30159,phase:2,deny,status:413,log,auditlog,t:none,ctl:auditLogParts=-I,skipAfter:SERVERSCRUB_PHASE2_END,chain,'
            . 'msg:\'ServerScrub: a form body too large for the WAF to read (more than ' . $capMp . ' bytes)\'"' . "\n"
            . '    SecRule REQUEST_BODY_LENGTH "@gt ' . $capMp . '" "t:none"',
        ];
        $seen = 0;
        foreach ($rules as $r) {
            $id = preg_match('/\bid:(\d+)/', $r, $m) ? $m[1] : '';
            if (in_array($id, ['30101', '30102', '30139'], true)) { continue; }
            $r = self::noDenyMark($r);
            $r = preg_replace('/,ctl:requestBodyLimit=\d+/', '', $r);
            // ModSecurity 3 refuses a chain link with no action list ("Expecting an action"):
            // 30103's last link is bare once the deny mark is taken off, and nginx -t failed.
            $r = preg_replace('/^(\s*SecRule \S+ "[^"]*")$/m', '$1 "t:none"', $r);
            $r = str_replace('ctl:ruleRemoveTargetById=941000-941999;ARGS:content', $xss('json.content'), $r);
            $r = str_replace('ctl:ruleRemoveTargetByTag=attack-xss;ARGS:actions', $xss('actions'), $r);
            $r = preg_replace('/ARGS:content\b/', 'ARGS:json.content', $r);
            if ($id === '30113') {
                $r = preg_replace_callback('/^SecRule (\S+)/', function (array $m): string {
                    return $m[0] . '|' . str_replace('ARGS:', 'ARGS:json.', $m[1]);
                }, $r);
            }
            if ($id === '30151') {
                $r = preg_replace('/SecRule MATCHED_VAR (.*) "t:none/', 'SecRule ARGS:json.content $1 "t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls', $r);
            }
            if (strncmp($id, '3011', 4) === 0) { $seen++; }
            $out[] = $r;
        }
        return $seen >= 4 ? implode("\n", $out) . "\n" : null;
    }

    /** For WAFHealth: why the WAF is not running in nginx, or '' (also '' off nginx). */
    public static function nginxProblem(): string
    {
        return self::server() === 'nginx' ? self::nginxNotAvailable() : '';
    }

    /**
     * Why the WAF cannot run in this nginx right now, or '' when it can.
     *
     * The wording follows the spec: a module that WAS working and failed to
     * rebuild after an nginx update is "WAF OFF: module rebuild failed", with
     * the build's own reason; one that never built is "not available on this
     * server". Neither ever reads as "on".
     */
    private static function nginxNotAvailable(): string
    {
        $r = (string) self::$root;
        $conf = $r . '/etc/nginx/nginx.conf';
        $body = is_readable($conf) ? (string) @file_get_contents($conf) : '';
        if (!is_dir($r . '/etc/nginx/conf.d')
            || !preg_match('#^\s*include\s+(?:/etc/nginx/)?conf\.d/\*\.conf\s*;#m', $body)) {
            return 'The WAF is not available on this server: nginx.conf does not include '
                 . '/etc/nginx/conf.d/*.conf inside http {}, which is where ServerScrub puts the '
                 . 'WAF switch. nginx was not changed.';
        }

        $m = self::nginxModule();
        if ($m['loaded']) { return ''; }

        $reason = $m['reason'] !== '' ? $m['reason'] : 'no reason was recorded';
        $script = self::nginxScript();
        switch ($m['state']) {
            case 'failed':
                if ($m['built_for'] !== '') {
                    return 'WAF OFF: module rebuild failed: ' . $reason . '. nginx '
                         . ($m['nginx_version'] ?: '') . ' is serving without the WAF. Run `bash '
                         . $script . ' build` to try again.';
                }
                return 'The WAF is not available on this server: the ModSecurity module for nginx '
                     . 'could not be built: ' . $reason . '. Run `bash ' . $script . ' build` to try again.';
            case 'rebuild_pending':
                return 'WAF OFF: ' . $reason . '.';
            case 'building':
                return $m['built_for'] !== ''
                    ? 'WAF OFF: module rebuild in progress for nginx ' . $m['nginx_version']
                      . ' (up to 15 minutes).'
                    : 'The WAF is not available yet: the ModSecurity module for nginx '
                      . $m['nginx_version'] . ' is being built (up to 15 minutes).';
            case 'ok':
                return 'WAF OFF: the ModSecurity module is built but nginx is not told to load it '
                     . '(its load_module line is missing). Run `bash ' . $script . ' build` to restore it.';
            case 'not_loaded':
            case 'disabled':
            case 'removed':
                return 'WAF OFF: ' . $reason . '.';
        }
        return 'The WAF is not available on this server: the ModSecurity module for nginx is not '
             . 'installed. Run `bash ' . $script . ' build` (it builds for the nginx installed, '
             . 'at most 15 minutes).';
    }

    /**
     * Our config for ModSecurity 3 in nginx.
     *
     * Same rules, same ids, same modes as the Apache config, and written to
     * the SAME file, so currentMode(), the audit-log path and the exclusion
     * re-apply read it unchanged. What differs is what libmodsecurity and
     * nginx accept: no <IfModule>, <LocationMatch> or <If> (Apache syntax,
     * which libmodsecurity refuses), Include rather than IncludeOptional, and
     * the audit log under /var/log/nginx, the one log directory SELinux lets
     * nginx write to on EL. The rules themselves come from the Apache text
     * ($apache) through nginxOwnRules(), never from a second copy.
     *
     * The include in conf.d is the switch: "modsecurity on" plus the rules
     * file. The guard in nginx-waf.sh moves it aside when the module is
     * parked, because the directive is unknown to an nginx without the module.
     */
    private static function writeNginxConfig(string $mode, ?string $crsDir, string $scan, string $excl, string $apache): array
    {
        $conf = self::confDir() . '/serverscrub-waf.conf';
        /* libmodsecurity opens the per-address collection with setuid, not
         * initcol:user= (ModSecurity 2's form), and refuses the whole file
         * otherwise: "Something wrong with initcol: collection must be `ip',
         * `global' or `resource'" (nginx -t on AlmaLinux 8, 18 Dec 2026).
         * Same key, same counters, same rule ids. */
        $scan = self::noDenyMark(str_replace('initcol:user=', 'setuid:', $scan));
        $own = self::nginxOwnRules($apache, self::crsXssIds($crsDir));
        if ($own === null) {
            return ['success' => false, 'error' => 'Could not derive the nginx rules from ServerScrub\'s own rule set, '
                  . 'so the config was not written.'];
        }
        $parts = preg_match('/^\s*SecAuditLogParts\s+([A-Z]+)\s*$/m', $apache, $pm) ? $pm[1] : 'ABFHZ';
        $rules = '';
        if ($crsDir) {
            $rules = 'Include ' . $crsDir . "/crs-setup.conf\n"
                   . 'Include ' . $crsDir . "/rules/*.conf\n";
        }
        /* Custom rules (WAF::addCustomRule) are Included after everything
         * else. The file must exist: libmodsecurity's Include of a missing
         * file is an error, and nginx -t would refuse the whole config. */
        $custom = self::nginxCustomRulesPath();
        if (!is_file($custom)
            && @file_put_contents($custom, "# ServerScrub custom WAF rules (added from the dashboard).\n") === false) {
            return ['success' => false, 'error' => 'Could not create ' . $custom];
        }
        $rules .= 'Include ' . $custom . "\n";

        $capMp = self::inspectionLimits()['multipart_text'];
        $jitTag = self::regexJit()['blocked'] ? 'blocked' : 'available';
        $argsLimit = self::NGINX_ARGS_LIMIT;
        $body = <<<CONF
# ServerScrub — WAF configuration (ModSecurity 3, nginx)
# Generated automatically. Change the mode from the dashboard, not here:
# edits are overwritten whenever the mode is changed.

SecRuleEngine {$mode}
SecRequestBodyAccess On
SecResponseBodyAccess Off

# The regex match limit ModSecurity 2 on Apache has built in (1500).
# ModSecurity 3 has none unless it is set: a 147 KB page-builder save took 20 s
# and a 400 KB one more than 60 s, with the nginx worker -- and every
# connection on it -- stuck at full CPU (AlmaLinux 8, 18 Dec 2026).
SecPcreMatchLimit 1500
SecPcreMatchLimitRecursion 1500

# The whole body is read, as on Apache. An earlier version read the first
# 128 KB (16 KB while SELinux denies regex JIT), and a payload behind that much
# padding passed every rule. What bounds the time now is the Apache design:
# past 16 KB of form data the OWASP attack rules stand down for ServerScrub's
# own linear ones. nginx's own limit is raised to match in
# zz-serverscrub-limits.conf. regex-jit: {$jitTag}
SecRequestBodyLimit 134217728
SecRequestBodyNoFilesLimit {$capMp}
SecRequestBodyLimitAction ProcessPartial
# ModSecurity 3 leaves fields past this limit unread, without a word. One more
# than rule 30116 allows, so such a request is refused, not passed unread.
SecArgumentsLimit {$argsLimit}

SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts {$parts}
SecAuditLogType Serial
SecAuditLog /var/log/nginx/modsec_audit.log

# ServerScrub's own rules: the Apache config's, by the same ids, written for
# ModSecurity 3 by WAFInstaller::nginxOwnRules(). The reasons are in
# writeConfig(). No path is exempt: nginx serves no panel under /serverscrub.
{$own}

{$scan}
{$rules}{$excl}
SecMarker SERVERSCRUB_PHASE2_END
CONF;
        if (@file_put_contents($conf, $body) === false) {
            return ['success' => false, 'error' => 'Could not write ' . $conf];
        }
        @chmod($conf, 0644);

        $inc = self::includePath();
        if ($inc === null) {
            return ['success' => false, 'error' => 'Could not locate /etc/nginx/conf.d'];
        }
        $switch = "# ServerScrub WAF (managed). Parked by nginx-waf.sh when the module is not loaded.\n"
                . "modsecurity on;\n"
                . "modsecurity_rules_file {$conf};\n";
        if (@file_put_contents($inc, $switch) === false) {
            return ['success' => false, 'error' => 'Could not write ' . $inc];
        }
        @chmod($inc, 0644);
        Database::setSetting('waf_include_path', $inc);

        $lim = self::writeNginxBodyLimit();
        if (!$lim['success']) { return $lim; }
        return ['success' => true, 'body_limit' => $lim['note']];
    }

    /** ModSecurity's SecRequestBodyLimit, as nginx writes it: 128 MB, as on Apache. */
    const NGINX_BODY_LIMIT = '128m';

    public static function nginxLimitsPath(): string
    {
        return (string) self::$root . '/etc/nginx/conf.d/zz-serverscrub-limits.conf';
    }

    /**
     * nginx's request-body ceiling, raised to the WAF's.
     *
     * nginx refuses any body over client_max_body_size with 413 BEFORE
     * ModSecurity sees it, and its default is 1 MB. On Apache the ceiling is
     * the WAF's own 128 MB (the Apache config explains why: page-builder
     * saves and media uploads). Left at 1 MB, enabling the WAF on nginx looked
     * like it broke Elementor and WooCommerce uploads -- it was nginx.
     *
     * Only the http-level DEFAULT is set: a server or location that sets its
     * own keeps it. And if the operator already set one at http level, theirs
     * stays and ours is not written -- a second one in the same block is
     * "directive is duplicate", which nginx -t refuses.
     *
     * In its own file, not in the WAF switch: the start guard parks the
     * switch after an nginx update, and that must not shrink uploads to 1 MB.
     *
     * @return array{success:bool,note:string,error?:string}
     */
    private static function writeNginxBodyLimit(): array
    {
        $path  = self::nginxLimitsPath();
        $other = self::nginxHttpBodyLimitElsewhere(basename($path));
        if ($other !== null) {
            if (is_file($path)) { @unlink($path); }
            return ['success' => true,
                    'note' => 'client_max_body_size is already set at http level (' . $other
                            . '); it was left as the operator set it'];
        }
        $body = "# ServerScrub WAF (managed): nginx's default request-body limit raised to the WAF's\n"
              . "# (SecRequestBodyLimit, as on Apache). Servers and locations that set their own keep it.\n"
              . 'client_max_body_size ' . self::NGINX_BODY_LIMIT . ";\n";
        if (@file_put_contents($path, $body) === false) {
            return ['success' => false, 'note' => '', 'error' => 'Could not write ' . $path];
        }
        @chmod($path, 0644);
        return ['success' => true, 'note' => 'client_max_body_size ' . self::NGINX_BODY_LIMIT . ' (http default)'];
    }

    /**
     * Where client_max_body_size is already set in nginx's http block, as
     * "file: value", or null. Reads nginx.conf and the files it includes at
     * http level (conf.d), tracking braces so a server or location setting is
     * not mistaken for an http one. Bounded: 200 files, 1 MB each.
     */
    public static function nginxHttpBodyLimitElsewhere(string $skipBase = ''): ?string
    {
        $r = (string) self::$root;
        $read = function (string $f): string {
            return (is_file($f) && filesize($f) <= 1048576) ? (string) @file_get_contents($f) : '';
        };
        $files = 0;
        $scan = null;
        $scan = function (string $file, array $stack) use (&$scan, &$files, $read, $r, $skipBase): ?string {
            if (++$files > 200 || basename($file) === $skipBase) { return null; }
            $src = preg_replace('/#[^\n]*/', '', $read($file));
            $tok = preg_split('/([{};])/', (string) $src, -1, PREG_SPLIT_DELIM_CAPTURE);
            $stmt = '';
            foreach ($tok as $t) {
                if ($t === '{') {
                    $stack[] = strtolower((string) strtok(trim($stmt), " \t\n"));
                    $stmt = '';
                } elseif ($t === '}') {
                    array_pop($stack);
                    $stmt = '';
                } elseif ($t === ';') {
                    $words = preg_split('/\s+/', trim($stmt));
                    $stmt = '';
                    $name = strtolower($words[0] ?? '');
                    if ($stack === ['http'] && $name === 'client_max_body_size') {
                        return basename($file) . ': ' . ($words[1] ?? '?');
                    }
                    if ($name === 'include' && isset($words[1]) && ($stack === ['http'] || $stack === [])) {
                        $g = $words[1][0] === '/' ? $words[1] : '/etc/nginx/' . $words[1];
                        foreach (glob($r . $g) ?: [] as $inc) {
                            $hit = $scan($inc, $stack);
                            if ($hit !== null) { return $hit; }
                        }
                    }
                } else {
                    $stmt .= $t;
                }
            }
            return null;
        };
        return $scan($r . '/etc/nginx/nginx.conf', []);
    }

    /**
     * The syntax check on nginx: `nginx -t`, which also loads the module and
     * parses every rule file through libmodsecurity. Same three outcomes as
     * validateApache(), which the Apache path still calls by name.
     *
     * @return array{ok:bool,ran:bool,binary:?string,output:string}
     */
    public static function validateNginx(): array
    {
        $bin = self::nginxBinary() ?? 'nginx';
        $r   = self::sh(escapeshellarg($bin) . ' -t');
        $out = trim($r['out']);
        if ($r['code'] === 127 || preg_match('/(No such file or directory|command not found)$/i', $out)) {
            return ['ok' => false, 'ran' => false, 'binary' => null,
                    'output' => 'Could not run nginx -t on this server'];
        }
        return ['ok' => $r['code'] === 0, 'ran' => true, 'binary' => $bin,
                'output' => $out === ''
                    ? ($r['code'] === 0 ? 'syntax is ok' : 'nginx -t exited ' . $r['code'] . ' without saying why')
                    : implode("\n", array_slice(explode("\n", $out), -5))];
    }

    /**
     * Reload whichever server runs the rules; true only if it took.
     *
     * On nginx a reload is a signal. `systemctl reload nginx` succeeds once
     * the HUP is delivered, and a master that then refuses the new
     * configuration logs [emerg] and carries on with the old one. On the test
     * box that is exactly what happened (a co-hosted server block on a port
     * SELinux forbids): every command said yes and the WAF was not loaded.
     * So the answer is read back: a successful reload starts NEW workers, a
     * refused one leaves the same ones. With no master running there is
     * nothing to ask, and the command's own answer is all there is.
     */
    public static function reloadServer(): bool
    {
        if (self::server() !== 'nginx') { return self::reloadApache(); }
        $master = self::nginxMaster();
        $before = $master > 0 ? self::nginxWorkers($master) : [];
        $sent = false;
        foreach (['systemctl reload nginx', escapeshellarg(self::nginxBinary() ?? 'nginx') . ' -s reload'] as $cmd) {
            if (self::sh($cmd)['code'] === 0) { $sent = true; break; }
        }
        if (!$sent) {
            Logger::warn('Could not reload nginx: no reload command on this host succeeded');
            return false;
        }
        if ($master <= 0 || $before === []) { return true; }
        for ($i = 0; $i < 20; $i++) {           // up to 5 s
            usleep(250000);
            $m = self::nginxMaster();
            if ($m <= 0) { continue; }
            if (array_diff(self::nginxWorkers($m), $before) !== []) { return true; }
        }
        Logger::warn('nginx was signalled to reload but started no new workers: it refused the configuration');
        return false;
    }

    private static function nginxMaster(): int
    {
        $p = (string) self::$root . '/run/nginx.pid';
        return is_readable($p) ? (int) trim((string) @file_get_contents($p)) : 0;
    }

    /** @return string[] worker pids of the master */
    private static function nginxWorkers(int $master): array
    {
        $r = self::sh('pgrep -P ' . $master);
        return array_values(array_filter(array_map('trim', explode("\n", $r['out'])), 'ctype_digit'));
    }

    /** Remove everything we installed. Used by the uninstaller. */
    public static function remove(): void
    {
        self::disableConfig();
        @unlink(self::confDir() . '/serverscrub-waf.conf');
        self::reloadServer();
    }
}
