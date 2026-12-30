<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/SignatureFeeds.php';
require_once __DIR__ . '/MailShieldStore.php';
require_once __DIR__ . '/MailGuard.php';
require_once __DIR__ . '/MailServer.php';
require_once __DIR__ . '/BoundedRun.php';

/**
 * ServerScrub — Mail Shield (SERV-115)
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 * During the December incident a hand-written block was pasted into Exim's
 * custom_begin_exiscan ACL so ClamAV would tag phishing and refuse malware.
 * About 19,800 messages went through it in a month and nothing in the product
 * knew it existed: not its state, not whether a cPanel update had removed it,
 * not what it refused. This makes that block product-managed, visible and
 * reversible, and adds attachment policy, outbound scanning and a quarantine.
 *
 * ── HOW IT IS WIRED ──────────────────────────────────────────────────────────
 * ONE file is written into Exim: the cPanel-supported insertion point
 * /usr/local/cpanel/etc/exim/acls/ACL_EXISCAN_BLOCK/custom_begin_exiscan,
 * which /scripts/buildeximconf pastes into the DATA ACL. /etc/exim.conf is
 * never edited, so a cPanel rebuild keeps the block. No MIME ACL is used: the
 * inspector parses MIME itself, which keeps the Exim side to one block.
 *
 * The ACL text is FIXED -- it does not change with settings. It runs the
 * inspector (backend/daemon/mailshield_inspect.py) and acts on its one-line
 * answer. Every setting lives in policy.json, which the inspector re-reads per
 * message. So an operator changing a rule never rebuilds Exim, and the only
 * config changes are enable, disable and repair.
 *
 * ── FAIL OPEN ────────────────────────────────────────────────────────────────
 * Exim turns a failed ${run} expansion into "451 temporary local problem" for
 * every message -- proven in docker while building this: one bad argument
 * deferred all mail. The ACL therefore supplies its own "deliver" answer when
 * the inspector fails, the inspector never exits non-zero, and every config
 * change is smoke-tested through `exim -bh` before Exim is restarted.
 *
 * ── WHAT IT WILL NOT DO ──────────────────────────────────────────────────────
 * Touch clamd's config or restart it (OwnClamd's boundary stands), rewrite or
 * strip a message, hold script-sent mail for anything short of confirmed
 * malware (PHP mail() is the transactional path of every shop on the server:
 * it is scanned from acl_not_smtp since SERV-146, and only a ClamAV official
 * signature or a ServerScrub fingerprint holds it; other hits are delivered
 * with a header), or report a message as scanned when the engine did not
 * answer.
 */
class MailShield
{
    public const MARKER     = 'SERVERSCRUB-MAILSHIELD-BEGIN';
    public const MARKER_END = 'SERVERSCRUB-MAILSHIELD-END';
    public const ACL_BLOCK  = 'ACL_EXISCAN_BLOCK';
    public const ACL_FILE   = 'custom_begin_exiscan';
    /** Bumped when the ACL text changes, so an upgrade re-installs it. */
    public const ACL_VERSION = 1;

    // Script mail (SERV-146): PHP mail() and sendmail never reach the DATA
    // ACL; they pass Exim's acl_not_smtp. cPanel's insertion point there is
    // custom_begin_outgoing_notsmtp_checkall. A hand-written file in that
    // slot is KEPT: our block goes in front of it and is cut out on disable.
    public const NS_BLOCK      = 'ACL_OUTGOING_NOTSMTP_CHECKALL_BLOCK';
    public const NS_FILE       = 'custom_begin_outgoing_notsmtp_checkall';
    public const NS_MARKER     = 'SERVERSCRUB-MAILSHIELD-NOTSMTP-BEGIN';
    public const NS_MARKER_END = 'SERVERSCRUB-MAILSHIELD-NOTSMTP-END';
    public const SCRIPT_ALERTS_PER_PASS = 20;

    /** Rules and their defaults (spec B, F, C; user decisions D1, D3, D4). */
    public const RULES = [
        'exec'              => 'quarantine',
        'double_ext'        => 'quarantine',
        'bytes_mismatch'    => 'quarantine',
        'zip_exec'          => 'quarantine',
        'macro'             => 'flag',
        'encrypted_archive' => 'flag',
        'html_smuggling'    => 'flag',
        'disk_image'        => 'flag',
        'uninspectable'     => 'flag',
        'malware'           => 'refuse',
        'phish'             => 'flag',
        'learned'           => 'report',
    ];
    public const ACTIONS = ['off', 'report', 'flag', 'quarantine', 'refuse'];

    public const LABELS = [
        'exec' => 'Executable, script or shortcut', 'double_ext' => 'Disguised name (invoice.pdf.exe)',
        'bytes_mismatch' => 'Executable bytes under a document name', 'zip_exec' => 'Executable inside a zip',
        'macro' => 'Office document with macros', 'encrypted_archive' => 'Password-protected archive',
        'html_smuggling' => 'HTML attachment that builds a download', 'disk_image' => 'ISO / IMG / VHD disk image',
        'uninspectable' => 'Could not inspect', 'malware' => 'ClamAV malware', 'phish' => 'ClamAV phishing',
        'learned' => 'ServerScrub learned fingerprint',
    ];

    /** Spec resource bounds. */
    public const EXPORT_EVERY   = 900;     // learned export, at most every 15 min
    public const PRESENCE_EVERY = 3600;    // config-presence check, hourly
    public const REBUILD_EVERY  = 3600;    // automatic rebuild, at most hourly

    private static array $paths = [];
    private static array $bins  = [];

    // ── Paths, overridable by tests ─────────────────────────────────────────

    public static function path(string $k): string
    {
        $d = [
            'acls'     => '/usr/local/cpanel/etc/exim/acls',
            'etc'      => '/etc/serverscrub-mailshield',
            'libexec'  => '/usr/local/libexec/serverscrub-mailshield',
            'pending'  => '/var/spool/serverscrub-mailshield/pending',
            'store'    => '/home/serverscrub-mailquarantine',
            'backup'   => '/home/serverscrub-backup/exim',
            'inspector'=> dirname(__DIR__) . '/daemon/mailshield_inspect.py',
            'milter'   => dirname(__DIR__) . '/daemon/sendlimit_milter.py',
        ];
        return self::$paths[$k] ?? $d[$k];
    }

    public static function bin(string $k): ?string
    {
        if (array_key_exists($k, self::$bins)) { return self::$bins[$k]; }
        $c = [
            'exim'    => ['/usr/sbin/exim', '/usr/bin/exim'],
            'build'   => ['/scripts/buildeximconf', '/usr/local/cpanel/scripts/buildeximconf'],
            'restart' => ['/scripts/restartsrv_exim', '/usr/local/cpanel/scripts/restartsrv_exim'],
            'python'  => ['/usr/libexec/platform-python', '/usr/bin/python3', '/usr/local/bin/python3'],
        ][$k] ?? [];
        foreach ($c as $p) { if (is_file($p) && is_executable($p)) { return $p; } }
        return null;
    }

    /** Postfix is the MTA (SERV-144). Test seam: $mta. */
    public static ?string $mta = null;
    public static function postfix(): bool
    {
        if (self::$mta !== null) { return self::$mta === 'postfix'; }
        return MailServer::isPostfix();
    }

    /**
     * On Postfix: is the milter in force for every message? Same test as the
     * sending limit (both milter lists, answering, heartbeat), because it is
     * the same process. Not in force = "Mail Shield NOT scanning".
     * @return array{ok:bool,reason:string}
     */
    public static ?array $milterProbe = null;   // tests
    public static function milterState(): array
    {
        $st = self::$milterProbe ?? MailGuard::sendLimitStatus();
        return ['ok' => !empty($st['enforced']), 'reason' => (string) ($st['reason'] ?? '')];
    }

    /** Tests only: point paths and binaries at a sandbox. */
    public static function overrideForTests(array $paths, array $bins): void
    {
        self::$paths = $paths;
        self::$bins  = $bins;
    }

    public static function aclFile(): string
    {
        return self::path('acls') . '/' . self::ACL_BLOCK . '/' . self::ACL_FILE;
    }

    public static function notSmtpFile(): string
    {
        return self::path('acls') . '/' . self::NS_BLOCK . '/' . self::NS_FILE;
    }

    // ── Running things, bounded ─────────────────────────────────────────────

    /**
     * Seconds each command may run before TERM; BoundedRun sends KILL 5 s
     * later. Tests shorten them through $limits.
     */
    public const LIMITS = ['build' => 300, 'bv' => 30, 'smoke' => 90, 'smoke_ns' => 90, 'restart' => 120,
                           'option' => 15, 'python' => 10, 'compile' => 30, 'mrm' => 30];
    /** @var array<string,int> tests */
    public static array $limits = [];

    public static function limit(string $step): int
    {
        return max(1, (int) (self::$limits[$step] ?? self::LIMITS[$step] ?? 60));
    }

    /**
     * Run a command, bounded (SERV-231): TERM at $timeout, KILL 5 s later, for
     * its whole process group, and pipes read without blocking, so this always
     * returns within $timeout + 10 s. It did not: `exim -bh` ignored TERM on a
     * production server and held the WHM request for 5.7 hours.
     *
     * @return array{0:int,1:string,2:bool} exit code, combined output, timed out
     */
    public static function run(array $argv, string $stdin = '', int $timeout = 60): array
    {
        $r = BoundedRun::argv($argv, $timeout, $stdin);
        if ($r['rc'] === 127 && $r['out'] === '' && $r['err'] === '' && $r['note'] !== '') { return [127, $r['note'], false]; }
        return [$r['rc'], $r['out'] . $r['err'] . ($r['note'] !== '' ? "\n[" . $r['note'] . ']' : ''), $r['timed_out']];
    }

    /** A command as an alert names it: the program's name and its arguments. */
    public static function describe(array $argv): string
    {
        $a = array_values(array_map('strval', $argv));
        if ($a) { $a[0] = basename($a[0]); }
        return implode(' ', $a);
    }

    /**
     * Run a command that starts a daemon (restartsrv_exim). Its output goes to
     * a file, not a pipe: a daemon that inherits the pipe keeps it open for
     * ever and the panel request never returns. Found in docker, where the
     * restarted Exim held run()'s stdout and the caller hung. Bounded as run()
     * is (SERV-231).
     *
     * @return array{0:int,1:string,2:bool}
     */
    public static function runToFile(array $argv, int $timeout = 120): array
    {
        $out = (string) tempnam(sys_get_temp_dir(), 'ssms');
        $r = BoundedRun::shell('exec ' . implode(' ', array_map('escapeshellarg', $argv))
                             . ' </dev/null >' . escapeshellarg($out) . ' 2>&1', $timeout);
        $o = (string) @file_get_contents($out, false, null, 0, BoundedRun::MAX_BYTES);
        @unlink($out);
        return [(int) $r['rc'], $o . ($r['note'] !== '' ? "\n[" . $r['note'] . ']' : ''), $r['timed_out']];
    }

    // ── Is it possible here at all ──────────────────────────────────────────

    /**
     * Whether Mail Shield can run on this server, and if not, why not.
     * Nothing is written when it cannot (spec, Failure behaviour).
     *
     * @return array{available:bool,reason:string,exim:?string,conf:string,python:?string,
     *               clamd:?string,exim_user:string}
     */
    public static function availability(): array
    {
        $r = ['available' => false, 'reason' => '', 'exim' => self::bin('exim'), 'conf' => '',
              'python' => null, 'clamd' => null, 'exim_user' => '', 'mta' => 'exim'];
        if (self::postfix()) {
            // SERV-144: the same inspector, run by ServerScrub's Postfix milter
            // (the sending-limit one). No Exim, no ACL, no rebuild.
            $r['mta'] = 'postfix';
            $r['python'] = self::python();
            if ($r['python'] === null) { $r['reason'] = 'no Python 3.6 or newer for the milter'; return $r; }
            if (!is_file(self::path('milter'))) { $r['reason'] = 'ServerScrub\'s Postfix milter is not installed (' . self::path('milter') . ')'; return $r; }
            $r['clamd'] = self::clamdSocket();
            $r['available'] = true;
            return $r;
        }
        if ($r['exim'] === null) { $r['reason'] = 'Exim is not installed'; return $r; }
        if (!is_dir(self::path('acls') . '/' . self::ACL_BLOCK)) {
            $r['reason'] = 'the cPanel Exim ACL directory ' . self::path('acls') . '/' . self::ACL_BLOCK . ' does not exist';
            return $r;
        }
        if (self::bin('build') === null) { $r['reason'] = 'cPanel\'s buildeximconf is missing'; return $r; }
        $r['python'] = self::python();
        if ($r['python'] === null) { $r['reason'] = 'no Python 3.6 or newer for the inspector'; return $r; }
        $r['conf']      = self::eximOption('configure_file') ?: '/etc/exim.conf';
        $r['exim_user'] = self::eximOption('exim_user') ?: 'mailnull';
        $r['clamd']     = self::clamdSocket();
        $r['available'] = true;
        return $r;
    }

    private static ?string $python = null;

    public static function python(): ?string
    {
        if (self::$python !== null) { return self::$python ?: null; }
        $p = self::bin('python');
        if ($p !== null) {
            [$rc, $o] = self::run([$p, '-c', 'import sys; print(sys.version_info >= (3, 6))'], '', self::limit('python'));
            if ($rc !== 0 || trim($o) !== 'True') { $p = null; }
        }
        self::$python = (string) $p;
        return $p;
    }

    public static function eximOption(string $name): string
    {
        $e = self::bin('exim');
        if ($e === null || !preg_match('/^[a-z_]+$/', $name)) { return ''; }
        [, $o] = self::run([$e, '-bP', $name], '', self::limit('option'));
        // `-bP configure_file` prints the bare path, not "configure_file = x".
        // Reading it as the usual form returned '' and the fallback
        // /etc/exim.conf, which does not exist on a stock Exim: the first
        // enable in docker was rolled back for "non-existent configuration".
        if ($name === 'configure_file') {
            return preg_match('#^\s*(/\S+)\s*$#m', $o, $m) ? $m[1] : '';
        }
        return preg_match('/^\s*' . $name . '\s*=\s*(.*?)\s*$/m', $o, $m) ? $m[1] : '';
    }

    /** The clamd socket the mail path uses: Exim's own av_scanner first. */
    public static function clamdSocket(): ?string
    {
        // Exim's own setting wins, whether or not clamd is up right now: a
        // policy written while clamd is restarting must still point at it,
        // or scanning would not resume when clamd does (acceptance 8).
        $av = self::eximOption('av_scanner');
        if (preg_match('#^clamd:\s*(/\S+)#', $av, $m)) { return $m[1]; }
        foreach (['/var/clamd', '/run/clamd.scan/clamd.sock', '/var/run/clamd.scan/clamd.sock',
                  '/run/clamav/clamd.sock', '/var/run/clamav/clamd.ctl', '/run/clamav/clamd.ctl'] as $s) {
            if (@filetype($s) === 'socket') {
                Database::setSetting('ms_clamd_socket', $s);
                return $s;
            }
        }
        $known = (string) Database::setting('ms_clamd_socket', '');
        return $known !== '' ? $known : null;
    }

    /** A boolean main option: `exim -bP x` prints "x" or "no_x", never "x = ...". */
    public static function eximFlag(string $name): bool
    {
        $e = self::bin('exim');
        if ($e === null || !preg_match('/^[a-z_]+$/', $name)) { return false; }
        [, $o] = self::run([$e, '-bP', $name], '', self::limit('option'));
        return (bool) preg_match('/^\s*' . $name . '\s*$/m', $o);
    }

    // ── Settings ────────────────────────────────────────────────────────────

    public static function enabled(): bool
    {
        return Database::setting('ms_enabled', '0') === '1';
    }

    public static function ruleAction(string $rule): string
    {
        $v = (string) Database::setting('ms_rule_' . $rule, self::RULES[$rule] ?? 'flag');
        if (!in_array($v, self::ACTIONS, true)) { $v = self::RULES[$rule] ?? 'flag'; }
        // "report" only means something for signature sources; elsewhere it is flag.
        if ($v === 'report' && !in_array($rule, ['learned'], true)) { $v = 'flag'; }
        return $v;
    }

    /** What a web-shell feed hit does to MAIL. Report unless promoted (req 15). */
    public static function feedMailAction(string $feed): string
    {
        $v = (string) Database::setting('ms_feed_' . $feed, 'report');
        return in_array($v, ['report', 'flag', 'quarantine', 'refuse'], true) ? $v : 'report';
    }

    public static function retainDays(): int { return max(1, min(365, (int) Database::setting('ms_retain_days', '30'))); }
    public static function storeMaxMb(): int { return max(100, min(2048, (int) Database::setting('ms_store_mb', '2048'))); }
    public static function storeMaxMessages(): int { return max(100, min(5000, (int) Database::setting('ms_store_max', '5000'))); }
    public static function holdEnabled(): bool { return Database::setting('ms_hold_enabled', '1') === '1'; }
    public static function bulkFactor(): int { return max(2, min(100, (int) Database::setting('ms_bulk_factor', '5'))); }
    public static function bulkMin(): int { return max(20, min(100000, (int) Database::setting('ms_bulk_min', '200'))); }
    public static function flagPrefix(): string { return self::cleanPrefix((string) Database::setting('ms_flag_prefix', '[Warning: {reason}]')); }
    public static function phishPrefix(): string { return self::cleanPrefix((string) Database::setting('ms_phish_prefix', '[Possible phishing]')); }

    private static function cleanPrefix(string $s): string
    {
        return substr(trim((string) preg_replace('/[\x00-\x1f"\\\\$]+/', '', $s)), 0, 60);
    }

    /** @return string[] */
    public static function listSetting(string $key): array
    {
        $out = [];
        foreach (preg_split('/[\s,]+/', (string) Database::setting($key, '')) as $v) {
            $v = strtolower(trim($v));
            if ($v !== '') { $out[] = $v; }
        }
        return array_values(array_unique($out));
    }

    /** Validators for the list settings. A loose allow-list entry would exempt more than meant. */
    private const LISTS = [
        'allow_senders' => ['ms_allow_senders', '/^[^@\s",]+@[a-z0-9.-]+\.[a-z]{2,}$/i'],
        'allow_domains' => ['ms_allow_domains', '/^(?=.{3,253}$)[a-z0-9-]+(\.[a-z0-9-]+)+$/i'],
        'allow_sha256'  => ['ms_allow_sha256', '/^[a-f0-9]{64}$/i'],
        'hold_exempt'   => ['ms_hold_exempt', '/^[a-z0-9._%+-]+(@[a-z0-9.-]+\.[a-z]{2,})?$/i'],
        'tx_mailboxes'  => ['ms_tx_mailboxes', '/^[a-z0-9._%+-]+(@[a-z0-9.-]+\.[a-z]{2,})?$/i'],
    ];

    /**
     * Save settings through the same clamp-and-report pattern as
     * MailGuard::saveSettings: every value goes back out through the getter
     * that clamps it, and anything adjusted or rejected is said.
     */
    public static function saveSettings(array $in): array
    {
        $saved = [];
        $rejected = [];
        if (isset($in['rules']) && is_array($in['rules'])) {
            foreach ($in['rules'] as $rule => $action) {
                if (!isset(self::RULES[$rule])) { $rejected['rules.' . $rule] = 'unknown rule'; continue; }
                if (!in_array($action, self::ACTIONS, true)) { $rejected['rules.' . $rule] = 'not one of ' . implode('/', self::ACTIONS); continue; }
                Database::setSetting('ms_rule_' . $rule, (string) $action);
                $eff = self::ruleAction($rule);
                $saved['rules.' . $rule] = $eff;
                if ($eff !== $action) { $rejected['rules.' . $rule] = 'saved as ' . $eff . ' (report applies to signature sources only)'; }
            }
        }
        if (isset($in['feeds']) && is_array($in['feeds'])) {
            foreach ($in['feeds'] as $feed => $action) {
                if (!isset(SignatureFeeds::catalogue()[$feed])) { $rejected['feeds.' . $feed] = 'unknown feed'; continue; }
                if (!in_array($action, ['report', 'flag', 'quarantine', 'refuse'], true)) { $rejected['feeds.' . $feed] = 'invalid action'; continue; }
                Database::setSetting('ms_feed_' . $feed, (string) $action);
                $saved['feeds.' . $feed] = self::feedMailAction($feed);
            }
        }
        $nums = ['retain_days' => ['ms_retain_days', 'retainDays'], 'store_mb' => ['ms_store_mb', 'storeMaxMb'],
                 'store_max' => ['ms_store_max', 'storeMaxMessages'], 'bulk_factor' => ['ms_bulk_factor', 'bulkFactor'],
                 'bulk_min' => ['ms_bulk_min', 'bulkMin']];
        foreach ($nums as $k => [$key, $getter]) {
            if (!array_key_exists($k, $in)) { continue; }
            if (!is_numeric($in[$k])) { $rejected[$k] = 'not a number'; continue; }
            $asked = (int) $in[$k];
            Database::setSetting($key, (string) $asked);
            $eff = self::$getter();
            Database::setSetting($key, (string) $eff);
            $saved[$k] = (string) $eff;
            if ($eff !== $asked) { $rejected[$k] = sprintf('adjusted from %d to %d, which is the usable range', $asked, $eff); }
        }
        if (array_key_exists('hold_enabled', $in)) {
            Database::setSetting('ms_hold_enabled', !empty($in['hold_enabled']) ? '1' : '0');
            $saved['hold_enabled'] = self::holdEnabled() ? '1' : '0';
        }
        foreach (['flag_prefix' => 'ms_flag_prefix', 'phish_prefix' => 'ms_phish_prefix'] as $k => $key) {
            if (!array_key_exists($k, $in)) { continue; }
            $v = self::cleanPrefix((string) $in[$k]);
            if ($v === '') { $rejected[$k] = 'a prefix cannot be empty'; continue; }
            Database::setSetting($key, $v);
            $saved[$k] = $v;
            if ($v !== trim((string) $in[$k])) { $rejected[$k] = 'quotes, backslashes, $ and control characters removed'; }
        }
        foreach (self::LISTS as $k => [$key, $re]) {
            if (!array_key_exists($k, $in)) { continue; }
            $clean = [];
            foreach (preg_split('/[\s,]+/', (string) $in[$k]) as $v) {
                $v = strtolower(trim($v));
                if ($v === '') { continue; }
                if (preg_match($re, $v)) { $clean[] = $v; }
                else { $rejected[$k] = 'ignored "' . substr($v, 0, 40) . '"'; }
            }
            $v = implode(',', array_unique($clean));
            Database::setSetting($key, $v);
            $saved[$k] = $v;
        }
        if ($saved !== []) {
            Logger::info('Mail Shield settings changed: ' . implode(', ', array_map(
                function ($k, $v) { return "$k=$v"; }, array_keys($saved), $saved)));
            if (self::enabled()) { self::writePolicy(); }
        }
        return ['success' => true, 'saved' => $saved, 'rejected' => $rejected];
    }

    /** Every setting with the value actually in force. */
    public static function settings(): array
    {
        $rules = [];
        foreach (self::RULES as $r => $def) {
            $rules[$r] = ['action' => self::ruleAction($r), 'default' => $def, 'label' => self::LABELS[$r]];
        }
        $feeds = [];
        foreach (SignatureFeeds::catalogue() as $f => $c) {
            $feeds[$f] = ['action' => self::feedMailAction($f), 'label' => $c['label'], 'file_action' => SignatureFeeds::action($f)];
        }
        return [
            'enabled' => self::enabled(), 'rules' => $rules, 'feeds' => $feeds, 'actions' => self::ACTIONS,
            'flag_prefix' => self::flagPrefix(), 'phish_prefix' => self::phishPrefix(),
            'retain_days' => self::retainDays(), 'store_mb' => self::storeMaxMb(), 'store_max' => self::storeMaxMessages(),
            'hold_enabled' => self::holdEnabled(), 'bulk_factor' => self::bulkFactor(), 'bulk_min' => self::bulkMin(),
            'allow_senders' => implode(', ', self::listSetting('ms_allow_senders')),
            'allow_domains' => implode(', ', self::listSetting('ms_allow_domains')),
            'allow_sha256'  => implode(', ', self::listSetting('ms_allow_sha256')),
            'hold_exempt'   => implode(', ', self::listSetting('ms_hold_exempt')),
            'tx_mailboxes'  => implode(', ', self::listSetting('ms_tx_mailboxes')),
            'ranges' => ['retain_days' => [1, 365], 'store_mb' => [100, 2048], 'store_max' => [100, 5000],
                         'bulk_factor' => [2, 100], 'bulk_min' => [20, 100000]],
        ];
    }

    // ── The policy the inspector reads ──────────────────────────────────────

    /** Name prefixes ClamAV reports for each web-shell feed (see SignatureFeeds::feedFor). */
    public const FEED_PREFIXES = [
        'lmd' => ['rfxn', 'lmd.', '{hex}', '{md5}', '{sa}', '{yara}'],
        'pmf' => ['yara.', '*php_malware'],
    ];

    public static function policy(): array
    {
        $rules = [];
        foreach (array_keys(self::RULES) as $r) { $rules[$r] = self::ruleAction($r); }
        $feeds = [];
        foreach (array_keys(SignatureFeeds::catalogue()) as $f) {
            $feeds[$f] = ['prefixes' => self::FEED_PREFIXES[$f] ?? [], 'mail_action' => self::feedMailAction($f)];
        }
        $usage = MailShieldStore::usage();
        return [
            'v' => 1, 'enabled' => self::enabled(), 'rules' => $rules, 'feeds' => $feeds,
            'flag_prefix' => self::flagPrefix(), 'phish_prefix' => self::phishPrefix(),
            'allow' => ['senders' => self::listSetting('ms_allow_senders'),
                        'domains' => self::listSetting('ms_allow_domains'),
                        'sha256'  => self::listSetting('ms_allow_sha256')],
            'held' => self::activeHoldMailboxes(),
            'store_full' => $usage['full'],
            'clamd_socket' => self::clamdSocket() ?? '',
            'learned_file' => self::path('etc') . '/learned-sha256.txt',
            'pending_dir' => self::path('pending'),
            'scan_dir' => self::scanDir(),
            'max_bytes' => 52428800,
            'written_at' => time(),
        ];
    }

    /** Atomic write, readable by the Exim user and nobody else. */
    /** /etc/serverscrub-mailshield: root-owned, group of the Exim user, 0750. */
    private static function ensureEtc(): bool
    {
        $dir = self::path('etc');
        if (!is_dir($dir) && !@mkdir($dir, 0750, true)) { return false; }
        @chmod($dir, 0750);
        self::chgrpExim($dir);
        // SERV-251: files written by an older version carry the wrong group;
        // every rewrite puts the group right on all of them, not only the new one.
        foreach (['policy.json', 'learned-sha256.txt'] as $f) {
            if (is_file($dir . '/' . $f)) { @chmod($dir . '/' . $f, 0640); self::chgrpExim($dir . '/' . $f); }
        }
        return true;
    }

    public static function writePolicy(): bool
    {
        $dir = self::path('etc');
        if (!self::ensureEtc()) { return false; }
        $tmp = $dir . '/.policy.json.' . getmypid();
        $ok = @file_put_contents($tmp, json_encode(self::policy(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) !== false;
        if ($ok) {
            @chmod($tmp, 0640);
            self::chgrpExim($tmp);
            $ok = @rename($tmp, $dir . '/policy.json');
        }
        if (!$ok) {
            @unlink($tmp);
            Logger::event('mailshield', 'high', '', $dir, 'Mail Shield could not write its policy file; the inspector keeps the previous one');
        }
        return $ok;
    }

    /**
     * SERV-251: the user AND group Exim runs ${run} as. Exim switches to
     * exim_user:exim_group (mailnull:mail on cPanel), not to the user's
     * primary group. The files were chgrp'd to mailnull's own group, so the
     * inspector could not read policy.json, ran with no clamd socket, and
     * logged scan=none for every message on production. The group comes from
     * `exim -bP exim_group` (Debian-exim, exim, mail ... on plain Linux), with
     * 'mail' as the fallback. Names or numbers, as Exim prints them.
     * @var ?array{user:string,group:string} tests
     */
    public static ?array $eximIds = null;
    public static function eximIds(): array
    {
        if (self::$eximIds !== null) { return self::$eximIds; }
        if (self::$eximIdsCache !== null) { return self::$eximIdsCache; }   // two exim -bP per process, not per file
        $u = self::eximOption('exim_user') ?: 'mailnull';
        $g = self::eximOption('exim_group') ?: 'mail';
        return self::$eximIdsCache = ['user' => $u, 'group' => $g];
    }
    private static ?array $eximIdsCache = null;

    /**
     * SERV-251: exim_group's gid plus every group whose member list names
     * exim_user, comma-separated; '' when none can be read. Bounded: one
     * `getent group`.
     */
    private static function eximGroupList(array $ids): string
    {
        $r = BoundedRun::argv(['getent', 'group'], 10);
        $gids = [];
        foreach (preg_split('/\R/', (string) $r['out']) as $line) {
            $f = explode(':', trim($line));
            if (count($f) < 4) { continue; }
            if ($f[0] === $ids['group'] || $f[2] === $ids['group']) { $gids[$f[2]] = true; continue; }
            if (in_array($ids['user'], array_map('trim', explode(',', $f[3])), true)) { $gids[$f[2]] = true; }
        }
        if (ctype_digit($ids['group'])) { $gids[$ids['group']] = true; }
        return implode(',', array_keys($gids));
    }

    /** chgrp/chown take a name or a number; Exim may print either. */
    private static function idArg(string $v)
    {
        return ctype_digit($v) ? (int) $v : $v;
    }

    private static function chgrpExim(string $path): void
    {
        $g = self::eximIds()['group'];
        if (!@chgrp($path, self::idArg($g)) && $g !== 'mail') { @chgrp($path, 'mail'); }
    }

    // ── The ACL ─────────────────────────────────────────────────────────────

    /** The block written into custom_begin_exiscan. Fixed text; settings live in policy.json. */
    public static function renderAcl(string $python, string $inspector, string $policy): string
    {
        foreach ([$python, $inspector, $policy] as $p) {
            if (!preg_match('#^/[A-Za-z0-9._/-]+$#', $p)) {
                throw new InvalidArgumentException('unsafe path for the Exim ACL: ' . $p);
            }
        }
        $v = self::ACL_VERSION;
        $begin = self::MARKER;
        $end = self::MARKER_END;
        return <<<ACL
#{$begin} v{$v}
# Managed by ServerScrub Mail Shield. Edits here are overwritten: change
# settings in the ServerScrub panel, or disable Mail Shield to remove this.
# Fails open: if the inspector cannot answer, the message is delivered.
warn
  regex = \\N(?s).\\N
  set acl_m_ssms_s = \${if eq{\$sender_address}{}{-}{\$sender_address}}
  set acl_m_ssms_u = \${if eq{\$authenticated_id}{}{-}{\$authenticated_id}}
  set acl_m_ssms_r = \${sg{\$recipients}{\\N[\\s]+\\N}{}}
  set acl_m_ssms = \${run{{$python} -IS {$inspector} --policy {$policy} --eml \$spool_directory/scan/\$message_exim_id/\$message_exim_id.eml --id \$message_exim_id --sender \$acl_m_ssms_s --auth \$acl_m_ssms_u --rcpts \$acl_m_ssms_r}{\$value}{a="deliver" log="v=1 id=\$message_exim_id a=deliver scan=error rule=inspector-failed"}}
warn
  condition = \${if def:acl_m_ssms}
  logwrite = ServerScrub-MailShield: \${extract{log}{\$acl_m_ssms}}
deny
  condition = \${if eq{\${extract{a}{\$acl_m_ssms}}}{refuse}}
  message = 550 5.7.1 Message refused by content policy
  log_message = ServerScrub-MailShield refused
warn
  condition = \${if eq{\${extract{a}{\$acl_m_ssms}}}{quarantine}}
  control = freeze/no_tell
  add_header = X-ServerScrub-Quarantine: \$message_exim_id
warn
  condition = \${if !eq{\${extract{hdr}{\$acl_m_ssms}}}{}}
  add_header = X-ServerScrub-MailShield: \${extract{hdr}{\$acl_m_ssms}}
warn
  condition = \${if !eq{\${extract{pfx}{\$acl_m_ssms}}}{}}
  remove_header = Subject
  add_header = Subject: \${extract{pfx}{\$acl_m_ssms}}\$rh_Subject:
#{$end}

ACL;
    }

    /**
     * The non-SMTP block (SERV-146). Script mail is never refused for content
     * and never gets a subject change: confirmed malware is frozen for the
     * quarantine; any other hit gets the header and an alert. The one deny is
     * the store-full case, where confirmed malware cannot be held.
     */
    public static function renderNotSmtpAcl(string $python, string $inspector, string $policy): string
    {
        foreach ([$python, $inspector, $policy] as $p) {
            if (!preg_match('#^/[A-Za-z0-9._/-]+$#', $p)) {
                throw new InvalidArgumentException('unsafe path for the Exim ACL: ' . $p);
            }
        }
        $v = self::ACL_VERSION;
        $begin = self::NS_MARKER;
        $end = self::NS_MARKER_END;
        return <<<ACL
#{$begin} v{$v}
# Managed by ServerScrub Mail Shield: script mail (PHP mail(), sendmail).
# Held only for confirmed malware; anything else is labelled and alerted.
# Fails open: if the inspector cannot answer, the message is delivered.
warn
  regex = \\N(?s).\\N
  set acl_m_ssms_s = \${if eq{\$sender_address}{}{-}{\$sender_address}}
  set acl_m_ssms_r = \${sg{\$recipients}{\\N[\\s]+\\N}{}}
  set acl_m_ssms = \${run{{$python} -IS {$inspector} --policy {$policy} --eml \$spool_directory/scan/\$message_exim_id/\$message_exim_id.eml --id \$message_exim_id --sender \$acl_m_ssms_s --auth - --rcpts \$acl_m_ssms_r --origin script --uid \$originator_uid}{\$value}{a="deliver" log="v=1 id=\$message_exim_id a=deliver dir=out scan=error rule=inspector-failed src=script uid=\$originator_uid script=-"}}
warn
  condition = \${if def:acl_m_ssms}
  logwrite = ServerScrub-MailShield: \${extract{log}{\$acl_m_ssms}}
deny
  condition = \${if eq{\${extract{a}{\$acl_m_ssms}}}{refuse}}
  message = Message refused by content policy
  log_message = ServerScrub-MailShield refused
warn
  condition = \${if eq{\${extract{a}{\$acl_m_ssms}}}{quarantine}}
  control = freeze/no_tell
  add_header = X-ServerScrub-Quarantine: \$message_exim_id
warn
  condition = \${if !eq{\${extract{hdr}{\$acl_m_ssms}}}{}}
  add_header = X-ServerScrub-MailShield: \${extract{hdr}{\$acl_m_ssms}}
#{$end}

ACL;
    }

    public static function isOursNotSmtp(string $text): bool
    {
        return strpos($text, self::NS_MARKER) !== false;
    }

    /** A non-SMTP file with our block cut out: whatever was there before us. */
    public static function stripNotSmtp(string $text): string
    {
        return (string) preg_replace('/#' . self::NS_MARKER . '.*?#' . self::NS_MARKER_END . "\\n?\\n?/s", '', $text);
    }

    /** Our block in front of the operator's own rules, which are kept. */
    public static function mergeNotSmtp(string $ours, ?string $current): string
    {
        $theirs = $current === null ? '' : self::stripNotSmtp($current);
        return $ours . (trim($theirs) !== '' ? $theirs : '');
    }

    /**
     * Is our block inside acl_not_smtp in the LIVE config? cPanel versions
     * without the insertion point drop the file silently, and the panel must
     * then say script mail is not scanned rather than claim it is.
     */
    public static function notSmtpLive(string $conf): bool
    {
        if (!preg_match('/^acl_not_smtp:[ \\t]*$/m', $conf, $m, PREG_OFFSET_CAPTURE)) { return false; }
        $from = $m[0][1] + strlen($m[0][0]);
        $rest = substr($conf, $from);
        // The section ends at the next ACL name or the next "begin".
        if (preg_match('/^(?:[A-Za-z0-9_]+:[ \\t]*$|begin\\s)/m', $rest, $n, PREG_OFFSET_CAPTURE)) {
            $rest = substr($rest, 0, $n[0][1]);
        }
        return strpos($rest, self::NS_MARKER) !== false;
    }

    public static function wantedNotSmtpAcl(): ?string
    {
        $py = self::python();
        if ($py === null) { return null; }
        return self::renderNotSmtpAcl($py, self::path('libexec') . '/inspect.py', self::path('etc') . '/policy.json');
    }

    /** Write the non-SMTP file, or remove it for null. */
    private static function putNotSmtp(?string $text): bool
    {
        $f = self::notSmtpFile();
        if ($text === null || trim($text) === '') { return !is_file($f) || @unlink($f); }
        if (!is_dir(dirname($f)) && !@mkdir(dirname($f), 0755, true)) { return false; }
        $tmp = $f . '.serverscrub-tmp';
        if (@file_put_contents($tmp, $text) === false) { return false; }
        @chmod($tmp, 0644);
        return @rename($tmp, $f);
    }

    public static function isOurs(string $text): bool
    {
        return strpos($text, self::MARKER) !== false;
    }

    /** The ACL as it should be on this server right now, or null when it cannot be built. */
    public static function wantedAcl(): ?string
    {
        $py = self::python();
        if ($py === null) { return null; }
        return self::renderAcl($py, self::path('libexec') . '/inspect.py', self::path('etc') . '/policy.json');
    }

    /** Copy the inspector where the Exim user can run it: root-owned, 0755. */
    public static function installInspector(): bool
    {
        $dir = self::path('libexec');
        if (!is_dir($dir) && !@mkdir($dir, 0755, true)) { return false; }
        // The inspector is installed as a module and precompiled; the file the
        // ACL runs is a launcher that imports it. Exim starts a fresh Python
        // for every message, and compiling 600 lines each time was part of
        // the 837 ms p95 the docker run added to SMTP DATA. The Exim user
        // cannot write __pycache__, so without this Python recompiled every
        // time. A missing or stale .pyc only costs speed: Python falls back
        // to the source. The ACL text and its path do not change.
        $mod = $dir . '/mailshield_inspect.py';
        // The hourly presence check calls this too: leave an identical install
        // alone rather than invalidate the compiled copy under live mail.
        if (is_file($mod) && is_file($dir . '/inspect.py')
            && @sha1_file($mod) === @sha1_file(self::path('inspector'))
            && @file_get_contents($dir . '/inspect.py') === self::launcher($dir)
            && glob($dir . '/__pycache__/mailshield_inspect.*.pyc')) {
            return true;
        }
        $tmp = $dir . '/.mailshield_inspect.py.' . getmypid();
        if (!@copy(self::path('inspector'), $tmp)) { return false; }
        @chmod($tmp, 0644);
        if (!@rename($tmp, $mod)) { @unlink($tmp); return false; }
        $py = self::python();
        if ($py !== null && $py !== '') {
            self::run([$py, '-I', '-m', 'py_compile', $mod], '', self::limit('compile'));
            $cache = $dir . '/__pycache__';
            if (is_dir($cache)) {
                @chmod($cache, 0755);
                foreach ((array) glob($cache . '/mailshield_inspect.*.pyc') as $f) { @chmod($f, 0644); }
            }
        }
        $tmp = $dir . '/.inspect.py.' . getmypid();
        if (@file_put_contents($tmp, self::launcher($dir)) === false) { return false; }
        @chmod($tmp, 0755);
        if (!@rename($tmp, $dir . '/inspect.py')) { @unlink($tmp); return false; }
        return true;
    }

    /**
     * The script the ACL runs. Every failure, including a module that will not
     * import, answers "deliver": the same fail-open line the inspector writes.
     */
    public static function launcher(string $dir): string
    {
        $d = var_export($dir, true);
        return <<<PY
# ServerScrub Mail Shield launcher (generated; edits are overwritten).
# Runs the precompiled inspector. Any failure delivers the message.
import sys
FAIL_OPEN = 'a="deliver" hdr="" pfx="" log="v=1 a=deliver scan=error"\\n'
try:
    sys.path.insert(0, {$d})
    from mailshield_inspect import main
except Exception:
    sys.stdout.write(FAIL_OPEN)
    sys.exit(0)
try:
    sys.exit(main(sys.argv[1:]))
except Exception:
    sys.stdout.write(FAIL_OPEN)
    sys.exit(0)

PY;
    }

    public static function scanDir(): string
    {
        return dirname(self::path('pending')) . '/scan';
    }

    private static function ensurePendingDir(): bool
    {
        $d = self::path('pending');
        // The parent must be traversable by the Exim user. mkdir -p made it
        // 0750 root:root, and in docker every quarantine note the inspector
        // tried to write was silently lost: messages froze and nothing moved.
        $parent = dirname($d);
        if (!is_dir($parent) && !@mkdir($parent, 0755, true)) { return false; }
        @chmod($parent, 0755);
        if (!is_dir($d) && !@mkdir($d, 0750)) { return false; }
        // Where the inspector puts a private copy for clamd's ALLMATCHSCAN
        // when a report-only feed matched first. 1733: anyone may create, no
        // one but root may list, so a copy's random name is its only key.
        $scan = self::scanDir();
        if (!is_dir($scan)) { @mkdir($scan, 01733); }
        @chmod($scan, 01733);
        // SERV-251: owner exim_user, group exim_group, the identity ${run} has.
        $ids = self::eximIds();
        @chown($d, self::idArg($ids['user']));
        self::chgrpExim($d);
        return true;
    }

    /** Prefix of a validation error that is a timeout, not an answer from Exim. */
    public const TIMED_OUT = 'TIMED OUT: ';

    /** The error text for a step that was stopped at its limit: names the step and the command (req 4). */
    public static function timedOut(string $step, array $argv, int $limit): string
    {
        return self::TIMED_OUT . $step . ' did not finish within ' . $limit . ' s and was killed: ' . self::describe($argv);
    }

    /**
     * Rebuild Exim from the ACL files and prove the result before using it.
     *
     * $previous is what the ACL file held before this change (null = absent);
     * on any failure it is put back and Exim is rebuilt again but NOT
     * restarted, so the running daemon keeps the config it already has.
     *
     * A step that times out has FAILED (SERV-231): nothing is "done" that was
     * not seen to finish. The one exception is $smokeTimeoutFatal = false,
     * which disable passes: taking Mail Shield's block OUT must not be undone
     * because a test message did not come back. The config still has to pass
     * `exim -bV`; the unverified test message is a step and an alert.
     *
     * @return array{ok:bool,error:string,steps:string[],warning?:string}
     */
    public static function applyConfig(?string $previous, bool $expectMarker, $previousNs = false, bool $smokeTimeoutFatal = true): array
    {
        $steps = [];
        $build = self::bin('build');
        $exim  = self::bin('exim');
        if ($build === null || $exim === null) { return ['ok' => false, 'error' => 'buildeximconf or exim missing', 'steps' => $steps]; }

        [$rc, $o, $to] = self::run([$build], '', self::limit('build'));
        $steps[] = 'buildeximconf exit ' . $rc;
        $err = '';
        if ($to) { $err = self::timedOut('buildeximconf', [$build], self::limit('build')); }
        elseif ($rc !== 0) { $err = 'buildeximconf failed: ' . self::tail($o); }
        $unverified = '';
        if ($err === '') {
            $err = self::validate($expectMarker);
            if (!$smokeTimeoutFatal && strpos($err, self::TIMED_OUT) === 0 && strpos($err, 'test message did not finish') !== false) {
                $unverified = $err;
                $err = '';
            }
        }

        if ($err === '') {
            $out = ['ok' => true, 'error' => '', 'steps' => $steps];
            if ($unverified !== '') {
                $out['steps'][] = 'test message NOT verified: ' . substr($unverified, strlen(self::TIMED_OUT));
                $out['warning'] = 'The Exim config passed exim -bV, but ' . substr($unverified, strlen(self::TIMED_OUT)) . '; the change was kept.';
                Logger::event('mailshield', 'high', '', 'exim', 'Mail Shield: ' . $unverified . '. The change removes Mail Shield\'s block and the config passed exim -bV, so it was kept.');
            }
            $rs = self::bin('restart');
            if ($rs !== null) {
                [$rrc, $ro, $rto] = self::runToFile([$rs], self::limit('restart'));
                $out['steps'][] = 'restartsrv_exim exit ' . $rrc;
                if ($rto) {
                    $t = self::timedOut('the Exim restart', [$rs], self::limit('restart'));
                    $out['steps'][] = $t;
                    $out['warning'] = trim(($out['warning'] ?? '') . ' The new config is in place and tested, but the Exim restart did not finish: the running Exim may still use the previous config.');
                    Logger::event('mailshield', 'critical', '', 'exim', 'Mail Shield: ' . $t . '. The validated config is in place; the running Exim may still use the previous one.');
                } elseif ($rrc !== 0) {
                    Logger::event('mailshield', 'critical', '', 'exim', 'Mail Shield: Exim restart reported a failure after a validated config change: ' . self::tail($ro));
                }
            } else {
                $out['steps'][] = 'no restartsrv_exim; Exim picks the config up on its next restart';
            }
            Database::setSetting('ms_last_rebuild', (string) time());
            return $out;
        }

        // ROLL BACK. The daemon in memory still has the old config; the file
        // on disk is what a local `sendmail` reads, so it is restored at once.
        self::putAcl($previous);
        if ($previousNs !== false) { self::putNotSmtp($previousNs); }
        // Said only when read back: "restored" is a claim about the file.
        $f = self::aclFile();
        $back = $previous === null ? !is_file($f) : @file_get_contents($f) === $previous;
        [$brc, , $bto] = self::run([$build], '', self::limit('build'));
        $steps[] = 'rolled back' . ($back ? ' (the previous block restored byte for byte)' : ' (the previous block could NOT be restored)')
                 . ', buildeximconf exit ' . $brc;
        // SERV-243: when the test message is what timed out, sending it again
        // through the restored config costs another N seconds and will almost
        // certainly time out the same way (enable took 2N+13 = 193 s). The
        // restored config is the one Exim already runs; it gets -bV only.
        $smokeHung = strpos($err, self::TIMED_OUT) === 0 && strpos($err, 'test message did not finish') !== false;
        $again = $bto ? self::timedOut('buildeximconf (rollback)', [$build], self::limit('build')) : self::validate(false, !$smokeHung);
        if ($again === '') {
            $note = $smokeHung ? ' The restored config passed exim -bV; its test message was not re-sent, because the test message is what timed out.' : '';
        } elseif (strpos($again, self::TIMED_OUT) === 0) {
            $note = ' The restored config could not be re-verified: ' . substr($again, strlen(self::TIMED_OUT)) . '.';
        } else {
            $note = ' ROLLBACK ALSO FAILS VALIDATION: ' . $again;
        }
        $steps[] = trim($note) !== '' ? trim($note) : 'the restored config passed validation';
        Logger::event('mailshield', 'critical', '', 'exim',
            'Mail Shield config change failed validation and was rolled back'
            . ($back ? ' (the previous block restored byte for byte)' : ' (the previous block could NOT be restored)')
            . '; Exim was not restarted. ' . $err . $note);
        return ['ok' => false, 'error' => $err . $note . ($back ? '' : ' The previous block could NOT be restored.'), 'steps' => $steps];
    }

    /** '' when the live config parses, carries (or lacks) the marker as expected, and accepts a test message. */
    public static function validate(bool $expectMarker, bool $sendTestMessage = true): string
    {
        $exim = (string) self::bin('exim');
        $conf = self::eximOption('configure_file') ?: '/etc/exim.conf';
        $argv = [$exim, '-C', $conf, '-bV'];
        [$rc, $o, $to] = self::run($argv, '', self::limit('bv'));
        if ($to) { return self::timedOut('the Exim config test', $argv, self::limit('bv')); }
        if ($rc !== 0) { return 'exim -bV failed: ' . self::tail($o); }
        $text = (string) @file_get_contents($conf);
        if ($expectMarker && !self::isOurs($text)) { return 'the rebuilt config does not contain the Mail Shield block'; }
        if (!$sendTestMessage) { return ''; }
        $err = self::smoke($exim, $conf);
        if ($err === '' && self::notSmtpLive($text)) { $err = self::smokeNotSmtp($exim); }
        return $err;
    }

    /**
     * The -bh smoke only exercises SMTP. A broken acl_not_smtp would fail
     * every PHP mail() on the server, so a local message goes through it too,
     * with -N: received through the ACL, then discarded instead of delivered.
     * No -C: the binary reads the same on-disk config, and -C can drop root.
     */
    public static function smokeNotSmtp(string $exim): string
    {
        $host = self::eximOption('primary_hostname') ?: 'localhost';
        $msg = "To: postmaster@$host\nSubject: Mail Shield script-mail self-test\n\n"
             . "Mail Shield validates its non-SMTP block with this message. Nothing is delivered (-N).\n";
        $argv = [$exim, '-N', '-odi', '-oi', '-t'];
        [$rc, $o, $to] = self::run($argv, $msg, self::limit('smoke_ns'));
        if ($to) { return self::timedOut('the Exim script-mail test message', $argv, self::limit('smoke_ns')); }
        foreach (['failed to expand', 'error in ACL', 'unknown ACL', 'temporarily rejected', 'Temporary local problem', 'internal error', 'not permitted in'] as $bad) {
            if (stripos($o, $bad) !== false) { return 'Exim script-mail test message: ' . self::tail($o, $bad); }
        }
        if ($rc !== 0) { return 'Exim script-mail test message: exit ' . $rc . ' ' . self::tail($o); }
        return '';
    }

    /**
     * Push one message through the DATA ACL with `exim -bh`.
     *
     * NECESSARY, not belt-and-braces: Exim compiles an ACL when it is first
     * used, so `exim -bV` passes a config whose ACL has an unknown condition,
     * and the first real message then gets "451 temporary local problem".
     * A refusal for a policy reason is fine; a temporary failure, an
     * expansion failure or an ACL error is not. Its exit code means nothing
     * (a policy refusal exits non-zero) -- but a TIMEOUT does: the message was
     * never seen through, so nothing was verified (SERV-231).
     */
    public static function smoke(string $exim, string $conf): string
    {
        $host = self::eximOption('primary_hostname') ?: 'localhost';
        $rcpt = 'postmaster@' . $host;
        $smtp = "EHLO serverscrub-selftest\r\nMAIL FROM:<>\r\nRCPT TO:<$rcpt>\r\nDATA\r\n"
              . "From: ServerScrub self-test <>\r\nTo: <$rcpt>\r\nSubject: Mail Shield config self-test\r\n\r\n"
              . "Mail Shield validates its Exim block with this message. Nothing is delivered.\r\n.\r\nQUIT\r\n";
        $argv = [$exim, '-C', $conf, '-bh', '127.0.0.1'];
        [, $o, $to] = self::run($argv, $smtp, self::limit('smoke'));
        if ($to) { return self::timedOut('the Exim test message', $argv, self::limit('smoke')); }
        foreach (['failed to expand', 'error in ACL', 'unknown ACL', 'temporarily rejected', 'Temporary local problem', 'internal error'] as $bad) {
            if (stripos($o, $bad) !== false) { return 'Exim test message: ' . self::tail($o, $bad); }
        }
        return '';
    }

    private static function tail(string $o, string $around = ''): string
    {
        $o = trim($o);
        if ($around !== '' && ($p = stripos($o, $around)) !== false) { $o = substr($o, max(0, $p - 80), 300); }
        return substr((string) preg_replace('/\s+/', ' ', $o), -300);
    }

    /** Write (or remove, for null) the ACL file. */
    private static function putAcl(?string $text): bool
    {
        $f = self::aclFile();
        if ($text === null) { return !is_file($f) || @unlink($f); }
        $tmp = $f . '.serverscrub-tmp';
        if (@file_put_contents($tmp, $text) === false) { return false; }
        @chmod($tmp, 0644);
        return @rename($tmp, $f);
    }

    // ── Enable, disable, repair ─────────────────────────────────────────────

    /**
     * Turn Mail Shield on. An existing hand-written custom_begin_exiscan is
     * backed up first and its behaviour (phish tag + deliver, malware refuse)
     * is what the defaults reproduce (req 2).
     */
    public static function enable(string $by = ''): array
    {
        $av = self::availability();
        if (!$av['available']) {
            return ['success' => false, 'error' => 'Mail Shield is not available on this server: ' . $av['reason']];
        }
        if ($av['mta'] === 'postfix') { return self::enablePostfix($by); }
        $f = self::aclFile();
        $previous = is_file($f) ? (string) file_get_contents($f) : null;
        if ($previous !== null && trim($previous) !== '' && !self::isOurs($previous)) {
            $dir = self::path('backup') . '/' . date('Ymd-His');
            if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
                return ['success' => false, 'error' => 'could not create the backup folder ' . $dir . '; nothing was changed'];
            }
            if (@file_put_contents($dir . '/' . self::ACL_FILE, $previous) === false) {
                return ['success' => false, 'error' => 'could not back up the existing ' . self::ACL_FILE . '; nothing was changed'];
            }
            Database::setSetting('ms_backup', $dir . '/' . self::ACL_FILE);
            Logger::event('mailshield', 'medium', '', $f, 'Mail Shield backed up the existing hand-written Exim block to ' . $dir . ' before replacing it');
        }
        if (!self::installInspector()) { return ['success' => false, 'error' => 'could not install the inspector into ' . self::path('libexec')]; }
        if (!self::ensurePendingDir()) { return ['success' => false, 'error' => 'could not create ' . self::path('pending')]; }
        Database::setSetting('ms_enabled', '1');
        self::exportLearned(true);
        if (!self::writePolicy()) {
            Database::setSetting('ms_enabled', '0');
            return ['success' => false, 'error' => 'could not write the policy file; nothing was changed in Exim'];
        }
        $acl = (string) self::wantedAcl();
        if (!self::putAcl($acl)) {
            Database::setSetting('ms_enabled', '0');
            return ['success' => false, 'error' => 'could not write ' . $f];
        }
        // Script mail (SERV-146). Not fatal: without it SMTP mail is still
        // scanned, and the panel says script mail is not.
        $nf = self::notSmtpFile();
        $previousNs = is_file($nf) ? (string) file_get_contents($nf) : null;
        if ($previousNs !== null && trim(self::stripNotSmtp($previousNs)) !== '' && !self::isOursNotSmtp($previousNs)) {
            Logger::event('mailshield', 'medium', '', $nf, 'Mail Shield put its script-mail block in front of the existing hand-written rules in ' . $nf . '; they are kept and restored on disable');
        }
        if (!self::putNotSmtp(self::mergeNotSmtp((string) self::wantedNotSmtpAcl(), $previousNs))) {
            Logger::event('mailshield', 'high', '', $nf, 'Mail Shield could not write ' . $nf . '; script mail (PHP mail(), sendmail) is NOT scanned');
        }
        $r = self::applyConfig($previous, true, $previousNs);
        if (!$r['ok']) {
            Database::setSetting('ms_enabled', '0');
            return ['success' => false, 'error' => 'Exim rejected the change and it was rolled back: ' . $r['error'], 'steps' => $r['steps']];
        }
        Database::setSetting('ms_presence_at', (string) time());
        Logger::event('mailshield', 'medium', '', 'exim', 'Mail Shield enabled' . ($by !== '' ? ' by ' . $by : ''));
        // SERV-251: prove it scans, as Exim's user. On; but not claimed healthy.
        $probe = self::inspectorProbe();
        $warn = $r['warning'] ?? '';
        if (!$probe['ok']) { $warn = trim($warn . ' Mail Shield is on but NOT scanning: ' . $probe['why'] . '.'); }
        return ['success' => true, 'steps' => $r['steps'], 'probe' => $probe] + ($warn !== '' ? ['warning' => $warn] : []);
    }

    /**
     * Postfix: Mail Shield is the policy file's `enabled`, which the milter
     * re-reads per message. Nothing in main.cf or master.cf changes here; the
     * milter is installed (and removed byte for byte) with ServerScrub itself.
     */
    private static function enablePostfix(string $by): array
    {
        if (!self::ensurePendingDir()) { return ['success' => false, 'error' => 'could not create ' . self::path('pending')]; }
        Database::setSetting('ms_enabled', '1');
        self::exportLearned(true);
        if (!self::writePolicy()) {
            Database::setSetting('ms_enabled', '0');
            return ['success' => false, 'error' => 'could not write the policy file; Mail Shield stays off'];
        }
        $m = self::milterState();
        Database::setSetting('ms_presence_at', (string) time());
        Logger::event('mailshield', 'medium', '', 'postfix', 'Mail Shield enabled on Postfix' . ($by !== '' ? ' by ' . $by : '')
            . ($m['ok'] ? '' : '; NOT scanning yet: ' . $m['reason']));
        return $m['ok'] ? ['success' => true, 'steps' => ['policy written; the milter applies it to the next message']]
                        : ['success' => true, 'warning' => 'Mail Shield is on but NOT scanning: ' . $m['reason'] . '. Mail still flows.'];
    }

    /** Remove only our file, restore the backup if there is one, rebuild (req 5). */
    public static function disable(string $by = ''): array
    {
        if (self::postfix()) {
            Database::setSetting('ms_enabled', '0');
            if (is_dir(self::path('etc'))) { self::writePolicy(); }
            Logger::event('mailshield', 'medium', '', 'postfix', 'Mail Shield disabled on Postfix' . ($by !== '' ? ' by ' . $by : ''));
            return ['success' => true, 'restored' => false, 'note' => 'the milter stops inspecting with the next message'];
        }
        $f = self::aclFile();
        $current = is_file($f) ? (string) file_get_contents($f) : null;
        $nf = self::notSmtpFile();
        $currentNs = is_file($nf) ? (string) file_get_contents($nf) : null;
        $nsOurs = $currentNs !== null && self::isOursNotSmtp($currentNs);
        if ($nsOurs && ($current === null || !self::isOurs($current))) {
            // Only the script-mail block is left: cut it out, keep the rest.
            Database::setSetting('ms_enabled', '0');
            if (is_dir(self::path('etc'))) { self::writePolicy(); }
            if (!self::putNotSmtp(self::stripNotSmtp($currentNs))) { return ['success' => false, 'error' => 'could not change ' . $nf]; }
            $r = self::applyConfig($current, false, $currentNs, false);
            if (!$r['ok']) { return ['success' => false, 'error' => 'Exim rejected the change and the script-mail block was left in place: ' . $r['error']]; }
            Logger::event('mailshield', 'medium', '', 'exim', 'Mail Shield script-mail block removed' . ($by !== '' ? ' by ' . $by : ''));
            return ['success' => true, 'restored' => false, 'steps' => $r['steps']] + (isset($r['warning']) ? ['warning' => $r['warning']] : []);
        }
        // Nothing of ours in Exim: no rebuild, no restart. Uninstall runs this
        // on every server, most of which never turned Mail Shield on.
        if ($current === null || !self::isOurs($current)) {
            Database::setSetting('ms_enabled', '0');
            if (is_dir(self::path('etc'))) { self::writePolicy(); }
            return ['success' => true, 'restored' => false,
                    'note' => $current === null ? 'Mail Shield was not in Exim' : 'the Exim block is not Mail Shield\'s; left untouched'];
        }
        $backup = (string) Database::setting('ms_backup', '');
        $restore = ($backup !== '' && is_file($backup)) ? (string) file_get_contents($backup) : null;
        Database::setSetting('ms_enabled', '0');
        self::writePolicy();
        if (!self::putAcl($restore)) { return ['success' => false, 'error' => 'could not change ' . $f]; }
        if ($nsOurs && !self::putNotSmtp(self::stripNotSmtp($currentNs))) {
            self::putAcl($current);
            Database::setSetting('ms_enabled', '1');
            self::writePolicy();
            return ['success' => false, 'error' => 'could not change ' . $nf . '; Mail Shield was left in place'];
        }
        $r = self::applyConfig($current, false, $nsOurs ? $currentNs : false, false);
        if (!$r['ok']) {
            Database::setSetting('ms_enabled', '1');
            return ['success' => false, 'error' => 'Exim rejected the change and Mail Shield was left in place: ' . $r['error']];
        }
        if ($restore !== null) { Database::setSetting('ms_backup', ''); }
        Logger::event('mailshield', 'medium', '', 'exim', 'Mail Shield disabled' . ($by !== '' ? ' by ' . $by : '')
            . ($restore !== null ? '; the previous hand-written block was restored from ' . $backup : ''));
        return ['success' => true, 'restored' => $restore !== null, 'steps' => $r['steps']] + (isset($r['warning']) ? ['warning' => $r['warning']] : []);
    }

    // ── Panel changes run as a background job (SERV-231 req 3) ─────────────

    /**
     * Enable, disable and repair rebuild and test Exim: minutes, bounded, but
     * far longer than a panel request may take -- cpsrvd serialises requests,
     * so one that waits stops the whole dashboard. The panel starts a job and
     * polls job(); the CLI and uninstall still call enable()/disable() direct.
     */
    public const JOB_ACTIONS = ['enable', 'disable', 'repair'];
    /** A job not finished after this long is dead: well past the worst bounded enable (about 20 minutes). */
    public const JOB_STALE = 3600;
    /** A job that has not recorded its process after this long never started. */
    public const JOB_START_GRACE = 60;
    /** @var ?callable tests: fn(string $id): bool, instead of starting a process */
    public static $jobStarter = null;

    /** @return array{success:bool,queued?:bool,job?:array,error?:string,code?:int} */
    public static function startJob(string $action, string $by = ''): array
    {
        if (!in_array($action, self::JOB_ACTIONS, true)) { return ['success' => false, 'code' => 400, 'error' => 'unknown Mail Shield action ' . $action]; }
        $cur = self::job();
        if (($cur['state'] ?? '') === 'running') {
            return ['success' => false, 'code' => 409, 'job' => $cur,
                    'error' => 'A Mail Shield ' . $cur['action'] . ' is already running; wait for it to finish'];
        }
        $id = date('YmdHis') . '-' . bin2hex(random_bytes(4));
        self::putJob(['id' => $id, 'action' => $action, 'by' => $by, 'state' => 'running', 'started' => time(),
                      'pid' => 0, 'finished' => 0, 'result' => null]);
        $started = self::$jobStarter !== null ? (bool) (self::$jobStarter)($id) : self::spawnJob($id);
        if (!$started) {
            self::finishJob($id, ['success' => false, 'error' => 'the background job could not be started; nothing was changed']);
            return ['success' => false, 'error' => 'the background job could not be started; nothing was changed', 'job' => self::job()];
        }
        return ['success' => true, 'queued' => true, 'job' => self::job()];
    }

    /** The current (or last) job. A running one whose process is gone is reported failed, never left "running". */
    public static function job(): array
    {
        $j = json_decode((string) Database::setting('ms_job', ''), true);
        if (!is_array($j) || !isset($j['id'])) { return ['state' => 'none']; }
        if (($j['state'] ?? '') === 'running') {
            $age = time() - (int) ($j['started'] ?? 0);
            $pid = (int) ($j['pid'] ?? 0);
            $why = '';
            if ($age > self::JOB_STALE) { $why = 'the background job did not finish within ' . self::JOB_STALE . ' s'; }
            elseif ($pid === 0 && $age > self::JOB_START_GRACE) { $why = 'the background job never started'; }
            elseif ($pid > 0 && DIRECTORY_SEPARATOR === '/' && !is_dir('/proc/' . $pid)) { $why = 'the background job ended without a result'; }
            if ($why !== '') {
                self::finishJob((string) $j['id'], ['success' => false, 'error' => $why . '; see Events for what it did']);
                $j = json_decode((string) Database::setting('ms_job', ''), true) ?: $j;
            }
        }
        return $j;
    }

    /** The job's own process: do the work, record the result. */
    public static function runJob(string $id): array
    {
        $j = json_decode((string) Database::setting('ms_job', ''), true);
        if (!is_array($j) || ($j['id'] ?? '') !== $id || ($j['state'] ?? '') !== 'running') {
            return ['success' => false, 'error' => 'no such Mail Shield job running: ' . $id];
        }
        $j['pid'] = getmypid();
        self::putJob($j);
        $by = (string) ($j['by'] ?? '');
        try {
            switch ($j['action']) {
                case 'enable':  $r = self::enable($by); break;
                case 'disable': $r = self::disable($by); break;
                default:
                    $c = self::presenceCheck(true);
                    $r = $c + ['success' => !empty($c['checked']) && (!empty($c['present']) || !empty($c['repaired']))];
            }
        } catch (Throwable $e) {
            $r = ['success' => false, 'error' => 'the ' . $j['action'] . ' job failed: ' . $e->getMessage()];
            Logger::event('mailshield', 'critical', '', 'exim', 'Mail Shield ' . $j['action'] . ' failed: ' . $e->getMessage());
        }
        self::finishJob($id, $r);
        return $r;
    }

    private static function finishJob(string $id, array $r): void
    {
        $j = json_decode((string) Database::setting('ms_job', ''), true);
        if (!is_array($j) || ($j['id'] ?? '') !== $id) { return; }
        $j['state'] = !empty($r['success']) ? 'done' : 'failed';
        $j['result'] = $r;
        $j['finished'] = time();
        self::putJob($j);
    }

    private static function putJob(array $j): void
    {
        Database::setSetting('ms_job', (string) json_encode($j));
    }

    /** Detached: setsid so it outlives the request, no pipe back to it. */
    private static function spawnJob(string $id): bool
    {
        if (DIRECTORY_SEPARATOR !== '/') { return false; }
        $php = self::phpCli();
        if ($php === null) { return false; }
        $cli = dirname(__DIR__) . '/cli/serverscrub.php';
        $setsid = is_executable('/usr/bin/setsid') ? '/usr/bin/setsid ' : (is_executable('/bin/setsid') ? '/bin/setsid ' : '');
        @exec(BoundedRun::shLine($setsid . 'nohup ' . escapeshellarg($php) . ' ' . escapeshellarg($cli) . ' mail-shield job ' . escapeshellarg($id)
            . ' </dev/null >/dev/null 2>&1' . BoundedRun::closeFdSuffix() . ' &'), $ignored, $rc);
        return (int) $rc === 0;
    }

    /** A CLI php: under cpsrvd PHP_BINARY is php-cgi, which will not run a script. */
    private static function phpCli(): ?string
    {
        if (class_exists('Scanner', false)) { return Scanner::phpBinary(); }
        $c = [];
        if (PHP_BINARY !== '') {
            $b = basename(PHP_BINARY);
            if (strpos($b, 'cgi') === false && strpos($b, 'fpm') === false) { $c[] = PHP_BINARY; }
            else { $c[] = (string) preg_replace('/-?(cgi|fpm)$/', '', PHP_BINARY); $c[] = dirname(PHP_BINARY) . '/php'; }
        }
        foreach (array_merge($c, ['/usr/local/cpanel/3rdparty/bin/php', '/usr/bin/php', '/usr/local/bin/php']) as $p) {
            if ($p !== '' && @is_file($p) && @is_executable($p)) { return $p; }
        }
        return null;
    }

    /** SERV-251: the probe's limit; one tiny message through the real inspector. */
    public const PROBE_LIMIT = 30;

    /**
     * SERV-251: run the installed inspector exactly as Exim does -- as
     * exim_user:exim_group, with the live policy -- on a one-line message,
     * and read its verdict. On production every message logged scan=none
     * because the inspector, as mailnull:mail, could not read policy.json;
     * nothing else in the product could see that. The answer is stored
     * (setting ms_probe) for the panel and the self-check.
     *
     * ok only when: the policy and learned file are readable as that user,
     * and scan is "ok" (or "none" where this server has no clamd at all,
     * which the panel already reports as "no engine"). Anything that stops
     * the probe from running is a failure with its reason, never a pass.
     *
     * @return array{ok:bool,scan:string,why:string,as:string,at:int}
     */
    public static function inspectorProbe(): array
    {
        $ids = self::eximIds();
        $r = ['ok' => false, 'scan' => '', 'why' => '', 'as' => $ids['user'] . ':' . $ids['group'], 'at' => time()];
        $done = function (array $r): array {
            Database::setSetting('ms_probe', (string) json_encode($r));
            return $r;
        };
        $py = self::python();
        $insp = self::path('libexec') . '/inspect.py';
        $pol = self::path('etc') . '/policy.json';
        $learned = self::path('etc') . '/learned-sha256.txt';
        $sp = null;
        foreach (['/usr/bin/setpriv', '/bin/setpriv'] as $c) { if (is_file($c) && is_executable($c)) { $sp = $c; break; } }
        if ($py === null)        { $r['why'] = 'no Python 3 for the inspector'; return $done($r); }
        if (!is_file($insp))     { $r['why'] = 'the inspector is not installed at ' . $insp; return $done($r); }
        if ($sp === null)        { $r['why'] = 'setpriv is missing, so the inspector cannot be run as ' . $r['as'] . ' to check it'; return $done($r); }
        if (function_exists('posix_geteuid') && posix_geteuid() !== 0) { $r['why'] = 'the probe needs root to switch to ' . $r['as']; return $done($r); }

        $dir = rtrim(sys_get_temp_dir(), '/') . '/ssms-probe-' . bin2hex(random_bytes(4));
        if (!@mkdir($dir, 0755)) { $r['why'] = 'could not create ' . $dir; return $done($r); }
        @chmod($dir, 0755);
        $eml = $dir . '/probe.eml';
        @file_put_contents($eml, "From: probe@localhost\r\nTo: probe@localhost\r\nSubject: ServerScrub Mail Shield probe\r\n\r\nprobe\r\n");
        @chmod($eml, 0644);
        // The groups Exim gives ${run}: exim_group plus the groups that LIST
        // exim_user as a member (Exim calls initgroups(user, exim_gid)). Not
        // the user's own primary group: setpriv --init-groups would add it
        // (mailnull's 47) and pass the very files production could not read.
        // Membership matters too: on EL, exim reaches clamd's socket through
        // group clamscan (checked on real Exim).
        $grp = self::eximGroupList($ids);
        $as = ['--reuid=' . $ids['user'], '--regid=' . $ids['group'], $grp !== '' ? '--groups=' . $grp : '--clear-groups', '--'];
        $files = [$pol];
        if (is_file($learned)) { $files[] = $learned; }
        $unreadable = [];
        foreach ($files as $f) {
            $t = BoundedRun::argv(array_merge([$sp], $as, ['/bin/sh', '-c', 'test -r "$1"', 'sh', $f]), 10);
            if ($t['rc'] !== 0) { $unreadable[] = $f; }
        }
        $res = BoundedRun::argv(array_merge([$sp], $as, [$py, '-IS', $insp, '--policy', $pol, '--eml', $eml, '--id', 'ssms-probe',
                                                       '--sender', 'probe@localhost', '--auth', '-', '--rcpts', 'probe@localhost']), self::PROBE_LIMIT);
        @unlink($eml); @rmdir($dir);
        $r['scan'] = preg_match('/\bscan=([a-z_]+)/', (string) $res['out'], $m) ? $m[1] : '';
        // What the policy says, read as root: a socket there means the inspector
        // must have scanned with it; "none" is right only when there is none.
        $polRoot = json_decode((string) @file_get_contents($pol), true);
        $hasClamd = is_array($polRoot) && (string) ($polRoot['clamd_socket'] ?? '') !== '';
        if ($unreadable) {
            $r['why'] = 'the inspector cannot read ' . implode(', ', $unreadable) . ' as ' . $r['as']
                      . ', so it runs with no policy and no virus scan (scan=' . ($r['scan'] ?: '?') . ')';
        } elseif (!empty($res['timed_out'])) {
            $r['why'] = 'the inspector did not answer within ' . self::PROBE_LIMIT . ' s';
        } elseif ($r['scan'] === '') {
            $r['why'] = 'the inspector gave no verdict (exit ' . $res['rc'] . ': ' . mb_substr(trim((string) $res['err']), 0, 200) . ')';
        } elseif ($r['scan'] === 'ok' || ($r['scan'] === 'none' && !$hasClamd)) {
            $r['ok'] = true;
        } else {
            $r['why'] = 'run as ' . $r['as'] . ', the inspector reported scan=' . $r['scan']
                      . ($r['scan'] === 'none' ? ': it has no clamd socket, though this server has one' : '')
                      . '; mail is delivered unscanned';
        }
        if (!$r['ok']) {
            Logger::event('mailshield', 'critical', '', 'mailshield', 'Mail Shield is NOT scanning mail: ' . $r['why']);
        }
        return $done($r);
    }

    /**
     * Hourly: is the block still in the file AND in the live config? A cPanel
     * update or buildeximconf from elsewhere can drop either (req 4).
     */
    public static function presenceCheck(bool $force = false): array
    {
        if (!self::enabled()) { return ['checked' => false, 'reason' => 'disabled']; }
        $last = (int) Database::setting('ms_presence_at', '0');
        if (!$force && time() - $last < self::PRESENCE_EVERY - 120) { return ['checked' => false, 'reason' => 'not due']; }
        Database::setSetting('ms_presence_at', (string) time());

        if (self::postfix()) {
            self::writePolicy();
            $m = self::milterState();
            if ($m['ok']) { Database::setSetting('ms_presence_ok', (string) time()); return ['checked' => true, 'present' => true]; }
            Logger::event('mailshield', 'critical', '', 'postfix', 'Mail Shield is NOT scanning: ' . $m['reason'] . '. Postfix is set to accept mail when the milter does not answer, so mail flows unscanned.');
            return ['checked' => true, 'present' => false, 'repaired' => false, 'reason' => $m['reason']];
        }

        $want = self::wantedAcl();
        $f = self::aclFile();
        $have = is_file($f) ? (string) file_get_contents($f) : null;
        $conf = self::eximOption('configure_file') ?: '/etc/exim.conf';
        $live = self::isOurs((string) @file_get_contents($conf));
        $fileOk = $have !== null && $want !== null && $have === $want;
        // The script-mail block: our part of the file must be current. Its
        // absence from the LIVE config is not repaired here -- on a cPanel
        // without the insertion point no rebuild can fix it; status() says so.
        $nf = self::notSmtpFile();
        $haveNs = is_file($nf) ? (string) file_get_contents($nf) : null;
        $wantNs = self::wantedNotSmtpAcl();
        $nsOk = $wantNs !== null && $haveNs !== null && strpos($haveNs, $wantNs) === 0;
        // The inspector copy and the policy must be there too.
        self::installInspector();
        self::ensurePendingDir();   // also the scan dir, for installs that predate it
        self::writePolicy();
        // SERV-251: the block being there is not the same as it scanning.
        $probe = self::inspectorProbe();
        if ($fileOk && $live && $nsOk) {
            Database::setSetting('ms_presence_ok', (string) time());
            return ['checked' => true, 'present' => true, 'scanning' => $probe['ok'], 'probe' => $probe];
        }
        $why = !$fileOk ? 'the Mail Shield ACL file was missing or changed'
             : (!$live ? 'the live Exim config no longer contains the Mail Shield block' : 'the script-mail ACL file was missing or changed');
        $lastRebuild = (int) Database::setting('ms_last_rebuild', '0');
        if (!$force && time() - $lastRebuild < self::REBUILD_EVERY - 120) {
            Logger::event('mailshield', 'high', '', $conf, 'Mail Shield: ' . $why . '; repair deferred (Exim is rebuilt at most once an hour)');
            return ['checked' => true, 'present' => false, 'repaired' => false];
        }
        if ($want === null) {
            Logger::event('mailshield', 'critical', '', $conf, 'Mail Shield: ' . $why . ' and cannot be rebuilt: no Python 3 for the inspector');
            return ['checked' => true, 'present' => false, 'repaired' => false];
        }
        self::putAcl($want);
        if (!$nsOk && $wantNs !== null) { self::putNotSmtp(self::mergeNotSmtp($wantNs, $haveNs)); }
        $r = self::applyConfig($have, true, $nsOk ? false : $haveNs);
        // A failure is applyConfig's one critical alert, which names the step
        // and the command (SERV-231 req 4); a second one here said the same.
        if ($r['ok']) { Logger::event('mailshield', 'high', '', $conf, 'Mail Shield: ' . $why . '. Re-inserted and Exim rebuilt.'); }
        return ['checked' => true, 'present' => false, 'repaired' => $r['ok']]
             + ($r['ok'] ? [] : ['error' => 'Mail Shield: ' . $why . '. Re-insert failed and was rolled back: ' . $r['error']]);
    }

    // ── Learned fingerprints into the mail path (req 13, 14) ────────────────

    /**
     * Export the learned exact sha256 list the inspector matches attachments
     * against. Report-only by default (rule "learned"). At most every 15
     * minutes; a failed write keeps the previous file and raises an event.
     *
     * DEVIATION, stated: the spec asked for a ClamAV hash DB loaded by the mail
     * clamd. Learned rows carry no file size, so a .hsb needs the size wildcard
     * the installed ClamAV may refuse, and loading it would also change what
     * clamd reports for FILE scans. Matching the decoded attachment's sha256
     * in the inspector gives the same detection without touching clamd.
     */
    public static function exportLearned(bool $force = false): array
    {
        $last = (int) Database::setting('ms_export_at', '0');
        if (!$force && time() - $last < self::EXPORT_EVERY) { return ['exported' => false, 'reason' => 'not due']; }
        try {
            $hashes = LearnedSignatures::exactHashes();
        } catch (Throwable $e) {
            Logger::event('mailshield', 'high', '', 'learned', 'Mail Shield could not read learned fingerprints: ' . $e->getMessage());
            return ['exported' => false, 'reason' => 'read failed'];
        }
        $dir = self::path('etc');
        self::ensureEtc();
        $tmp = $dir . '/.learned.' . getmypid();
        $ok = @file_put_contents($tmp, implode("\n", $hashes) . "\n") !== false;
        if ($ok) { @chmod($tmp, 0640); self::chgrpExim($tmp); $ok = @rename($tmp, $dir . '/learned-sha256.txt'); }
        if (!$ok) {
            @unlink($tmp);
            Logger::event('mailshield', 'high', '', $dir, 'Mail Shield could not export learned fingerprints; the previous export stays in use');
            return ['exported' => false, 'reason' => 'write failed'];
        }
        Database::setSetting('ms_export_at', (string) time());
        Database::setSetting('ms_export_count', (string) count($hashes));
        return ['exported' => true, 'count' => count($hashes)];
    }

    // ── Reading what Exim logged (rides MailGuard::collect) ─────────────────

    private static array $pass = [];

    public static function ensureSchema(): void
    {
        $db = Database::get();
        $db->exec("CREATE TABLE IF NOT EXISTS mail_shield_counts (
            bucket INTEGER NOT NULL, dir TEXT NOT NULL, outcome TEXT NOT NULL, rule TEXT NOT NULL DEFAULT '-',
            n INTEGER NOT NULL DEFAULT 0, UNIQUE(bucket, dir, outcome, rule))");
        $db->exec("CREATE TABLE IF NOT EXISTS mail_mailbox_activity (
            bucket INTEGER NOT NULL, mailbox TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0,
            UNIQUE(bucket, mailbox))");
        $db->exec("CREATE TABLE IF NOT EXISTS mail_shield_tx (mailbox TEXT PRIMARY KEY, last_seen INTEGER NOT NULL)");
        $db->exec("CREATE TABLE IF NOT EXISTS mail_shield_holds (
            id INTEGER PRIMARY KEY AUTOINCREMENT, mailbox TEXT NOT NULL, started INTEGER NOT NULL,
            trigger_kind TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', transactional INTEGER NOT NULL DEFAULT 0,
            state TEXT NOT NULL DEFAULT 'active', ended INTEGER, ended_by TEXT NOT NULL DEFAULT '')");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_msh_state ON mail_shield_holds(state, mailbox)");
        $db->exec("CREATE TABLE IF NOT EXISTS mail_shield_detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, mailbox TEXT NOT NULL,
            kind TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '',
            hold_id INTEGER, transactional INTEGER NOT NULL DEFAULT 0)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_msd_ts ON mail_shield_detections(ts DESC)");
        MailShieldStore::ensureSchema();
    }

    /** Reset per-pass state. Called by MailGuard::collect before reading. */
    public static function beginPass(): void
    {
        self::$pass = ['counts' => [], 'refuse' => [], 'freeze' => [], 'out_hits' => [], 'tx' => [],
                       'engine_bad' => 0, 'engine_ok_after' => false, 'last_engine' => '', 'script_hits' => []];
    }

    /**
     * One exim_mainlog line. Returns true when it was Mail Shield's and the
     * caller must not count it as anything else (a quarantine freeze is not a
     * failing relay -- req 22).
     */
    public static function noteLine(string $line, int $bucket): bool
    {
        if (self::$pass === []) { self::beginPass(); }
        if (strpos($line, 'ServerScrub-MailShield: v=') !== false) {
            $f = self::fields(substr($line, strpos($line, 'ServerScrub-MailShield: v=') + 24));
            $dir = ($f['dir'] ?? 'in') === 'out' ? 'out' : 'in';
            $scan = $f['scan'] ?? 'error';
            $a = $f['a'] ?? 'deliver';
            $rule = $f['rule'] ?? '-';
            $id = $f['id'] ?? '';
            if ($scan === 'ok') { self::count($bucket, $dir, 'scanned', '-'); }
            elseif (in_array($scan, ['down', 'timeout', 'error'], true)) { self::count($bucket, $dir, 'not_scanned_engine', $scan); }
            elseif ($scan === 'size') { self::count($bucket, $dir, 'not_scanned_size', '-'); }
            elseif ($scan === 'none') { self::count($bucket, $dir, 'not_scanned_noengine', '-'); }
            if (in_array($scan, ['down', 'timeout'], true)) { self::$pass['engine_bad']++; self::$pass['last_engine'] = 'bad'; }
            elseif ($scan === 'ok') { self::$pass['last_engine'] = 'ok'; }
            if ($a === 'flag' || $a === 'report') { self::count($bucket, $dir, $a === 'flag' ? 'flagged' : 'report_only', $rule); }
            if ($a === 'refuse' && $id !== '') { self::$pass['refuse'][$id] = [$bucket, $dir, $rule, $f['mbox'] ?? '-']; }
            if ($a === 'quarantine' && $id !== '') { self::$pass['freeze'][$id] = true; }
            if (($f['src'] ?? '') === 'script') {
                // Script mail (SERV-146): counted as such, and every hit is
                // alerted with the sending user and script.
                self::count($bucket, 'out', 'script_mail', '-');
                if ($rule !== '-' && $a !== 'deliver' && count(self::$pass['script_hits'] ?? []) < 500) {
                    self::$pass['script_hits'][] = ['id' => $id, 'uid' => $f['uid'] ?? '-', 'script' => $f['script'] ?? '-',
                                                    'rule' => $rule, 'act' => $a, 'sig' => $f['sig'] ?? '-'];
                }
            }
            $mbox = $f['mbox'] ?? '-';
            if ($dir === 'out' && $mbox !== '-') {
                if (($f['tx'] ?? '0') === '1') { self::$pass['tx'][strtolower($mbox)] = time(); }
                if (in_array($rule, ['malware', 'phish'], true) && in_array($a, ['refuse', 'quarantine', 'flag'], true)) {
                    self::$pass['out_hits'][] = ['mailbox' => strtolower($mbox), 'kind' => $rule, 'sig' => $f['sig'] ?? '', 'act' => $a];
                }
            }
            return true;
        }
        // Postfix's own confirmation of a milter refusal (SERV-144):
        // "QID: milter-reject: END-OF-MESSAGE from ...: 5.7.1 Message refused by content policy; ..."
        if (strpos($line, 'milter-reject: END-OF-MESSAGE') !== false && strpos($line, 'Message refused by content policy') !== false) {
            if (preg_match('/:\s([0-9A-Za-z]{6,20}): milter-reject/', $line, $m) && isset(self::$pass['refuse'][$m[1]])) {
                [$b, $dir, $rule] = self::$pass['refuse'][$m[1]];
                self::count($b, $dir, 'refused', $rule);
            } else {
                self::count($bucket, 'in', 'refused', '-');
            }
            return true;
        }
        // Postfix logs a hold as "milter triggers HOLD action", without our
        // reason (seen on testlinux): ours when our own line said quarantine.
        if (strpos($line, 'milter-hold: END-OF-MESSAGE') !== false
            && preg_match('/:\s([0-9A-Za-z]{6,20}): milter-hold/', $line, $m) && isset(self::$pass['freeze'][$m[1]])) {
            return true;   // our hold, not a failing relay
        }
        // Exim's own confirmation of the refusal: only this counts as refused (req 25).
        if (strpos($line, 'rejected after DATA: ServerScrub-MailShield refused') !== false) {
            if (preg_match('/\s([A-Za-z0-9]{6}-[A-Za-z0-9]{6,20}-[A-Za-z0-9]{2,6})\s/', $line, $m) && isset(self::$pass['refuse'][$m[1]])) {
                [$b, $dir, $rule] = self::$pass['refuse'][$m[1]];
                self::count($b, $dir, 'refused', $rule);
            } else {
                self::count($bucket, 'in', 'refused', '-');
            }
            return true;
        }
        // The same for the non-SMTP ACL (script mail; store full only).
        if (strpos($line, 'rejected by non-SMTP ACL: ServerScrub-MailShield refused') !== false) {
            self::count($bucket, 'out', 'refused', '-');
            return true;
        }
        if (strpos($line, 'frozen by ACL') !== false || strpos($line, 'Message is frozen') !== false) {
            if (preg_match('/\s([A-Za-z0-9]{6}-[A-Za-z0-9]{6,20}-[A-Za-z0-9]{2,6})\s/', $line, $m) && isset(self::$pass['freeze'][$m[1]])) {
                return true;
            }
        }
        return false;
    }

    /** key=value pairs from our log line. */
    public static function fields(string $s): array
    {
        $out = [];
        if (preg_match_all('/(\w+)=(\S*)/', $s, $m, PREG_SET_ORDER)) {
            foreach ($m as $x) { $out[$x[1]] = $x[2]; }
        }
        return $out;
    }

    private static function count(int $bucket, string $dir, string $outcome, string $rule): void
    {
        $k = $bucket . "\0" . $dir . "\0" . $outcome . "\0" . $rule;
        self::$pass['counts'][$k] = (self::$pass['counts'][$k] ?? 0) + 1;
    }

    /** Write a pass's counters. Separate from noteLine so collect() commits once. */
    public static function flushPass(): void
    {
        if (self::$pass === [] || (self::$pass['counts'] === [] && self::$pass['tx'] === [])) { return; }
        self::ensureSchema();
        $db = Database::get();
        $db->beginTransaction();
        try {
            $up = $db->prepare("INSERT INTO mail_shield_counts (bucket, dir, outcome, rule, n) VALUES (?,?,?,?,?)
                                ON CONFLICT(bucket, dir, outcome, rule) DO UPDATE SET n = n + excluded.n");
            foreach (self::$pass['counts'] as $k => $n) {
                [$b, $d, $o, $r] = explode("\0", $k);
                $up->execute([(int) $b, $d, $o, $r, $n]);
            }
            $tx = $db->prepare("INSERT INTO mail_shield_tx (mailbox, last_seen) VALUES (?,?)
                                ON CONFLICT(mailbox) DO UPDATE SET last_seen = excluded.last_seen");
            foreach (self::$pass['tx'] as $mb => $ts) { $tx->execute([$mb, $ts]); }
            $db->commit();
        } catch (Throwable $e) {
            $db->rollBack();
            Logger::error('Mail Shield: could not record counters -- ' . $e->getMessage());
        }
    }

    /** Count one SMTP-authenticated arrival per mailbox per hour (the baseline). */
    public static function flushMailboxes(array $byKey): void
    {
        if ($byKey === []) { return; }
        self::ensureSchema();
        $db = Database::get();
        $db->beginTransaction();
        try {
            $up = $db->prepare("INSERT INTO mail_mailbox_activity (bucket, mailbox, sent) VALUES (?,?,?)
                                ON CONFLICT(bucket, mailbox) DO UPDATE SET sent = sent + excluded.sent");
            foreach ($byKey as $k => $n) {
                [$b, $mb] = explode("\0", $k, 2);
                $up->execute([(int) $b, $mb, $n]);
            }
            $db->commit();
        } catch (Throwable $e) {
            $db->rollBack();
            Logger::error('Mail Shield: could not record mailbox activity -- ' . $e->getMessage());
        }
    }

    // ── After each MailGuard run: engine outages, outbound, holds ───────────

    /** @return array{alerts:int,holds:int,detections:int} */
    public static function afterCollect(): array
    {
        $out = ['alerts' => 0, 'holds' => 0, 'detections' => 0];
        if (!self::enabled()) { return $out; }
        self::ensureSchema();
        if (self::$pass === []) { self::beginPass(); }

        // One alert per outage, not per message (req 6).
        $inOutage = Database::setting('ms_engine_outage', '') !== '';
        if (self::$pass['engine_bad'] > 0 && !$inOutage) {
            Database::setSetting('ms_engine_outage', (string) time());
            Logger::event('mailshield_engine', 'high', '', 'clamd',
                sprintf('Mail Shield: ClamAV did not answer for %d message(s); mail is being DELIVERED UNSCANNED until it does. Counted as "not scanned (engine down)".', self::$pass['engine_bad']));
            $out['alerts']++;
        } elseif ($inOutage && self::$pass['last_engine'] === 'ok') {
            Database::setSetting('ms_engine_outage', '');
            Logger::event('mailshield_engine', 'low', '', 'clamd', 'Mail Shield: ClamAV is answering again; scanning resumed');
        }

        // (a) malware/phish from an authenticated mailbox.
        $seen = [];
        foreach (self::$pass['out_hits'] as $h) {
            $k = $h['mailbox'] . '|' . $h['kind'];
            $seen[$k] = $seen[$k] ?? ['n' => 0] + $h;
            $seen[$k]['n']++;
        }
        foreach ($seen as $h) {
            $reason = ($h['kind'] === 'phish' ? 'sent phishing' : 'sent malware') . ($h['sig'] !== '' && $h['sig'] !== '-' ? ' (' . $h['sig'] . ')' : '');
            $r = self::detect($h['mailbox'], $h['kind'], $h['n'], $reason);
            $out['detections'] += $r['detected'];
            $out['holds'] += $r['held'];
            $out['alerts'] += $r['detected'];
        }

        // (c) script mail (SERV-146): one alert per user, script and rule per
        // pass, with the count; a flood of order mail is not a flood of alerts.
        $groups = [];
        foreach (self::$pass['script_hits'] ?? [] as $h) {
            $k = $h['uid'] . '|' . $h['script'] . '|' . $h['rule'] . '|' . ($h['act'] === 'quarantine' ? 'q' : 'd');
            if (!isset($groups[$k])) { $groups[$k] = $h + ['n' => 0, 'ids' => []]; }
            $groups[$k]['n']++;
            if (count($groups[$k]['ids']) < 5) { $groups[$k]['ids'][] = $h['id']; }
        }
        $i = 0;
        foreach ($groups as $g) {
            if (++$i > self::SCRIPT_ALERTS_PER_PASS) {
                Logger::event('mailshield_script', 'medium', '', 'script mail', sprintf('Mail Shield: %d more script-mail alert group(s) this pass not listed', count($groups) - self::SCRIPT_ALERTS_PER_PASS));
                $out['alerts']++;
                break;
            }
            Logger::event('mailshield_script', $g['act'] === 'quarantine' ? 'high' : 'medium', '', $g['script'] !== '-' ? $g['script'] : 'script mail',
                self::scriptAlertText($g));
            $out['alerts']++;
        }

        // (b) bulk against the mailbox's own baseline.
        foreach (self::bulkCandidates() as $c) {
            $r = self::detect($c['mailbox'], 'bulk', $c['sent'], sprintf('sent %d messages in an hour; its 7-day hourly median is %s (threshold %d)',
                $c['sent'], rtrim(rtrim(number_format($c['median'], 1, '.', ''), '0'), '.'), $c['threshold']));
            $out['detections'] += $r['detected'];
            $out['holds'] += $r['held'];
            $out['alerts'] += $r['detected'];
        }
        if ($out['holds'] > 0) { self::writePolicy(); }
        self::$pass = [];
        return $out;
    }

    /** Who sent it: the account name for a uid, when this host can say. */
    public static function uidName(string $uid): string
    {
        if (!ctype_digit($uid)) { return 'unknown user'; }
        if (function_exists('posix_getpwuid')) {
            $pw = @posix_getpwuid((int) $uid);
            if (is_array($pw) && !empty($pw['name'])) { return $pw['name'] . ' (uid ' . $uid . ')'; }
        }
        return 'uid ' . $uid;
    }

    public static function scriptAlertText(array $g): string
    {
        $what = $g['rule'] . ($g['sig'] !== '-' && $g['sig'] !== '' ? ' (' . str_replace('_', ' ', $g['sig']) . ')' : '');
        $verb = $g['act'] === 'quarantine'
            ? 'HELD in quarantine as confirmed malware; release or delete it on the Mail Shield page'
            : ($g['act'] === 'refuse' ? 'REFUSED: confirmed malware and the quarantine store is full'
                                      : 'delivered with an X-ServerScrub-MailShield header (not confirmed malware, so not held)');
        return sprintf('Mail Shield: script mail from %s, script %s: %s. %d message(s) %s. Ids: %s',
            self::uidName((string) $g['uid']), $g['script'] !== '-' ? $g['script'] : 'not named (no X-PHP-Originating-Script header)',
            $what, $g['n'], $verb, implode(' ', $g['ids']));
    }

    /** Mailboxes above max(min count, factor x their 7-day hourly median). */
    public static function bulkCandidates(?int $now = null): array
    {
        self::ensureSchema();
        $now = $now ?? time();
        $hour = (int) (floor($now / 3600) * 3600);
        $recent = Database::fetchAll("SELECT mailbox, MAX(sent) AS sent FROM mail_mailbox_activity
                                       WHERE bucket >= CAST(? AS INTEGER) GROUP BY mailbox
                                      HAVING MAX(sent) >= CAST(? AS INTEGER)", [$hour - 3600, self::bulkMin()]);
        $out = [];
        foreach ($recent as $r) {
            $rows = Database::fetchAll("SELECT sent FROM mail_mailbox_activity WHERE mailbox = ?
                                         AND bucket >= CAST(? AS INTEGER) AND bucket < CAST(? AS INTEGER)",
                                       [$r['mailbox'], $hour - 3600 - 7 * 86400, $hour - 3600]);
            $vals = array_map('intval', array_column($rows, 'sent'));
            // Hours with no mail are zeros, not missing: 168 hours in 7 days.
            $vals = array_merge($vals, array_fill(0, max(0, 168 - count($vals)), 0));
            sort($vals);
            $median = ($vals[83] + $vals[84]) / 2;
            $threshold = (int) max(self::bulkMin(), ceil(self::bulkFactor() * $median));
            if ((int) $r['sent'] >= $threshold) {
                $out[] = ['mailbox' => strtolower((string) $r['mailbox']), 'sent' => (int) $r['sent'],
                          'median' => $median, 'threshold' => $threshold];
            }
        }
        return $out;
    }

    public static function isTransactional(string $mailbox): bool
    {
        $mailbox = strtolower($mailbox);
        if (in_array($mailbox, self::listSetting('ms_tx_mailboxes'), true)) { return true; }
        self::ensureSchema();
        return (bool) Database::fetchOne("SELECT 1 FROM mail_shield_tx WHERE mailbox = ? AND last_seen >= CAST(? AS INTEGER)",
                                         [$mailbox, time() - 7 * 86400]);
    }

    /**
     * Record a detection, alert once per mailbox/kind/hour, and hold the
     * mailbox when hold is on (D2) and the mailbox is not exempt.
     *
     * @return array{detected:int,held:int}
     */
    public static function detect(string $mailbox, string $kind, int $n, string $reason): array
    {
        self::ensureSchema();
        $mailbox = strtolower(trim($mailbox));
        if ($mailbox === '' || $mailbox === '-') { return ['detected' => 0, 'held' => 0]; }
        $key = 'ms_det_' . md5($mailbox . '|' . $kind);
        if (time() - (int) Database::setting($key, '0') < 3600) { return ['detected' => 0, 'held' => 0]; }
        Database::setSetting($key, (string) time());

        $tx = self::isTransactional($mailbox);
        $holdId = null;
        $held = 0;
        $exempt = in_array($mailbox, self::listSetting('ms_hold_exempt'), true);
        if (self::holdEnabled() && !$exempt) {
            $existing = Database::fetchOne("SELECT id FROM mail_shield_holds WHERE mailbox = ? AND state = 'active'", [$mailbox]);
            if ($existing) {
                $holdId = (int) $existing['id'];
            } else {
                $holdId = Database::insert('mail_shield_holds', ['mailbox' => $mailbox, 'started' => time(),
                    'trigger_kind' => $kind, 'reason' => $reason, 'transactional' => $tx ? 1 : 0, 'state' => 'active']);
                $held = 1;
            }
        }
        Database::insert('mail_shield_detections', ['ts' => time(), 'mailbox' => $mailbox, 'kind' => $kind, 'n' => $n,
            'reason' => $reason, 'hold_id' => $holdId, 'transactional' => $tx ? 1 : 0]);

        $what = ['bulk' => 'Outbound bulk mail', 'malware' => 'Outbound malware', 'phish' => 'Outbound phishing'][$kind] ?? 'Outbound mail';
        $sev = $held && $tx ? 'critical' : ($held || $kind !== 'bulk' ? 'high' : 'medium');
        $desc = sprintf('%s from mailbox %s: %s.', $what, $mailbox, $reason);
        if ($held) {
            $desc .= ($tx ? ' TRANSACTIONAL SENDER HELD: this mailbox sends shop, invoice or form mail.' : '')
                   . ' Its further outbound mail is HELD in the Mail Shield quarantine until released. '
                   . 'Release it from Spam Monitor (Release mailbox / Release and exempt) if this is legitimate.';
        } elseif ($exempt) {
            $desc .= ' Not held: the mailbox is on the hold exemption list.';
        } elseif (!self::holdEnabled()) {
            $desc .= ' Not held: automatic hold is switched off.';
        }
        Logger::event($held ? 'mailshield_hold' : 'mailshield_outbound', $sev, '', $mailbox, $desc);
        return ['detected' => 1, 'held' => $held];
    }

    /** @return string[] */
    public static function activeHoldMailboxes(): array
    {
        try {
            self::ensureSchema();
            return array_map('strval', array_column(Database::fetchAll(
                "SELECT DISTINCT mailbox FROM mail_shield_holds WHERE state = 'active'"), 'mailbox'));
        } catch (Throwable $e) {
            return [];
        }
    }

    /**
     * Lift a hold and deliver its held mail once (18a). With $exempt the
     * mailbox also joins the hold exemption list.
     */
    public static function releaseMailbox(string $mailbox, bool $exempt, string $by): array
    {
        self::ensureSchema();
        $mailbox = strtolower(trim($mailbox));
        $h = Database::fetchOne("SELECT id FROM mail_shield_holds WHERE mailbox = ? AND state = 'active'", [$mailbox]);
        if (!$h) { return ['success' => false, 'error' => 'no active hold for ' . $mailbox]; }
        Database::query("UPDATE mail_shield_holds SET state = 'released', ended = ?, ended_by = ? WHERE id = ?",
                        [time(), $by, (int) $h['id']]);
        if ($exempt) {
            $l = self::listSetting('ms_hold_exempt');
            $l[] = $mailbox;
            Database::setSetting('ms_hold_exempt', implode(',', array_unique($l)));
        }
        self::writePolicy();
        $ids = array_column(Database::fetchAll("SELECT id FROM mail_quarantine WHERE state = 'held' AND direction = 'out'
                                                  AND lower(auth) = ? ORDER BY ts LIMIT 200", [$mailbox]), 'id');
        $rel = $ids ? MailShieldStore::release($ids, $by) : ['released' => 0, 'failed' => []];
        Logger::event('mailshield_hold', 'medium', '', $mailbox, sprintf('Mail Shield hold on %s released by %s%s; %d held message(s) handed back to Exim for delivery',
            $mailbox, $by ?: 'an operator', $exempt ? ' and the mailbox exempted from future holds' : '', (int) $rel['released']));
        return ['success' => true, 'released' => (int) $rel['released'], 'failed' => $rel['failed'] ?? [], 'exempted' => $exempt];
    }

    /** Detections and holds for the Spam Monitor page -- the only list of them (18d). */
    public static function outboundRows(int $days = 7, int $limit = 200): array
    {
        self::ensureSchema();
        return Database::fetchAll("SELECT d.id, d.ts, d.mailbox, d.kind, d.n, d.reason, d.transactional,
                                          d.hold_id, h.state AS hold_state, h.ended, h.ended_by,
                                          (SELECT COUNT(*) FROM mail_quarantine q WHERE q.state = 'held'
                                             AND q.direction = 'out' AND lower(q.auth) = d.mailbox) AS held_messages
                                     FROM mail_shield_detections d
                                LEFT JOIN mail_shield_holds h ON h.id = d.hold_id
                                    WHERE d.ts >= CAST(? AS INTEGER)
                                 ORDER BY d.ts DESC, d.id DESC LIMIT " . max(1, min(500, $limit)),
                                   [time() - max(1, $days) * 86400]);
    }

    public static function activeHolds(): array
    {
        self::ensureSchema();
        return Database::fetchAll("SELECT h.mailbox, h.started, h.trigger_kind, h.reason, h.transactional,
                                          (SELECT COUNT(*) FROM mail_quarantine q WHERE q.state = 'held'
                                             AND q.direction = 'out' AND lower(q.auth) = h.mailbox) AS held_messages
                                     FROM mail_shield_holds h WHERE h.state = 'active' ORDER BY h.started");
    }

    // ── What the panel shows ────────────────────────────────────────────────

    /** Counts for the last 24h and 7d, from Exim's log and the store only (req 25). */
    public static function counts(): array
    {
        self::ensureSchema();
        $out = [];
        foreach (['24h' => 86400, '7d' => 7 * 86400] as $k => $secs) {
            $since = time() - $secs;
            $c = ['scanned' => 0, 'refused' => 0, 'quarantined' => 0, 'flagged' => 0, 'report_only' => 0,
                  'not_scanned_engine' => 0, 'not_scanned_size' => 0, 'not_scanned_noengine' => 0, 'released' => 0,
                  'script_mail' => 0];
            foreach (Database::fetchAll("SELECT outcome, SUM(n) AS n FROM mail_shield_counts
                                          WHERE bucket >= CAST(? AS INTEGER) GROUP BY outcome",
                                        [(int) (floor($since / 3600) * 3600)]) as $r) {
                if (isset($c[$r['outcome']])) { $c[$r['outcome']] = (int) $r['n']; }
            }
            $q = MailShieldStore::countsSince($since);
            $c['quarantined'] = $q['quarantined'];
            $c['released'] = $q['released'];
            $out[$k] = $c;
        }
        return $out;
    }

    /** Does an Exim ACL text scan mail with ClamAV itself: an av_scanner or a malware condition? */
    public static function callsAv(string $acl): bool
    {
        foreach (preg_split('/\R/', $acl) ?: [] as $l) {
            $l = ltrim($l);
            if ($l === '' || $l[0] === '#') { continue; }
            if (preg_match('/^(?:av_scanner\b|malware\s*=)/i', $l)) { return true; }
        }
        return false;
    }

    public static function status(): array
    {
        $av = self::availability();
        if ($av['mta'] === 'postfix') { return self::statusPostfix($av); }
        $f = self::aclFile();
        $file = is_file($f) ? (string) @file_get_contents($f) : '';
        $live = $av['available'] ? self::isOurs((string) @file_get_contents($av['conf'])) : false;
        $exportAt = (int) Database::setting('ms_export_at', '0');
        $s = [
            'available' => $av['available'], 'reason' => $av['reason'], 'enabled' => self::enabled(),
            'installed' => self::isOurs($file), 'live' => $live,
            'foreign_block' => $file !== '' && !self::isOurs($file),
            // SERV-207: whether that block itself asks ClamAV, said only when it does.
            'foreign_av' => $file !== '' && !self::isOurs($file) && self::callsAv($file),
            'engine' => $av['clamd'] !== null ? 'clamd' : 'none', 'clamd_socket' => $av['clamd'],
            'engine_outage_since' => (int) Database::setting('ms_engine_outage', '0') ?: null,
            'presence_checked' => (int) Database::setting('ms_presence_at', '0') ?: null,
            'presence_ok' => (int) Database::setting('ms_presence_ok', '0') ?: null,
            // SERV-251: the last run of the inspector as Exim's user; null until it ran.
            'probe' => json_decode((string) Database::setting('ms_probe', 'null'), true),
            'export_at' => $exportAt ?: null, 'export_age' => $exportAt ? time() - $exportAt : null,
            'export_count' => (int) Database::setting('ms_export_count', '0'),
            'backup' => (string) Database::setting('ms_backup', ''),
            'store' => MailShieldStore::usage(),
            'script_mail' => self::scriptMailText($sm = self::scriptMailCoverage($av)),
            'script_mail_scanned' => $sm['scanned'], 'script_mail_missing' => $sm['missing'],
            // Outbound detection and holds ride Spam Monitor's log read; with
            // it switched off they do not happen, and the panel must say so.
            'outbound_monitoring' => MailGuard::enabled(),
            'holds' => self::enabled() ? self::activeHolds() : [],
            'counts' => self::enabled() || $live ? self::counts() : null,
        ];
        return $s;
    }

    /**
     * What script mail gets on this server, said exactly (SERV-146). Never
     * claims a check that cannot run: no block in acl_not_smtp means no
     * check at all; no clamd means no virus check.
     * @return array{scanned:bool,why:string,missing:string[]}
     */
    public static function scriptMailCoverage(array $av): array
    {
        if (!self::enabled()) { return ['scanned' => false, 'why' => 'Mail Shield is off', 'missing' => []]; }
        if (!$av['available']) { return ['scanned' => false, 'why' => $av['reason'], 'missing' => []]; }
        $nf = self::notSmtpFile();
        $file = is_file($nf) ? (string) @file_get_contents($nf) : '';
        if (!self::isOursNotSmtp($file)) {
            return ['scanned' => false, 'why' => 'the script-mail block is not installed (' . $nf . ')', 'missing' => []];
        }
        if (!self::notSmtpLive((string) @file_get_contents($av['conf']))) {
            return ['scanned' => false, 'why' => 'this Exim config has no ' . self::NS_BLOCK . ' insertion point in acl_not_smtp, so the block is not in force', 'missing' => []];
        }
        $missing = [];
        if ($av['clamd'] === null) { $missing[] = 'virus scan (no ClamAV clamd socket), so nothing is held as confirmed malware except ServerScrub fingerprints'; }
        return ['scanned' => true, 'why' => '', 'missing' => $missing];
    }

    public static function scriptMailText(array $c): string
    {
        if (!$c['scanned']) {
            return 'Script-sent mail (PHP mail(), sendmail) is NOT scanned: ' . $c['why'] . '. It is only counted by Spam Monitor.';
        }
        return 'Script-sent mail (PHP mail(), sendmail) is scanned; held only for confirmed malware (a ClamAV official signature or a ServerScrub fingerprint); '
             . 'any other hit is delivered with a header and alerted with the user and script.'
             . ($c['missing'] ? ' Missing on this server: ' . implode('; ', $c['missing']) . '.' : '');
    }

    /** status() on Postfix: same fields, the milter in place of the Exim block. */
    private static function statusPostfix(array $av): array
    {
        $m = $av['available'] ? self::milterState() : ['ok' => false, 'reason' => $av['reason']];
        $exportAt = (int) Database::setting('ms_export_at', '0');
        // Measured, as on Exim (SERV-146): off, milter down or no clamd is said.
        $scan = self::enabled() && $m['ok'];
        $sm = ['scanned' => $scan, 'why' => self::enabled() ? (string) $m['reason'] : 'Mail Shield is off',
               'missing' => $scan && $av['clamd'] === null
                   ? ['virus scan (no ClamAV clamd socket), so nothing is held as confirmed malware except ServerScrub fingerprints'] : []];
        return [
            'available' => $av['available'], 'reason' => $av['reason'], 'enabled' => self::enabled(), 'mta' => 'postfix',
            'installed' => $av['available'], 'live' => $m['ok'], 'live_reason' => $m['reason'],
            'scanning' => self::enabled() && $m['ok'],
            'foreign_block' => false,
            'engine' => $av['clamd'] !== null ? 'clamd' : 'none', 'clamd_socket' => $av['clamd'],
            'engine_outage_since' => (int) Database::setting('ms_engine_outage', '0') ?: null,
            'presence_checked' => (int) Database::setting('ms_presence_at', '0') ?: null,
            'presence_ok' => (int) Database::setting('ms_presence_ok', '0') ?: null,
            'export_at' => $exportAt ?: null, 'export_age' => $exportAt ? time() - $exportAt : null,
            'export_count' => (int) Database::setting('ms_export_count', '0'),
            'backup' => '',
            'store' => MailShieldStore::usage(),
            // Postfix passes pickup (PHP mail(), sendmail) through the same milter.
            'script_mail' => $scan
                ? 'Script-sent mail (PHP mail(), sendmail) is scanned too (Postfix passes it through the same milter); held only for confirmed malware (a ClamAV official signature or a ServerScrub fingerprint); any other hit is delivered with a header and alerted.'
                  . ($sm['missing'] ? ' Missing on this server: ' . implode('; ', $sm['missing']) . '.' : '')
                : self::scriptMailText($sm),
            'script_mail_scanned' => $sm['scanned'], 'script_mail_missing' => $sm['missing'],
            'outbound_monitoring' => MailGuard::enabled(),
            'holds' => self::enabled() ? self::activeHolds() : [],
            'counts' => self::enabled() ? self::counts() : null,
        ];
    }
}
