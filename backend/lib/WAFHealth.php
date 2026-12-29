<?php
/**
 * WAFHealth — is the WAF protecting anything?
 *
 * Production, December 2026: no request was refused on any account from 1 to
 * 10 Dec, and again after 4.40.4, because the WAF sat in DetectionOnly; the
 * take-over of 3 Dec walked in. Nothing said so. check() names every way the
 * WAF can be silently useless and sends one self-test request that our own
 * rule 30111 must refuse. "Could not tell" is reported as such, never as fine.
 *
 * Bounded: two config reads, two COUNT queries on waf_events over 24 h, one
 * local HTTP request with a 5 s timeout.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/WAFInstaller.php';
require_once __DIR__ . '/WAF.php';

class WAFHealth
{
    /** Our own rules; each must be in the config Apache loads. */
    public const OWN_RULES = [30110, 30111, 30112, 30113];
    /** Attack-shaped requests in 24 h with none refused before it is a problem. */
    public const SILENCE_MIN = 20;
    /** Warn when the audit log's filesystem is fuller than this (SERV-178). */
    public const DISK_WARN_PCT = 90;
    public const SILENCE_WINDOW = 86400;
    /** The self-test: PEAR's installer as a query string. Rule 30111 refuses it in On and DetectionOnly. */
    public const SELF_TEST_PATH = '/?+config-create+/serverscrub-waf-self-test+/dev/null';

    /** @var callable|null (string $url, string $host): ?int, the HTTP status or null when not sent */
    private static $probe = null;
    public static function setProbe(?callable $p): void { self::$probe = $p; }

    /** @return array{ok:bool,mode:string,self_test:string,problems:array<int,array{code:string,severity:string,text:string}>,checked_at:int} */
    public static function check(): array
    {
        $p = [];
        $add = function (string $code, string $sev, string $text) use (&$p) { $p[] = ['code' => $code, 'severity' => $sev, 'text' => $text]; };
        $mode = WAFInstaller::currentMode();
        if ($mode === 'off') {
            $add('engine_off', 'critical', 'The WAF engine is OFF: no request is inspected or refused.');
        } elseif ($mode === 'detectiononly') {
            $add('detection_only', 'warning', 'The WAF is only watching, not blocking: the rule set logs attacks and refuses none. '
                . 'Only ServerScrub\'s own critical rules block.');
        } elseif ($mode === 'unknown') {
            $add('mode_unknown', 'warning', 'The WAF mode could not be read from ServerScrub\'s config, so whether it blocks is not known.');
        }

        $conf = WAFInstaller::confDir() . '/serverscrub-waf.conf';
        if ($mode !== 'unknown') {
            $c = (string) @file_get_contents($conf);
            $miss = [];
            foreach (self::OWN_RULES as $id) { if (strpos($c, '"id:' . $id . ',') === false) { $miss[] = $id; } }
            if ($miss) {
                $add('own_rules_missing', 'critical', 'ServerScrub\'s own WAF rules ' . implode(', ', $miss)
                    . ' are not in ' . $conf . '. Re-apply the mode to write them.');
            }
            $inc = WAFInstaller::includePath();
            $incBody = $inc !== null ? (string) @file_get_contents($inc) : '';
            if ($inc === null || strpos($incBody, $conf) === false) {
                $add('not_included', 'critical', (WAFInstaller::server() === 'nginx' ? 'nginx' : 'Apache')
                    . ' does not include ' . $conf . ($inc !== null ? ' (no line in ' . $inc . ')' : '')
                    . ', so none of it is in force.');
            }
        }

        // nginx (SERV-143): the module itself, as the build script and the
        // start guard left it. After an nginx update the WAF is OFF until the
        // module is rebuilt, and that has to reach the panel, not a log.
        $ngx = WAFInstaller::nginxProblem();
        if ($ngx !== '') {
            $add('nginx_module', 'critical', $ngx);
        }
        if ($ngx === '' && WAFInstaller::server() === 'nginx' && WAFInstaller::nginxModule()['json'] === 'no') {
            $add('nginx_no_json', 'critical', 'The WAF cannot read JSON request bodies on this server: the yajl library '
                . 'was not available when it was built, so an attack sent as JSON is not checked. Install yajl '
                . '(yajl-devel or libyajl-dev), then run `bash '
                . WAFInstaller::nginxScript() . ' build --force`.');
        }
        $jit = WAFInstaller::regexJitWarning();
        if ($jit !== '') {
            $add('regex_jit_off', 'warning', $jit);
        }
        // The boolean changed by hand since the config was written: patterns
        // are recompiled only when the mode is applied again.
        $cfg = (string) @file_get_contents(WAFInstaller::confDir() . '/serverscrub-waf.conf');
        if (preg_match('/regex-jit: (blocked|available)/', $cfg, $m)) {
            $nowBlocked = WAFInstaller::regexJit()['blocked'];
            if (($m[1] === 'blocked') !== $nowBlocked) {
                $add('regex_jit_stale', 'warning', $nowBlocked
                    ? 'SELinux now denies regex JIT, but the web server was last configured with it allowed. Apply the WAF mode again.'
                    : 'SELinux now allows regex JIT, but the web server still runs patterns compiled without it. Apply the WAF mode again to use it.');
            }
        }

        $since = time() - self::SILENCE_WINDOW;
        try {
            // Our own hourly self-test is refused every hour; it must not
            // count as the WAF having blocked an attack.
            $notSelf = " AND COALESCE(uri, '') NOT LIKE '%serverscrub-waf-self-test%'";
            $seen = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM waf_events WHERE timestamp >= ?" . $notSelf, [$since])['c'] ?? 0);
            $stop = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM waf_events WHERE timestamp >= ? AND action IN ('blocked','block','dropped')" . $notSelf, [$since])['c'] ?? 0);
            if ($seen >= self::SILENCE_MIN && $stop === 0) {
                $add('nothing_blocked_24h', 'critical', $seen . ' attack-shaped requests reached the WAF in the last 24 hours and it refused none of them.');
            }
        } catch (Throwable $e) {
            $add('events_unreadable', 'warning', 'The WAF events could not be read, so whether anything was refused is not known: ' . $e->getMessage());
        }

        // SERV-178: the audit log's filesystem nearly full (prod / is 70 GB and
        // has filled before). Said, not fixed: the log is capped by the scheduler.
        $log = WAF::ourAuditLog() ?? WAFInstaller::auditLogTarget();
        $dir = is_dir(dirname($log)) ? dirname($log) : '/';
        $free = @disk_free_space($dir); $total = @disk_total_space($dir);
        if ($free !== false && $total) {
            $used = (int) round(100 - $free / $total * 100);
            if ($used > self::DISK_WARN_PCT) {
                $add('audit_disk_full', 'warning', 'The filesystem holding the WAF audit log (' . $dir . ') is ' . $used
                    . '% full. The audit log itself is capped at 400 MB; something else is filling it.');
            }
        } else {
            $add('audit_disk_unknown', 'warning', 'How full the filesystem holding the WAF audit log (' . $dir . ') is could not be read.');
        }

        $self = 'not_run';
        if ($mode !== 'unknown') {
            $code = self::send();
            if ($code === 403 || $code === 406) {
                $self = 'blocked';
            } elseif ($code === null) {
                $self = 'unknown';
                $add('self_test_unknown', 'warning', 'The WAF self-test request could not be sent to this server, so it is not known whether an attack would be refused.');
            } else {
                $self = 'passed_through';
                $add('self_test_passed_through', 'critical', 'The WAF self-test (PEAR\'s installer, the 3 Dec attack) was answered ' . $code . ', not refused.');
            }
        }

        $ok = true;
        foreach ($p as $x) { if ($x['severity'] === 'critical') { $ok = false; } }
        return ['ok' => $ok && !$p, 'mode' => $mode, 'self_test' => $self, 'problems' => $p, 'checked_at' => time()];
    }

    /** The self-test, to this server's own Apache on 127.0.0.1. */
    private static function send(): ?int
    {
        $host = (string) (gethostname() ?: 'localhost');
        $url  = 'http://127.0.0.1' . self::SELF_TEST_PATH;
        if (self::$probe !== null) { return (self::$probe)($url, $host); }
        $ctx = stream_context_create(['http' => ['method' => 'GET', 'timeout' => 5, 'ignore_errors' => true,
                                                  'header' => "Host: $host\r\nUser-Agent: ServerScrub-WAF-self-test\r\nConnection: close\r\n"]]);
        $h = @fopen($url, 'rb', false, $ctx);
        if ($h === false) { return null; }
        $meta = stream_get_meta_data($h);
        @fclose($h);
        foreach ((array) ($meta['wrapper_data'] ?? []) as $line) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string) $line, $m)) { $code = (int) $m[1]; }
        }
        return $code ?? null;
    }

    /** One line for the scheduler log. */
    /**
     * Run the check and store it where the panel reads it (setting waf_health).
     * Used by the hourly task and after every applied mode change (SERV-248).
     * A check that throws is stored as a problem, never left as the old
     * answer: a stale "fine" or a stale "only watching" is the defect.
     */
    public static function refresh(): array
    {
        try {
            $h = self::check();
        } catch (Throwable $e) {
            $h = ['ok' => false, 'mode' => 'unknown', 'self_test' => 'not_run', 'checked_at' => time(),
                  'problems' => [['code' => 'check_failed', 'severity' => 'warning',
                                  'text' => 'The WAF health check could not run after the change: ' . $e->getMessage()]]];
        }
        Database::setSetting('waf_health', (string) json_encode($h));
        return $h;
    }

    public static function summary(array $r): string
    {
        if (!$r['problems']) { return 'WAF health: ok (mode ' . $r['mode'] . ', self-test ' . $r['self_test'] . ')'; }
        return 'WAF health: ' . count($r['problems']) . ' problem(s): ' . implode(' | ', array_column($r['problems'], 'text'));
    }
}
