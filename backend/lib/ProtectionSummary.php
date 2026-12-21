<?php
/**
 * ServerScrub — per-layer protection summary for the dashboard (panel review H1).
 *
 * The dashboard said "Protected" in green when the only thing it knew was that
 * the last scan left nothing open. On the server reviewed on 19 Dec 2026 the
 * live monitor was stopped, the WAF had no engine, no firewall was found and
 * the virus definitions had never been updated, all at the same moment.
 *
 * One payload, one row per layer, each ok | warn | off | unknown with the
 * reason in words. "protected" is true only when every layer is ok: a layer
 * that could not be checked is unknown, never ok. Facts are gathered once
 * (facts()) and judged apart (judge()), so the rules are testable without a
 * server.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/RealTimeMonitor.php';
require_once __DIR__ . '/WAFInstaller.php';
require_once __DIR__ . '/FirewallEngine.php';
require_once __DIR__ . '/Firewall.php';
require_once __DIR__ . '/ExternalDefence.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/MailGuard.php';

class ProtectionSummary
{
    /** Definitions older than this are amber; freshclam updates several times a day. */
    public const DEFS_OK_SECS = 3 * 86400;
    /** Live monitor silent longer than this while "running" is amber (as RealTimeMonitor::getStatus). */
    public const MONITOR_SILENT_SECS = 3600;

    public const LAYERS = ['monitor' => 'Live monitor', 'waf' => 'Web application firewall',
                           'firewall' => 'Firewall', 'definitions' => 'Virus definitions', 'scan' => 'Scanner',
                           'mail' => 'Mail'];
    /** The panel page that explains each layer (Majnu's contract: one link per row). */
    public const PAGES = ['monitor' => 'monitor', 'waf' => 'waf', 'firewall' => 'firewall',
                          'definitions' => 'scanner', 'scan' => 'scanner', 'mail' => 'mailguard'];
    /** The Exim log read longer ago than this is amber; the scheduler reads it every few minutes. */
    public const MAIL_STALE_SECS = 7200;

    /** Where ClamAV keeps its databases; the newest daily file is the definitions' age. */
    public const CLAM_DIRS = ['/var/lib/clamav', '/usr/local/share/clamav', '/usr/share/clamav',
                              '/usr/local/cpanel/3rdparty/share/clamav'];

    /**
     * A layer with applies=false (only mail, on a server with no Exim) is
     * shown and does not count either way; every other layer must be ok.
     * @return array{protected:bool,state:string,checked_at:int,layers:array<int,array{key:string,label:string,state:string,reason:string,page:string,applies:bool}>}
     */
    public static function get(?int $now = null): array
    {
        $now = $now ?? time();
        return self::judge(self::facts($now), $now);
    }

    /**
     * What each layer reports, read once. A reader that throws gives
     * ['error' => why] for that layer, which judge() turns into unknown.
     */
    public static function facts(int $now): array
    {
        $f = [];
        $try = function (string $k, callable $fn) use (&$f): void {
            try { $f[$k] = $fn(); } catch (Throwable $e) { $f[$k] = ['error' => $e->getMessage()]; }
        };
        $try('monitor', function () { return (new RealTimeMonitor())->getStatus(); });
        $try('waf', function () { return WAFInstaller::status(); });
        $try('firewall', function () {
            $b = FirewallEngine::detect();
            $out = ['backend' => $b];
            if ($b === 'csf') {
                $out['csf'] = Firewall::csfStatusNow();
                $out['enforcement'] = ExternalDefence::enforcement();
            } elseif ($b !== 'none') {
                $out['initialised'] = FirewallEngine::isInitialised();
            }
            if ($b !== 'none') { $out['rule_count'] = count(FirewallEngine::listBlocked()); }
            return $out;
        });
        $try('definitions', function () {
            $newest = null; $found = false;
            foreach (self::CLAM_DIRS as $d) {
                foreach (['daily.cld', 'daily.cvd', 'main.cld', 'main.cvd'] as $n) {
                    $m = @filemtime("$d/$n");
                    if ($m !== false) { $found = true; $newest = max((int) $newest, (int) $m); }
                }
            }
            return ['found' => $found, 'updated_at' => $newest];
        });
        $try('mail', function () {
            return ['exim' => MailGuard::eximPresent(), 'enabled' => MailGuard::enabled(),
                    'log_readable' => MailGuard::logPath() !== null, 'last_read_at' => MailGuard::lastReadAt()];
        });
        $try('scan', function () use ($now) {
            $s = (new Scanner())->getStats($now);
            return ['protection' => $s['protection'] ?? null, 'last_done_scan' => $s['last_done_scan'] ?? null];
        });
        return $f;
    }

    /** The rules, on facts alone. */
    public static function judge(array $f, int $now): array
    {
        $layers = [];
        foreach (self::LAYERS as $k => $label) {
            $x = $f[$k] ?? null;
            if (!is_array($x)) {
                [$st, $why] = ['unknown', 'Not checked'];
            } elseif (isset($x['error'])) {
                [$st, $why] = ['unknown', 'Could not be checked: ' . $x['error']];
            } else {
                [$st, $why] = call_user_func([self::class, 'layer' . ucfirst($k)], $x, $now);
            }
            $applies = !($k === 'mail' && is_array($x) && !isset($x['error']) && array_key_exists('exim', $x) && $x['exim'] === false);
            $layers[] = ['key' => $k, 'label' => $label, 'state' => $st, 'reason' => $why, 'page' => self::PAGES[$k], 'applies' => $applies];
        }
        $rank = ['ok' => 0, 'warn' => 1, 'unknown' => 2, 'off' => 3];
        $worst = 'ok';
        foreach ($layers as $l) { if ($l['applies'] && $rank[$l['state']] > $rank[$worst]) { $worst = $l['state']; } }
        return ['protected' => $worst === 'ok', 'state' => $worst, 'checked_at' => $now, 'layers' => $layers];
    }

    private static function ago(int $secs): string
    {
        if ($secs < 3600) { return max(1, intdiv($secs, 60)) . ' min ago'; }
        if ($secs < 172800) { return intdiv($secs, 3600) . ' h ago'; }
        return intdiv($secs, 86400) . ' days ago';
    }

    private static function layerMonitor(array $m, int $now): array
    {
        if (!array_key_exists('running', $m)) { return ['unknown', 'The monitor did not report whether it runs']; }
        if (!$m['running']) { return ['off', 'Stopped: new files are not checked as they are written']; }
        $age = $m['last_activity_age'] ?? null;
        if ($age === null) { return ['warn', 'Running, but it has not reported any activity yet']; }
        if ((int) $age > self::MONITOR_SILENT_SECS) { return ['warn', 'Running, but silent since ' . self::ago((int) $age)]; }
        return ['ok', 'Running, last activity ' . self::ago((int) $age)];
    }

    private static function layerWaf(array $w, int $now): array
    {
        $e = WAFInstaller::engineState($w);
        return [$e['state'], $e['reason']];
    }

    private static function layerFirewall(array $fw, int $now): array
    {
        $b = (string) ($fw['backend'] ?? '');
        $n = isset($fw['rule_count']) ? (int) $fw['rule_count'] : null;
        $cnt = $n === null ? '' : ', ' . $n . ' address' . ($n === 1 ? '' : 'es') . ' blocked';
        if ($b === 'none') { return ['off', 'No firewall found (CSF, firewalld, nftables or iptables): blocks are recorded, not enforced']; }
        if ($b === 'csf') {
            $e = $fw['enforcement'] ?? [];
            if (!empty($e['qualified'])) { return [($e['state'] ?? '') === 'testing' ? 'warn' : 'unknown', 'CSF: ' . ($e['label'] ?? 'enforcement unknown')]; }
            $run = $fw['csf']['running'] ?? null;
            if ($run === null) { return ['unknown', 'CSF is installed; whether lfd runs has not been checked yet']; }
            if (!$run) { return ['warn', 'CSF is installed but lfd is not running']; }
            return ['ok', 'CSF enforcing' . $cnt];
        }
        if ($b === '') { return ['unknown', 'The firewall backend could not be detected']; }
        if (empty($fw['initialised'])) { return ['warn', $b . ' found, but ServerScrub\'s rules are not set up in it: blocks are not enforced']; }
        return ['ok', $b . ' enforcing' . $cnt];
    }

    private static function layerDefinitions(array $d, int $now): array
    {
        if (empty($d['found'])) { return ['off', 'No virus definitions found: ClamAV cannot scan'] ; }
        $at = (int) ($d['updated_at'] ?? 0);
        if ($at <= 0 || $at > $now + 300) { return ['unknown', 'The definitions\' date could not be read']; }
        $age = $now - $at;
        if ($age > self::DEFS_OK_SECS) { return ['warn', 'Out of date: last updated ' . self::ago($age)]; }
        return ['ok', 'Updated ' . self::ago($age)];
    }

    private static function layerMail(array $m, int $now): array
    {
        if (array_key_exists('exim', $m) && $m['exim'] === false) { return ['off', 'No mail server (Exim) on this server: nothing to watch']; }
        if (empty($m['enabled'])) { return ['off', 'Switched off: outgoing mail is not watched']; }
        if (empty($m['log_readable'])) { return ['off', 'No Exim log could be read: outgoing mail is not watched']; }
        $at = $m['last_read_at'] ?? null;
        if ($at === null) { return ['warn', 'The Exim log has not been read yet']; }
        $age = max(0, $now - (int) $at);
        if ($age > self::MAIL_STALE_SECS) { return ['warn', 'The Exim log was last read ' . self::ago($age)]; }
        return ['ok', 'Exim log read ' . self::ago($age)];
    }

    private static function layerScan(array $s, int $now): array
    {
        $p = $s['protection'] ?? null;
        if (!is_array($p)) { return ['unknown', 'The scan record could not be read']; }
        switch ((string) ($p['state'] ?? '')) {
            case 'clean':  return ['ok', (string) ($p['title'] ?? 'The last complete scan left nothing open')];
            case 'threat': return ['warn', (string) ($p['text'] ?? 'Open threats') . ': Scanner > Threats lists them'];
            case 'never':  return ['off', 'Never scanned'];
        }
        return ['warn', trim((string) ($p['text'] ?? 'Not verified') . '. ' . (string) ($p['title'] ?? ''))];
    }
}
