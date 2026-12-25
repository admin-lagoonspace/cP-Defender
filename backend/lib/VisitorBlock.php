<?php
/**
 * ServerScrub — blocks at the web server for visitors who arrive through
 * Cloudflare (SERV-195).
 *
 * A visitor behind Cloudflare never connects to this server: the Cloudflare
 * edge does, and passes the visitor's address in CF-Connecting-IP. So:
 *   - a firewall block of the visitor's address stops nothing, yet the flood
 *     guard and Bot Shield put such addresses in the firewall and the panel
 *     showed them as blocked;
 *   - the sign-in guard counted the edge, which the firewall rightly refuses
 *     to block, so the attacker was never blocked at all.
 *
 * The block has to be made where the visitor's address is known: in the web
 * server, from the header Cloudflare sets, believed only when the connection
 * comes from a Cloudflare address. ModSecurity does that on Apache, which
 * also serves every request that ea-nginx proxies (nginx passes the header on
 * and sets the connecting address to the edge), so one rule covers Apache and
 * nginx-in-front alike. Rules 30170-30172, phase 1, before PHP runs; they
 * refuse in Detection only too (ctl on the last link), as the scanner rules do.
 *
 * Claims: an address is "blocked at the web server" only after the list with
 * it was written, Apache accepted the config and reloaded, and the list was
 * read back with the address in it. Anything else is "NOT blocked: <reason>".
 *
 * Bounds: at most MAX addresses (the ones expiring soonest are dropped first,
 * and that is reported); one reload per RELOAD_GAP seconds, batched; the list
 * is an @ipMatchFromFile tree, so the lookup per request does not grow with
 * the list the way a per-address rule would.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/ProxyRanges.php';
require_once __DIR__ . '/WAFInstaller.php';
require_once __DIR__ . '/FirewallEngine.php';

class VisitorBlock
{
    public const MAX = 10000;
    public const RELOAD_GAP = 60;
    /** How long a sighting through Cloudflare is remembered, and how many. */
    public const SEEN_TTL = 7 * 86400;
    public const SEEN_MAX = 50000;
    /** In the list when it is otherwise empty: a documentation address (RFC 5737). */
    public const PLACEHOLDER = '192.0.2.1';
    public const LIST_NAME = 'serverscrub-visitor-blocks.txt';
    public const RULES_NAME = 'serverscrub-visitor-block.conf';

    /** @var array<string,string> ip => provider, seen this run, not yet written */
    private static $seen = [];
    /** Tests: replaces time(). */
    public static $now = null;

    private static function now(): int { return self::$now ?? time(); }

    public static function ensureSchema(): void
    {
        Database::get()->exec("
            CREATE TABLE IF NOT EXISTS visitor_blocks (
                ip          TEXT PRIMARY KEY,
                via         TEXT NOT NULL DEFAULT 'Cloudflare',
                reason      TEXT NOT NULL DEFAULT '',
                source      TEXT NOT NULL DEFAULT 'manual',
                blocked_at  INTEGER NOT NULL DEFAULT 0,
                expires_at  INTEGER,
                state       TEXT NOT NULL DEFAULT 'pending',
                state_why   TEXT NOT NULL DEFAULT '',
                loaded_at   INTEGER
            );
            CREATE TABLE IF NOT EXISTS proxy_visitors (
                ip        TEXT PRIMARY KEY,
                via       TEXT NOT NULL,
                last_seen INTEGER NOT NULL
            );
        ");
    }

    public static function listPath(): string
    {
        return WAFInstaller::confDir() . '/' . self::LIST_NAME;
    }

    // ── Who arrives through a proxy ─────────────────────────────────────────

    /** A log line through $via named $ip as its visitor. Buffered; see flushSeen(). */
    public static function sawVia(string $ip, string $via): void
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) { return; }
        if (count(self::$seen) >= self::SEEN_MAX && !isset(self::$seen[$ip])) { return; }
        self::$seen[$ip] = $via;
    }

    /** Write what this run saw: one transaction, pruned to SEEN_TTL / SEEN_MAX. */
    public static function flushSeen(): int
    {
        if (!self::$seen) { return 0; }
        self::ensureSchema();
        $db = Database::get(); $now = self::now(); $n = count(self::$seen);
        $db->beginTransaction();
        $st = $db->prepare('INSERT INTO proxy_visitors (ip, via, last_seen) VALUES (?, ?, ?)
                            ON CONFLICT(ip) DO UPDATE SET via = excluded.via, last_seen = excluded.last_seen');
        foreach (self::$seen as $ip => $via) { $st->execute([$ip, $via, $now]); }
        $db->prepare('DELETE FROM proxy_visitors WHERE last_seen < ?')->execute([$now - self::SEEN_TTL]);
        $db->prepare('DELETE FROM proxy_visitors WHERE ip NOT IN (SELECT ip FROM proxy_visitors ORDER BY last_seen DESC LIMIT ?)')
           ->execute([self::SEEN_MAX]);
        $db->commit();
        self::$seen = [];
        return $n;
    }

    /** The proxy $ip has been seen arriving through, or null. */
    public static function arrivesVia(string $ip): ?string
    {
        if (isset(self::$seen[$ip])) { return self::$seen[$ip]; }
        try {
            self::ensureSchema();
            $r = Database::fetchOne('SELECT via FROM proxy_visitors WHERE ip = ? AND last_seen >= CAST(? AS INTEGER)',
                                    [$ip, self::now() - self::SEEN_TTL]);
        } catch (Throwable $e) {
            return null;
        }
        return $r ? (string) $r['via'] : null;
    }

    // ── Blocks ──────────────────────────────────────────────────────────────

    /**
     * Queue a block. Not a claim: the caller says "queued", and apply() decides
     * whether it is loaded. Firewall::blockIP() has made every never-block check.
     */
    public static function add(string $ip, string $reason, int $ttl, string $source, string $via, bool $permanent = false): array
    {
        self::ensureSchema();
        $now = self::now();
        Database::query(
            "INSERT INTO visitor_blocks (ip, via, reason, source, blocked_at, expires_at, state, state_why)
             VALUES (?, ?, ?, ?, ?, ?, 'pending', 'waiting for the web server to load it')
             ON CONFLICT(ip) DO UPDATE SET via = excluded.via, reason = excluded.reason, source = excluded.source,
                 blocked_at = excluded.blocked_at, expires_at = excluded.expires_at,
                 state = CASE WHEN visitor_blocks.state = 'loaded' THEN 'loaded' ELSE 'pending' END,
                 state_why = CASE WHEN visitor_blocks.state = 'loaded' THEN visitor_blocks.state_why ELSE excluded.state_why END",
            [$ip, $via, mb_substr($reason, 0, 300), $source, $now, $permanent ? null : $now + max(60, $ttl)]);
        return ['success' => false, 'queued' => true, 'webserver' => true, 'via' => $via,
                'error' => 'NOT blocked yet: queued for the web server (arrives through ' . $via . ')'];
    }

    /** Lift a block: removed from the list now, gone from the web server at the next apply(). */
    public static function remove(string $ip): bool
    {
        self::ensureSchema();
        $r = Database::fetchOne('SELECT state FROM visitor_blocks WHERE ip = ?', [$ip]);
        if (!$r) { return false; }
        Database::query("UPDATE visitor_blocks SET state = 'lifting', state_why = 'being removed from the web server', expires_at = ? WHERE ip = ?",
                        [self::now(), $ip]);
        return true;
    }

    /** One row's state as the panel says it. */
    public static function label(array $r): string
    {
        $via = (string) ($r['via'] ?? 'Cloudflare');
        switch ((string) ($r['state'] ?? '')) {
            case 'loaded':  return 'Cannot be firewalled: arrives through ' . $via . '; blocked at the web server';
            case 'lifting': return 'Being unblocked: still refused by the web server until it reloads';
            case 'pending': return 'Cannot be firewalled: arrives through ' . $via . '; NOT blocked yet: ' . ($r['state_why'] ?: 'waiting for the web server');
            default:        return 'Cannot be firewalled: arrives through ' . $via . '; NOT blocked: ' . ($r['state_why'] ?: 'unknown');
        }
    }

    public static function all(int $limit = 500): array
    {
        self::ensureSchema();
        $rows = Database::fetchAll('SELECT * FROM visitor_blocks ORDER BY blocked_at DESC LIMIT ' . max(1, min(self::MAX, $limit)));
        foreach ($rows as &$r) { $r['label'] = self::label($r); $r['blocked'] = $r['state'] === 'loaded'; }
        return $rows;
    }

    public static function state(string $ip): ?array
    {
        self::ensureSchema();
        $r = Database::fetchOne('SELECT * FROM visitor_blocks WHERE ip = ?', [$ip]);
        if ($r) { $r['label'] = self::label($r); }
        return $r;
    }

    /** Why the web-server list cannot work right now, or ''. */
    public static function unavailable(): string
    {
        $mode = WAFInstaller::currentMode();
        if ($mode === 'unknown') { return 'the WAF (ModSecurity) is not set up on this server'; }
        if ($mode === 'off') { return 'the WAF is switched off'; }
        $conf = (string) @file_get_contents(WAFInstaller::confDir() . '/serverscrub-waf.conf');
        if (strpos($conf, 'serverscrub-visitor-block*.conf') === false) { return 'the WAF config does not include the visitor-block rules yet (re-apply the WAF mode)'; }
        if (!self::ensureFiles()) { return 'the visitor-block rules or list could not be written in ' . WAFInstaller::confDir(); }
        return '';
    }

    /**
     * Expire, cap, write the list, validate, reload, read back. Batched: at
     * most one reload per RELOAD_GAP seconds; rows wait as 'pending'.
     */
    public static function apply(bool $force = false): array
    {
        self::ensureSchema();
        self::flushSeen();
        $now = self::now();
        $out = ['loaded' => 0, 'failed' => 0, 'pending' => 0, 'expired' => 0, 'dropped' => 0, 'reloaded' => false, 'error' => ''];
        $out['moved'] = self::relabelFirewallBlocks();

        // Ended terms become 'lifting'; they leave the list below.
        $out['expired'] = Database::query(
            "UPDATE visitor_blocks SET state = 'lifting', state_why = 'expired'
              WHERE state != 'lifting' AND expires_at IS NOT NULL AND expires_at <= CAST(? AS INTEGER)", [$now])->rowCount();

        // Over the cap: the ones expiring soonest go first, and that is said.
        $live = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM visitor_blocks WHERE state != 'lifting'")['c'] ?? 0);
        if ($live > self::MAX) {
            $out['dropped'] = Database::query("UPDATE visitor_blocks SET state = 'lifting', state_why = 'over the " . self::MAX . " limit'
                WHERE state != 'lifting' AND ip NOT IN (SELECT ip FROM visitor_blocks WHERE state != 'lifting'
                    ORDER BY CASE WHEN expires_at IS NULL THEN 1 ELSE 0 END DESC, expires_at DESC LIMIT " . self::MAX . ")")->rowCount();
            Logger::warn('Visitor blocks: ' . $out['dropped'] . ' block(s) dropped early, over the ' . self::MAX . ' limit (soonest to expire first)');
        }

        $changed = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM visitor_blocks WHERE state IN ('pending', 'lifting', 'failed')")['c'] ?? 0);
        if ($changed === 0) { return $out; }

        $why = self::unavailable();
        if ($why !== '') { return self::fail($why, $out); }

        $last = (int) Database::setting('vb_last_reload', '0');
        if (!$force && $now - $last < self::RELOAD_GAP) {
            $out['pending'] = $changed;
            Database::query("UPDATE visitor_blocks SET state_why = 'batched: the web server reloads at most once a minute' WHERE state = 'pending'");
            return $out;
        }

        $ips = array_column(Database::fetchAll("SELECT ip FROM visitor_blocks WHERE state != 'lifting'"), 'ip');
        $path = self::listPath();
        $prev = is_file($path) ? (string) @file_get_contents($path) : null;
        $body = self::listBody($ips);
        if (!self::writeList($path, $body)) { return self::fail('could not write ' . $path, $out); }

        $v = WAFInstaller::validateApache();
        if (empty($v['ok'])) {
            // Never leave the web server failing its config test.
            if ($prev !== null) { self::writeList($path, $prev); } else { self::writeList($path, self::listBody([])); }
            // Still refused with the old list: the rules themselves are the
            // problem here. Removed, so the include matches nothing.
            if (empty(WAFInstaller::validateApache()['ok'])) { @unlink(self::rulesPath()); }
            return self::fail('Apache refused the config (' . mb_substr((string) ($v['output'] ?? ''), 0, 120) . '); the previous list was kept', $out);
        }
        if (!WAFInstaller::reloadApache()) { return self::fail('Apache did not reload', $out); }
        Database::setSetting('vb_last_reload', (string) $now);
        $out['reloaded'] = true;

        // Read back: a block is claimed only for an address the file holds.
        $back = array_flip(array_map('trim', explode("\n", (string) @file_get_contents($path))));
        foreach ($ips as $ip) {
            if (isset($back[$ip])) {
                Database::query("UPDATE visitor_blocks SET state = 'loaded', state_why = '', loaded_at = ? WHERE ip = ?", [$now, $ip]);
                $out['loaded']++;
            } else {
                Database::query("UPDATE visitor_blocks SET state = 'failed', state_why = 'not in the list read back' WHERE ip = ?", [$ip]);
                $out['failed']++;
            }
        }
        Database::query("DELETE FROM visitor_blocks WHERE state = 'lifting'");
        Database::setSetting('vb_alert', '');
        return $out;
    }

    private static function fail(string $why, array $out): array
    {
        Database::query("UPDATE visitor_blocks SET state = 'failed', state_why = ? WHERE state IN ('pending', 'failed')", [$why]);
        $out['failed'] = (int) (Database::fetchOne("SELECT COUNT(*) AS c FROM visitor_blocks WHERE state = 'failed'")['c'] ?? 0);
        $out['error'] = $why;
        // One alert per reason, not one per run.
        if ((string) Database::setting('vb_alert', '') !== $why) {
            Database::setSetting('vb_alert', $why);
            Logger::error('Visitor blocks: NOT blocked at the web server: ' . $why);
            Logger::event('visitor_block_failed', 'high', '', '', 'Visitors arriving through Cloudflare are NOT blocked: ' . $why);
        }
        return $out;
    }

    /** Validated addresses, one per line; never empty. */
    public static function listBody(array $ips): string
    {
        $ok = [];
        foreach ($ips as $ip) {
            $ip = trim((string) $ip);
            if (filter_var($ip, FILTER_VALIDATE_IP) !== false) { $ok[$ip] = true; }
        }
        if (!$ok) { $ok[self::PLACEHOLDER] = true; }
        return implode("\n", array_keys($ok)) . "\n";
    }

    private static function writeList(string $path, string $body): bool
    {
        $dir = dirname($path);
        if (!is_dir($dir) && !@mkdir($dir, 0750, true)) { return false; }
        $tmp = $path . '.tmp';
        if (@file_put_contents($tmp, $body) !== strlen($body)) { @unlink($tmp); return false; }
        @chmod($tmp, 0644);
        return @rename($tmp, $path);
    }

    /** The rules file the main WAF config includes (wildcard, so a missing one is skipped). */
    public static function rulesPath(): string
    {
        return WAFInstaller::confDir() . '/' . self::RULES_NAME;
    }

    /**
     * The line for WAFInstaller::writeConfig(): an IncludeOptional with a
     * wildcard, never the rules themselves. @ipMatchFromFile refuses the WHOLE
     * Apache config when its list is missing (the 4.42.4 gate: every scenario
     * that copied the config without the list failed to start Apache), so the
     * rules live in their own file, written only after the list exists. If
     * either is gone, the include matches nothing and Apache still starts;
     * the blocks then read "NOT blocked" (unavailable()).
     */
    public static function render(): string
    {
        try { self::ensureFiles(); } catch (Throwable $e) {
            Logger::error('Visitor blocks: rules not written: ' . $e->getMessage());
        }
        $glob = str_replace(['"', "'", ' '], '', WAFInstaller::confDir()) . '/serverscrub-visitor-block*.conf';
        return "    # Visitor blocks (30170-30172, SERV-195): addresses blocked at the web server because\n"
             . "    # they arrive through Cloudflare. In their own file, beside their list.\n"
             . "    IncludeOptional " . $glob . "\n";
    }

    /** Write the list (if missing) and then the rules (if missing or stale). False when they cannot be. */
    public static function ensureFiles(): bool
    {
        $list = self::listPath();
        if (!is_file($list)) {
            $ips = [];
            try { self::ensureSchema(); $ips = array_column(Database::fetchAll("SELECT ip FROM visitor_blocks WHERE state != 'lifting'"), 'ip'); }
            catch (Throwable $e) { $ips = []; }
            if (!self::writeList($list, self::listBody($ips))) { return false; }
        }
        $want = self::rulesText($list);
        $rules = self::rulesPath();
        if (is_file($rules) && (string) @file_get_contents($rules) === $want) { return true; }
        return self::writeList($rules, $want);
    }

    /** The rules, reading the list at $list. */
    public static function rulesText(string $list): string
    {
        $cf = implode(',', ProxyRanges::CLOUDFLARE);
        $p  = str_replace(['"', "'", ' '], '', $list);
        $deny = 'phase:1,deny,status:403,log,auditlog,t:none';
        $r = [];
        $r[] = '# ServerScrub visitor blocks (30170-30172, SERV-195). Generated; do not edit.';
        $r[] = '# Addresses ServerScrub blocked that arrive through Cloudflare, so a firewall block';
        $r[] = '# cannot reach them. CF-Connecting-IP is believed only from a Cloudflare address.';
        $r[] = '# Refused before PHP, in either WAF mode: the block was decided by a guard.';
        $r[] = '<IfModule security2_module>';
        $r[] = '    SecRule REMOTE_ADDR "@ipMatch ' . $cf . '" "id:30170,phase:1,pass,nolog,t:none,chain"';
        $r[] = '        SecRule REQUEST_HEADERS:CF-Connecting-IP "@ipMatchFromFile ' . $p . '" "t:none,t:trim,setvar:tx.sg_vb=1"';
        $r[] = '    SecRule REMOTE_ADDR "@ipMatchFromFile ' . $p . '" "id:30172,phase:1,pass,nolog,t:none,setvar:tx.sg_vb=1"';
        $r[] = '    SecRule TX:SG_VB "@eq 1" "id:30171,' . $deny . ',msg:\'ServerScrub: visitor blocked at the web server (arrives through Cloudflare)\',chain"';
        $r[] = '        SecRule TX:SG_VB "@eq 1" "setenv:SG_WAF_DENIED=1,ctl:ruleEngine=On"';
        $r[] = '</IfModule>';
        return implode("\n", $r) . "\n";
    }

    /**
     * SERV-195 (5): firewall blocks of addresses seen only through Cloudflare
     * are not protection. Lifted from the firewall and moved to the web server,
     * on every apply(): sightings come from the next log read after an update,
     * and a block made by anything else later is caught the same way.
     * Returns how many were moved.
     */
    public static function relabelFirewallBlocks(): int
    {
        self::ensureSchema();
        $rows = Database::fetchAll("SELECT b.ip_address, b.reason, b.source, b.expires_at, b.permanent, p.via
                                      FROM blocked_ips b JOIN proxy_visitors p ON p.ip = b.ip_address");
        $n = 0;
        foreach ($rows as $r) {
            $ttl = $r['expires_at'] === null ? 86400 : max(60, (int) $r['expires_at'] - self::now());
            $ip = (string) $r['ip_address'];
            self::add($ip, 'Moved from the firewall, which cannot reach it: ' . mb_substr((string) $r['reason'], 0, 250), $ttl,
                      (string) ($r['source'] ?: 'manual'), (string) $r['via'], (int) $r['permanent'] === 1);
            FirewallEngine::unblock($ip);
            Database::query('DELETE FROM blocked_ips WHERE ip_address = ?', [$ip]);
            Logger::info('Visitor blocks: ' . $ip . ' arrives through ' . $r['via'] . '; its firewall block protected nothing and was moved to the web server');
            $n++;
        }
        return $n;
    }
}
