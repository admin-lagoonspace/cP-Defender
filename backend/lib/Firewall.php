<?php
require_once __DIR__ . '/BoundedRun.php';
require_once __DIR__ . '/FirewallEngine.php';
require_once __DIR__ . '/WAFScanBlock.php';

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/GoodBots.php';
require_once __DIR__ . '/ExternalDefence.php';
require_once __DIR__ . '/VisitorBlock.php';
require_once __DIR__ . '/BruteForce.php';

/**
 * ServerScrub — Firewall Module
 * Wraps CSF (ConfigServer Firewall) and iptables
 */

class Firewall {

    /** Seconds before TERM (SERV-243): one iptables rule; a CSF or iptables reload. */
    public const RUN_RULE   = 10;
    public const RUN_RELOAD = 120;
    /** Tests: every RUN_ limit becomes this many seconds. */
    public static ?int $testLimit = null;
    public static function lim(int $seconds): int { return self::$testLimit ?? $seconds; }

    /* ── Where CSF is, with an override for tests ─────────────────────────
     *
     * CSF_BIN and CSF_CONF are unguarded define()s in config.php, so a test
     * cannot redirect them the way bootstrap.php redirects SG_ROOT and
     * QUARANTINE_DIR: defining them first makes config.php's define() emit a
     * notice. That left the whole CSF branch of setGeoBlock() -- the branch
     * that WRITES CC_DENY and that silently erased a production server's
     * country blocks -- assertable only by reading the source.
     *
     * This is the same answer the scanner reached for the same problem:
     * Scanner::setCpanelUsersDir() and WAFInstaller::setCrsPath() exist so the
     * paths that matter can be pointed at a tree a test controls. Null means
     * "the real one", so nothing about production behaviour changes. */
    private static $csfConfOverride = null;
    private static $csfBinOverride  = null;

    /** Point the CSF paths somewhere else. Tests only; null restores. */
    public static function setCsfPaths(?string $conf, ?string $bin = null): void
    {
        self::$csfConfOverride = $conf;
        self::$csfBinOverride  = $bin;
    }

    public static function csfConf(): string
    {
        return self::$csfConfOverride !== null ? self::$csfConfOverride : CSF_CONF;
    }

    public static function csfBin(): string
    {
        return self::$csfBinOverride !== null ? self::$csfBinOverride : CSF_BIN;
    }

    public function isCSFInstalled(): bool {
        return file_exists(self::csfBin());
    }

    // ── IP Management ─────────────────────────────────────────────────────────

    /**
     * $source: who asked, recorded in blocked_ips.source so the Firewall page
     * can tell automatic blocks from an operator's. Every caller used to be
     * recorded as 'manual' (SERV-121 P4: 20 Bot Shield blocks on a test
     * server looked like the operator's own).
     */
    public function blockIP(string $ip, string $reason = '', bool $permanent = false,
                           int $ttl = 86400, bool $force = false, string $source = 'manual'): array {
        $source = preg_match('/^[a-z_]{1,32}$/', $source) ? $source : 'manual';
        $this->validateIP($ip);

        // A shared proxy is not a visitor.
        //
        // Two Cloudflare edge addresses reached csf.deny on a live server
        // because a site behind Cloudflare logs the EDGE as its client, so a
        // few hundred failed logins through one edge looked like one attacker.
        // Blocking it stops nothing -- the attacker returns through another of
        // thousands of edges -- and drops every genuine visitor routed that
        // way, invisibly, because those requests never reach this server.
        //
        // This sits in blockIP() rather than in each detector because every
        // block in the product comes through here: brute force, HTTP flood,
        // the API and the CLI. A guard that each caller has to remember is a
        // guard that the next caller will not have.
        require_once __DIR__ . '/ProxyRanges.php';
        require_once __DIR__ . '/GoodBots.php';

        // The allow list, ranges included (SERV-202), whoever asks: a guard
        // that reads it, or a block typed in the panel.
        if (!$force && ($by = BruteForce::allowedBy($ip)) !== null) {
            BruteForce::notePrevented($by, $ip);
            Logger::info('Firewall: declined to block ' . $ip . ' — on the allow list (' . $by . ')');
            return ['success' => false, 'error' => $ip . ' is on the allow list (' . $by . ')', 'allowed' => $by,
                    'backend' => FirewallEngine::detect()];
        }

        // This server itself, whichever detector asks (4.42.2). HTTP flood
        // blocked the server's own address twice because its list of own
        // addresses came back empty under cron.
        $same = strtolower((string) @inet_ntop((string) @inet_pton($ip)));
        if (!$force && in_array($same, WAFScanBlock::serverAddresses(), true)) {
            Logger::warn('Firewall: declined to block ' . $ip . ' — this server\'s own address');
            return ['success' => false, 'error' => $ip . ' is this server\'s own address', 'own' => true,
                    'backend' => FirewallEngine::detect()];
        }

        // Search engine crawlers, verified by address.
        //
        // This product put Googlebot in csf.deny at 00:15 on 30 Oct. Bot
        // Shield has a good-bot check, but it matches the USER AGENT and
        // exists only there -- HttpFlood and BruteForce had no concept of one,
        // so a crawler working through a site with dead links tripped the
        // not-found threshold and was blocked.
        //
        // The cost is asymmetric, which is the whole argument for putting it
        // ahead of the attacker case: blocking a crawler drops a customer's
        // pages out of the search index, which they notice weeks later as lost
        // traffic and cannot attribute to anything. Declining to block one
        // costs a few requests.
        $crawler = GoodBots::nameFor($ip);
        if ($crawler !== null && !$force) {
            $why = $ip . ' is ' . $crawler . ', confirmed by forward-checked '
                 . 'reverse DNS. Blocking it removes this server from search '
                 . 'results. Use the allow list if this is genuinely abusive.';
            Logger::warn('Firewall: declined to block ' . $ip . ' — verified ' . $crawler);
            return ['success' => false, 'error' => $why, 'crawler' => $crawler,
                    'backend' => FirewallEngine::detect()];
        }

        $proxy = ProxyRanges::nameFor($ip);
        if ($proxy !== null && !$force) {
            // Kept under 200 characters on purpose: brute_force_offenders
            // truncates block_error to that, and a remedy cut off mid-sentence
            // is not a remedy.
            $why = $ip . ' is a ' . $proxy . ' proxy address, not a visitor. '
                 . 'Blocking it drops real visitors and stops nothing. Log the '
                 . 'real client (mod_remoteip / CF-Connecting-IP) to identify '
                 . 'the attacker.';
            Logger::warn('Firewall: declined to block ' . $ip . ' — ' . $proxy . ' proxy address');
            return ['success' => false, 'error' => $why, 'proxy' => $proxy,
                    'backend' => FirewallEngine::detect()];
        }

        // SERV-195: a visitor that arrives through Cloudflare never connects
        // here, so a firewall block of it stops nothing while the panel shows
        // it as blocked. It is blocked at the web server instead, from the
        // header Cloudflare sets. Queued, not claimed: VisitorBlock::apply()
        // loads it and says whether it did. The allow list applies here too.
        $via = VisitorBlock::arrivesVia($ip);
        if ($via !== null) {
            if (isset(BruteForce::whitelist()[$ip])) {
                return ['success' => false, 'error' => $ip . ' is on the allow list', 'allowed' => true,
                        'backend' => FirewallEngine::detect()];
            }
            $q = VisitorBlock::add($ip, $reason, $ttl, $source, $via, $permanent);
            $this->logEvent('block_ip', "Queued web-server block of $ip (arrives through $via) — $reason");
            return $q + ['backend' => 'webserver'];
        }

        // Delegate to the built-in engine. It picks the right backend
        // (CSF / firewalld / nftables / iptables), keeps our rules inside a
        // namespaced table so nothing else is disturbed, and persists them so a
        // reboot does not silently discard every block while the database keeps
        // reporting them as active.
        require_once __DIR__ . '/FirewallEngine.php';
        $res  = FirewallEngine::block($ip);
        $out  = [$res['output'] ?? ''];
        $code = ($res['success'] ?? false) ? 0 : 1;

        // Checked BEFORE the database is written.
        //
        // The row used to be inserted regardless, so a block the firewall
        // refused still appeared in the Firewall page's blocked list. The
        // panel then showed an address as blocked while packets from it were
        // arriving normally, which is the most expensive kind of wrong a
        // security tool can be.
        if ($code !== 0) {
            $why = trim((string) ($res['error'] ?? '')) ?: trim(implode("\n", $out));
            $why = $why !== '' ? $why : 'the firewall backend rejected it';
            Logger::error("Firewall: could not block {$ip} — {$why}");
            return ['success' => false, 'error' => $why,
                    'output' => implode("\n", $out),
                    'backend' => FirewallEngine::detect()];
        }

        // Record in DB
        $existing = Database::fetchOne("SELECT id FROM blocked_ips WHERE ip_address = ?", [$ip]);
        if ($existing) {
            Database::query(
                "UPDATE blocked_ips SET reason=?, permanent=?, blocked_at=?, expires_at=?, source=? WHERE ip_address=?",
                [$reason, (int)$permanent, time(), $permanent ? null : time() + $ttl, $source, $ip]
            );
        } else {
            Database::insert('blocked_ips', [
                'ip_address' => $ip,
                'reason'     => $reason,
                'permanent'  => (int) $permanent,
                'blocked_at' => time(),
                'expires_at' => $permanent ? null : time() + $ttl,
                'source'     => $source,
            ]);
        }


        // CSF accepts a block in TESTING mode (exit 0) and flushes it minutes
        // later. The caller still gets success -- the rule WAS written, and it
        // holds once TESTING is off -- but it also gets the qualifier, so no
        // caller can report this address as plainly blocked.
        $enf = ExternalDefence::enforcement();
        $this->logEvent('block_ip', ExternalDefence::qualify("Blocked IP $ip — $reason"));
        return ['success' => true, 'output' => implode("\n", $out),
                'backend' => FirewallEngine::detect(),
                'enforcement' => $enf['qualified'] ? $enf : null];
    }

    /**
     * Lift blocks whose term has ended.
     *
     * blockIP has always written expires_at, and until 4.2.0 nothing ever read
     * it: every "temporary" block was permanent at the firewall while the
     * database cheerfully reported a deadline. That is the worse of the two
     * failure modes -- an operator who believes a block is temporary does not
     * go looking for the customer it is silently holding out -- and it also
     * made escalation impossible, since an address that is never released can
     * never re-offend.
     *
     * Permanent blocks (expires_at NULL) are never touched.
     */
    public static function expireBlocks(): array
    {
        $now  = time();
        $due  = Database::fetchAll(
            "SELECT ip_address FROM blocked_ips
              WHERE permanent = 0
                AND expires_at IS NOT NULL
                AND expires_at > 0
                AND expires_at <= CAST(? AS INTEGER)",
            [$now]
        );

        // Web-server blocks (SERV-195) end and lift in their own list.
        try { VisitorBlock::apply(); } catch (Throwable $e) { Logger::error('Visitor blocks: ' . $e->getMessage()); }

        $fw       = new self();
        $released = 0;
        $failed   = 0;
        foreach ($due as $r) {
            $ip = (string) $r['ip_address'];
            $res = $fw->unblockIP($ip);
            if (!empty($res['success'])) {
                $released++;
            } else {
                // Left in place deliberately: the row still says blocked, so
                // the next run tries again rather than the database claiming a
                // release the firewall never performed.
                $failed++;
            }
        }

        if ($released > 0) {
            Logger::info("Firewall: released {$released} expired block(s)");
        }
        return ['released' => $released, 'failed' => $failed, 'due' => count($due)];
    }

    public function unblockIP(string $ip): array {
        // A range block (SERV-183) is released here too, by expireBlocks().
        $isRange = self::validRange($ip) !== null;
        if (!$isRange) { $this->validateIP($ip); }

        // The operator's Unblock lifts a web-server block the same way.
        if (VisitorBlock::remove($ip)) {
            $a = VisitorBlock::apply();
            $this->logEvent('unblock_ip', "Unblocked IP $ip at the web server");
            if ($a['error'] !== '') {
                return ['success' => false, 'error' => 'Removed from the list, but the web server could not reload: ' . $a['error']];
            }
            if (!$a['reloaded']) {
                return ['success' => true, 'pending' => true, 'output' => 'Lifted at the next web-server reload (batched, at most once a minute)'];
            }
        }

        require_once __DIR__ . '/FirewallEngine.php';
        $res  = FirewallEngine::unblock($ip);
        $out  = [$res['output'] ?? ''];
        // CSF answers 0 whatever happened, so the deny list is what counts. A
        // range is always read back: it holds out 256 addresses, and this said
        // "unblocked" and forgot the row even when the firewall kept the rule.
        $savedLeft = $isRange && empty($res['success']) && FirewallEngine::detect() === 'firewalld';
        if ($savedLeft || (($isRange || empty($res['success'])) && in_array($ip, FirewallEngine::listBlocked(), true))) {
            $why = trim((string) ($res['error'] ?? '')) ?: trim((string) ($res['output'] ?? '')) ?: 'no reason given';
            Logger::error("Firewall: {$ip} is still blocked: {$why}");
            return ['success' => false, 'error' => $ip . ' is still in the firewall\'s deny list: ' . $why];
        }

        if ($isRange) {
            // Released before its time, by a person: the guard leaves it alone
            // for a day instead of blocking it again a minute later.
            try {
                Database::query("UPDATE wpl_blocks SET status = 'released', until = ? WHERE ip = ? AND status IN ('blocked', 'unconfirmed')
                                  AND until > CAST(? AS INTEGER)", [time(), $ip, time()]);
            } catch (Throwable $e) { /* the guard never ran: no table */ }
        }
        Database::query("DELETE FROM blocked_ips WHERE ip_address = ?", [$ip]);
        $this->logEvent('unblock_ip', 'Unblocked ' . ($isRange ? 'range ' : 'IP ') . $ip);
        return ['success' => true, 'output' => implode("\n", $out)];
    }

    public function allowIP(string $ip, string $comment = ''): array {
        $this->validateIP($ip);

        require_once __DIR__ . '/FirewallEngine.php';
        $res  = FirewallEngine::allow($ip);
        $out  = [$res['output'] ?? ''];
        $code = ($res['success'] ?? false) ? 0 : 1;

        return ['success' => $code === 0, 'output' => implode("\n", $out)];
    }

    public function getBlockedIPs(int $limit = 100, int $offset = 0): array {
        $rows = Database::fetchAll(
            "SELECT * FROM blocked_ips ORDER BY blocked_at DESC LIMIT ? OFFSET ?",
            [$limit, $offset]
        ) ?: [];
        // Every row is qualified the same way, so CSF's state is read once for
        // the page, not per row. null means no CSF TESTING qualifier applies.
        $enf = ExternalDefence::enforcement();
        $q   = $enf['qualified'] ? ['state' => $enf['state'], 'label' => $enf['label']] : null;
        foreach ($rows as &$r) { $r['enforcement'] = $q; }
        unset($r);
        // SERV-195: visitors behind Cloudflare, blocked (or not) at the web
        // server, each saying which. Never qualified as firewall blocks.
        if ($offset === 0) {
            $vb = [];
            try { $vb = VisitorBlock::all($limit); } catch (Throwable $e) { $vb = []; }
            foreach ($vb as $v) {
                $rows[] = ['ip_address' => $v['ip'], 'reason' => $v['label'] . ' — ' . $v['reason'], 'source' => $v['source'],
                           'permanent' => $v['expires_at'] === null ? 1 : 0, 'blocked_at' => $v['blocked_at'],
                           'expires_at' => $v['expires_at'], 'webserver' => true, 'state' => $v['state'],
                           'blocked' => $v['blocked'], 'enforcement' => null];
            }
            usort($rows, function ($a, $b) { return (int) $b['blocked_at'] <=> (int) $a['blocked_at']; });
            $rows = array_slice($rows, 0, max(1, $limit));
        }
        return $rows;
    }

    // ── Rule Management ───────────────────────────────────────────────────────

    /** 100 per page by default; 500 is as far as a browser should be pushed. */
    public const RULES_MIN_PAGE = 25;
    public const RULES_MAX_PAGE = 500;

    /**
     * One page of rules, WITH the total.
     *
     * This returned every row. On a live server that was 343,000 rules, and
     * the panel turned all of them into table markup in one assignment — which
     * is not slow, it is fatal: the tab stops responding long before the
     * request finishes.
     *
     * Nothing needs all of them at once. An operator wants the rule they are
     * looking for, which is what the search is for, or the first page.
     *
     * @return array{items:array,total:int,limit:int,offset:int,search:string}
     */
    public function getRules(int $limit = 100, int $offset = 0, string $search = ''): array {
        $limit  = max(self::RULES_MIN_PAGE, min(self::RULES_MAX_PAGE, $limit));
        $offset = max(0, $offset);
        $search = trim($search);

        $where  = '';
        $params = [];
        if ($search !== '') {
            // Name, port and address are what somebody actually searches a
            // firewall by.
            $where = "WHERE name LIKE ? OR port LIKE ? OR source_ip LIKE ?
                         OR dest_ip LIKE ? OR protocol LIKE ?";
            $like  = '%' . $search . '%';
            $params = [$like, $like, $like, $like, $like];
        }

        $total = (int) (Database::fetchOne(
            "SELECT COUNT(*) AS c FROM firewall_rules $where", $params)['c'] ?? 0);

        $rows = Database::fetchAll(
            "SELECT * FROM firewall_rules $where
              ORDER BY priority ASC, id ASC
              LIMIT ? OFFSET ?",
            array_merge($params, [$limit, $offset])
        ) ?: [];

        return ['items' => $rows, 'total' => $total, 'limit' => $limit,
                'offset' => $offset, 'search' => $search];
    }

    public function addRule(array $data): array {
        $required = ['name', 'direction', 'action'];
        foreach ($required as $f) {
            if (empty($data[$f])) return ['success' => false, 'error' => "Missing field: $f"];
        }

        // firewall_rules now carries a unique index on the rule identity, so a
        // plain insert of a rule that already exists raises a constraint error
        // rather than silently adding a second copy. Adding the same rule twice
        // is a no-op from the operator's side, so say so and hand back the rule
        // they already have instead of a 500.
        $existing = Database::fetchOne(
            "SELECT id FROM firewall_rules
              WHERE name = ? AND direction = ? AND COALESCE(protocol,'') = ?
                AND COALESCE(port,'') = ? AND COALESCE(source_ip,'') = ?
                AND COALESCE(dest_ip,'') = ? AND action = ?",
            [
                $data['name'],
                $data['direction'],
                (string)($data['protocol'] ?? 'tcp'),
                (string)($data['port'] ?? ''),
                (string)($data['source_ip'] ?? ''),
                (string)($data['dest_ip'] ?? ''),
                strtoupper($data['action']),
            ]
        );
        if ($existing) {
            return ['success' => true, 'id' => (int)$existing['id'],
                    'duplicate' => true,
                    'message' => 'That rule already exists.'];
        }

        $id = Database::insert('firewall_rules', [
            'name'      => $data['name'],
            'direction' => $data['direction'],
            'protocol'  => $data['protocol'] ?? 'tcp',
            'port'      => $data['port'] ?? null,
            'source_ip' => $data['source_ip'] ?? null,
            'dest_ip'   => $data['dest_ip'] ?? null,
            'action'    => strtoupper($data['action']),
            'enabled'   => 1,
            'priority'  => $data['priority'] ?? 100,
            'comment'   => $data['comment'] ?? '',
        ]);

        $e = $this->applyRule(Database::fetchOne("SELECT * FROM firewall_rules WHERE id = ?", [$id]));
        if ($e !== null) { return ['success' => false, 'id' => $id, 'timed_out' => true, 'error' => 'Saved, but NOT applied: ' . $e]; }
        return ['success' => true, 'id' => $id];
    }

    public function toggleRule(int $id, bool $enabled): array {
        Database::query("UPDATE firewall_rules SET enabled = ? WHERE id = ?", [(int)$enabled, $id]);
        $rule = Database::fetchOne("SELECT * FROM firewall_rules WHERE id = ?", [$id]);
        $e = null;
        if ($rule) {
            $e = $enabled ? $this->applyRule($rule) : $this->removeRule($rule);
        }
        if ($e !== null) { return ['success' => false, 'timed_out' => true, 'error' => 'Saved, but NOT applied: ' . $e]; }
        return ['success' => true];
    }

    public function deleteRule(int $id): array {
        $rule = Database::fetchOne("SELECT * FROM firewall_rules WHERE id = ?", [$id]);
        $e = $rule ? $this->removeRule($rule) : null;
        Database::query("DELETE FROM firewall_rules WHERE id = ?", [$id]);
        if ($e !== null) { return ['success' => false, 'timed_out' => true, 'error' => 'Deleted from the list, but the rule may still be in iptables: ' . $e]; }
        return ['success' => true];
    }

    /** null, or why the rule may not be in force: a timed-out iptables is not "applied" (SERV-243). */
    private function applyRule(array $rule): ?string {
        if (!$rule['enabled']) return null;
        $cmd = $this->buildIptablesCmd($rule, '-A');
        return $cmd ? self::ruleTimedOut(BoundedRun::shell($cmd . ' 2>/dev/null', self::lim(self::RUN_RULE))) : null;
    }

    private function removeRule(array $rule): ?string {
        $cmd = $this->buildIptablesCmd($rule, '-D');
        return $cmd ? self::ruleTimedOut(BoundedRun::shell($cmd . ' 2>/dev/null', self::lim(self::RUN_RULE))) : null;
    }

    private static function ruleTimedOut(array $r): ?string {
        return $r['timed_out'] ? 'iptables did not finish within ' . self::lim(self::RUN_RULE) . ' s (the xtables lock may be held)' : null;
    }

    private function buildIptablesCmd(array $rule, string $op): ?string {
        switch (strtolower($rule['direction'])) {
            case 'in': $chain = 'INPUT'; break;
            case 'out': $chain = 'OUTPUT'; break;
            case 'both': $chain = 'FORWARD'; break;
            default: $chain = 'INPUT'; break;
        }
        $proto = $rule['protocol'] ? "-p {$rule['protocol']}" : '';
        $port  = $rule['port']     ? "--dport {$rule['port']}" : '';
        $src   = $rule['source_ip'] ? "-s {$rule['source_ip']}" : '';

        switch (strtoupper($rule['action'])) {
            case 'ACCEPT': $action = 'ACCEPT'; break;
            case 'DROP': $action = 'DROP'; break;
            case 'REJECT': $action = 'REJECT --reject-with icmp-host-prohibited'; break;
            case 'LIMIT': $action = 'ACCEPT'; break;
            default: $action = 'DROP'; break;
        }

        $limit = '';
        if ($rule['action'] === 'LIMIT') {
            $limit = '-m state --state NEW -m recent --set --name SG_RATE';
        }

        return trim(IPTABLES_BIN . " $op $chain $src $proto $port $limit -j $action");
    }

    // ── Port Scanner Detection ────────────────────────────────────────────────

    public function enablePortScanProtection(): array {
        $rules = [
            IPTABLES_BIN . " -N PORT_SCAN 2>/dev/null",
            IPTABLES_BIN . " -A PORT_SCAN -p tcp --tcp-flags SYN,ACK,FIN,RST RST -m limit --limit 1/s -j RETURN",
            IPTABLES_BIN . " -A PORT_SCAN -j DROP",
            IPTABLES_BIN . " -A INPUT -p tcp --tcp-flags SYN,ACK,FIN,RST RST -j PORT_SCAN",
            // NULL packets
            IPTABLES_BIN . " -A INPUT -p tcp --tcp-flags ALL NONE -j DROP",
            // XMAS packets
            IPTABLES_BIN . " -A INPUT -p tcp --tcp-flags ALL ALL -j DROP",
        ];
        $late = 0;
        foreach ($rules as $cmd) { if (BoundedRun::shell($cmd . ' 2>/dev/null', self::lim(self::RUN_RULE))['timed_out']) { $late++; } }
        if ($late > 0) {
            return ['success' => false, 'timed_out' => true,
                    'error' => $late . ' of ' . count($rules) . ' rules did not finish within ' . self::lim(self::RUN_RULE) . ' s and may not be in force'];
        }
        return ['success' => true];
    }

    // ── CSF Integration ───────────────────────────────────────────────────────

    public function getCSFStatus(): array {
        // Reads what the scheduler measured. Spawning pgrep and csf --version
        // here put two process launches on a page load.
        return self::csfStatusNow();
    }

    /**
     * The cached CSF measurement, unless the disk has since contradicted it.
     *
     * install.sh takes its one firewall measurement BEFORE its CSF section
     * installs cpanel-csf, so on exactly the servers where the TESTING
     * qualifier matters the cache said installed=false until the scheduler's
     * next probe. The Firewall page then read "CSF ✗ not found · blocks not
     * enforced: CSF is in TESTING mode" -- two claims on one line that cannot
     * both be true. The same staleness follows an operator installing or
     * removing CSF by hand.
     *
     * Whether the binary exists is one stat(), so it is checked on every read.
     * When it disagrees with the cache, `installed` comes from the disk and
     * `running`/`version` become unknown (null / '') until the next probe,
     * rather than carrying over a measurement of a different situation. No
     * process is started here; pgrep and `csf --version` stay in the scheduler.
     *
     * @return array{installed:bool,running:?bool,version:string}
     */
    public static function csfStatusNow(): array
    {
        return self::reconcileCsfStatus(self::cachedOnly('csf_status', null),
                                        file_exists(CSF_BIN));
    }

    /**
     * The decision in csfStatusNow(), apart from the disk and the cache, so
     * both directions can be tested without a csf binary on the test machine.
     *
     * @param mixed $cached  the decoded fwcache_csf_status, or null
     */
    public static function reconcileCsfStatus($cached, bool $onDisk): array
    {
        if (is_array($cached) && (bool) ($cached['installed'] ?? false) === $onDisk) {
            return $cached;
        }
        return ['installed' => $onDisk, 'running' => null, 'version' => '',
                'stale' => $cached !== null];
    }

    private function getCSFVersion(): string {
        // Cached for the request: the firewall page asks for stats more than
        // once, and forking csf to read a static version string each time is
        // pure latency.
        static $cached = null;
        if ($cached !== null) {
            return $cached;
        }
        $r = self::shBounded(escapeshellarg(CSF_BIN) . ' --version', 5);
        return $cached = ($r['out'][0] ?? 'unknown');
    }

    public function reloadFirewall(): array {
        if ($this->isCSFInstalled()) {
            $r = BoundedRun::shell(CSF_BIN . ' -r 2>&1', self::lim(self::RUN_RELOAD));
        } else {
            $r = BoundedRun::shell('service iptables restart 2>&1', self::lim(self::RUN_RELOAD));
        }
        $out  = BoundedRun::lines($r['out']);
        $code = $r['rc'];
        return ['success' => $code === 0, 'output' => implode("\n", $out)];
    }

    // ── Stats ─────────────────────────────────────────────────────────────────

    /**
     * Run a command that must never hang the request.
     *
     * `iptables -L` takes the xtables lock. On a CSF server lfd rewrites rules
     * continuously, so that call can sit waiting for a lock somebody else
     * holds -- and cpsrvd serialises requests, so ONE stuck call stops the
     * whole dashboard responding, not just the firewall page. That is what
     * "the firewall page freezes the entire screen" was.
     *
     * Two belts: -w gives iptables a bounded wait for the lock instead of an
     * unbounded one, and timeout(1) bounds the whole command in case the
     * binary ignores -w or blocks somewhere else entirely.
     */
    private static function shBounded(string $cmd, int $seconds = 5): array
    {
        // SERV-231: exec() read the output until EOF, so a child that kept
        // the pipe open held the request whatever timeout(1) did. The inner
        // timeout -k bounds the first command of a pipeline (its 124 is the
        // "it did not finish" this reports); BoundedRun bounds the whole line,
        // pipes and all, and kills the group.
        $wrapped = 'timeout -k ' . BoundedRun::KILL_AFTER . ' ' . $seconds . ' ' . $cmd;
        $r = BoundedRun::shell($wrapped . ' 2>/dev/null', $seconds);
        $code = $r['rc'];
        return ['out' => BoundedRun::lines($r['out']), 'code' => $code, 'timed_out' => $code === 124 || $code === 137 || $r['timed_out']];
    }

    /**
     * A value that costs a fork to obtain, remembered for a while.
     *
     * The firewall page asks for stats on every visit and every refresh. None
     * of these numbers change meaningfully within a minute, and paying several
     * process spawns -- one of which can block on a kernel lock -- for each
     * one is the difference between a page that loads and a page that hangs.
     */
    /**
     * A value produced by shelling out, read from cache and NEVER produced
     * here.
     *
     * This used to run $produce on a miss. That bounded the damage but did not
     * remove it: one request a minute still paid for an iptables call that can
     * sit on the xtables lock, and because cpsrvd serialises requests, that one
     * request stalls every other page too. "The firewall page is slow" survived
     * two attempts at fixing it for exactly this reason -- the work was still
     * on the path that has to be fast.
     *
     * The probing now happens in the scheduler, off the request entirely. A
     * missing value is reported as unknown rather than being fetched, because
     * a page that says "not measured yet" immediately is worth more than one
     * that is correct in nine seconds.
     */
    private static function cachedOnly(string $key, $default = null)
    {
        $raw = Database::setting('fwcache_' . $key, '');
        if ($raw === '' || $raw === null) { return $default; }
        $decoded = json_decode((string) $raw, true);
        return $decoded === null ? $default : $decoded;
    }

    /** How old the cached probes are, in seconds, or null if never taken. */
    public static function probeAge(): ?int
    {
        $at = (int) (Database::setting('fwcache_taken_at', '0') ?? 0);
        return $at > 0 ? max(0, time() - $at) : null;
    }

    /**
     * Take the measurements that cost a process spawn.
     *
     * Called from the scheduler, and once at install so the first page load
     * has something to show. Everything here is bounded twice over: -w gives
     * iptables a limited wait for the xtables lock instead of an unlimited
     * one, and timeout(1) bounds the command in case the binary ignores it.
     */
    public static function refreshProbes(): array
    {
        $r = self::shBounded(IPTABLES_BIN . ' -L INPUT -n -w 2 --line-numbers | wc -l');
        $ipt = $r['timed_out'] ? -1 : max(0, (int) ($r['out'][0] ?? 0) - 2);

        $csf = ['installed' => file_exists(CSF_BIN), 'running' => false, 'version' => ''];
        if ($csf['installed']) {
            $lfd = self::shBounded('pgrep lfd', 3);
            $csf['running'] = $lfd['code'] === 0;
            $v = self::shBounded(escapeshellarg(CSF_BIN) . ' --version', 5);
            $csf['version'] = $v['out'][0] ?? 'unknown';
        }

        Database::setSetting('fwcache_iptables_rules', (string) json_encode($ipt));
        Database::setSetting('fwcache_csf_status',     (string) json_encode($csf));
        Database::setSetting('fwcache_taken_at',       (string) time());

        return ['iptables_rules' => $ipt, 'csf_status' => $csf];
    }

    /**
     * Is a firewall enforcing the blocks ServerScrub records? (panel review H4)
     * The page showed "10 active rules" and "5 blocked IPs" under "CSF not
     * found, iptables: 0 rules". Enforced only when verified: CSF installed,
     * lfd seen running and not in TESTING; or a built-in backend with
     * ServerScrub's table in it. Otherwise false, with the reason.
     * @return array{enforced:bool,backend:string,reason:string}
     */
    public static function enforcing(): array
    {
        try {
            $b = FirewallEngine::detect();
            if ($b === 'none') {
                return ['enforced' => false, 'backend' => $b, 'reason' => 'not enforced: no firewall found (CSF, firewalld, nftables or iptables)'];
            }
            if ($b === 'csf') {
                $e = ExternalDefence::enforcement();
                if (!empty($e['qualified'])) { return ['enforced' => false, 'backend' => $b, 'reason' => (string) $e['label']]; }
                $run = self::csfStatusNow()['running'] ?? null;
                if ($run !== true) {
                    return ['enforced' => false, 'backend' => $b, 'reason' => $run === false ? 'not enforced: CSF\'s lfd is not running'
                                                                                             : 'not verified: whether CSF\'s lfd runs has not been checked yet'];
                }
                return ['enforced' => true, 'backend' => $b, 'reason' => ''];
            }
            if (!FirewallEngine::isInitialised()) {
                return ['enforced' => false, 'backend' => $b, 'reason' => 'not enforced: ' . $b . ' has no ServerScrub rules set up'];
            }
            return ['enforced' => true, 'backend' => $b, 'reason' => ''];
        } catch (Throwable $e) {
            return ['enforced' => false, 'backend' => '', 'reason' => 'not verified: ' . $e->getMessage()];
        }
    }

    public function getStats(): array {
        // Three indexed counts. Nothing else on this path spawns a process,
        // opens a socket or waits on a kernel lock, except enforcing(): the
        // backend probe (systemctl is-active, nft/iptables list of our own
        // table), cached for the request, which the "saved, not active"
        // answer needs (panel review H4).
        $blocked  = Database::fetchOne("SELECT COUNT(*) as c FROM blocked_ips")['c'];
        $rules    = Database::fetchOne("SELECT COUNT(*) as c FROM firewall_rules WHERE enabled=1")['c'];
        $today    = mktime(0, 0, 0);
        $todayBlk = Database::fetchOne(
            "SELECT COUNT(*) as c FROM blocked_ips WHERE blocked_at >= ?", [$today]
        )['c'];

        $ipt = self::cachedOnly('iptables_rules', null);
        // Reconciled with the disk: see csfStatusNow().
        $csf = self::csfStatusNow();

        return [
            'blocked_ips'   => (int) $blocked,
            'active_rules'  => (int) $rules,
            'blocked_today' => (int) $todayBlk,

            // -1 means the count timed out when it was taken; null means it has
            // not been taken yet. Reporting either as 0 would read as "no
            // firewall rules", which is a very different claim.
            'iptables_rules'   => $ipt === null ? 0 : (int) $ipt,
            'iptables_unknown' => $ipt === null || (int) $ipt < 0,
            'csf_status'       => $csf,
            'probe_age'        => self::probeAge(),
            'probe_pending'    => $ipt === null,
            // Whether port scans can be seen under this firewall, as the last
            // NetworkGuard pass found it (Shakaal 63). Null: not run yet.
            'scan_visibility'  => json_decode((string) Database::setting('ng_scan_visibility', ''), true),
            // Whether blocked_ips / blocked_today are being enforced, as far
            // as CSF's TESTING switch goes. Read from csf.conf with a byte
            // cap; no process is started.
            'enforcement'      => ExternalDefence::enforcement(),
            // Whether blocked_ips and active_rules are in force at all, by any
            // backend (panel review H4): false shows them as saved, not active.
            'enforced'         => $enf = self::enforcing(),
            'saved_only'       => !$enf['enforced'],
        ];
    }

    // ── Geo Blocking ──────────────────────────────────────────────────────────

    /**
     * What is blocked by country right now, and what CSF actually holds.
     *
     * NOTHING READ THIS BACK, and that is how the page below it came to wipe a
     * server's country blocks on a single click. renderGeoGrid() in the panel
     * tried to read the setting by calling `Database::setting()` IN THE
     * BROWSER -- a PHP class that does not exist there -- so the grid threw on
     * every load, every country rendered unselected, and Save Geo Rules then
     * posted that empty selection as the operator's intent.
     *
     * The setting and CC_DENY are reported SEPARATELY and never merged. If
     * they disagree, something outside this product changed one of them, and
     * the operator needs to see which rather than be shown one reconciled list
     * that is true of neither.
     */
    public function getGeoBlock(): array {
        $saved = array_values(array_filter(array_map(
            'trim',
            explode(',', (string) (Database::setting('geo_block_countries', '') ?? ''))
        ), 'strlen'));

        $out = ['success' => true, 'countries' => $saved,
                'csf_installed' => $this->isCSFInstalled(),
                'csf_countries' => null, 'csf_error' => ''];

        if (!$out['csf_installed']) { return $out; }

        $conf = @file_get_contents(self::csfConf());
        if ($conf === false) {
            // Not "no countries blocked". We could not find out, and those are
            // different answers.
            $out['csf_error'] = 'cannot read ' . self::csfConf();
            return $out;
        }
        if (preg_match('/^CC_DENY\s*=\s*"?([^"\r\n]*)"?/m', $conf, $m)) {
            $out['csf_countries'] = array_values(array_filter(
                array_map('trim', explode(',', $m[1])), 'strlen'));
        } else {
            $out['csf_countries'] = [];
        }
        return $out;
    }

    /**
     * Replace the country block list.
     *
     * TWO THINGS THIS DID WRONG, which together cost a production server its
     * geographic blocks under a green success toast:
     *
     *  1. An EMPTY list was taken as "block nothing", which is identical on
     *     the wire to "the page failed to load the current list". The page was
     *     failing to load it on every visit (see getGeoBlock()), so one click
     *     rewrote CC_DENY = "" and reloaded CSF. Emptying a non-empty list is
     *     now refused unless the caller says so explicitly, and the refusal
     *     names how many countries it would have removed.
     *  2. It returned success unconditionally. It checked neither the write to
     *     csf.conf nor the exit status of `csf -r`, so a read-only config, a
     *     full disk or a CSF that refused to reload all reported "saved". A
     *     destructive write that cannot be confirmed is reported as a FAILURE:
     *     the operator's next move depends on believing this.
     *
     * @param bool $clearAll Required to empty a list that is not already empty.
     */
    public function setGeoBlock(array $countryCodes, bool $clearAll = false): array {
        // Normalised before anything is compared or written: two letters,
        // upper case, no duplicates, no empties.
        $codes = [];
        foreach ($countryCodes as $c) {
            $c = strtoupper(trim((string) $c));
            if ($c === '') { continue; }
            if (!preg_match('/^[A-Z]{2}$/', $c)) {
                return ['success' => false,
                        'error' => 'not a two-letter country code: '
                                 . substr($c, 0, 8)];
            }
            $codes[$c] = true;
        }
        $codes = array_keys($codes);

        $current = $this->getGeoBlock();
        $had     = count($current['countries']);

        if ($codes === [] && $had > 0 && !$clearAll) {
            return ['success' => false,
                    'error' => 'refusing to remove all ' . $had . ' blocked '
                             . 'country/countries from an empty selection. If '
                             . 'that is what you want, confirm it; if the list '
                             . 'looked empty on screen then it failed to load, '
                             . 'and this would have erased it.',
                    'countries'     => $current['countries'],
                    'needs_confirm' => true];
        }

        $cc = implode(',', $codes);
        Database::setSetting('geo_block_countries', $cc);

        if (!$this->isCSFInstalled()) {
            $this->logEvent('geo_block_changed',
                'Geo block list set to ' . ($cc === '' ? '(none)' : $cc)
                . '; CSF is not installed, so nothing is enforced');
            return ['success' => true, 'countries' => $codes, 'enforced' => false,
                    'warning' => 'saved, but CSF is not installed on this '
                               . 'server, so no country is actually blocked'];
        }

        $conf = @file_get_contents(self::csfConf());
        if ($conf === false) {
            return ['success' => false, 'countries' => $codes, 'enforced' => false,
                    'error' => 'saved in the panel but NOT applied: cannot read '
                             . self::csfConf()];
        }

        $count = 0;
        $new   = preg_replace('/^CC_DENY\s*=.*/m', 'CC_DENY = "' . $cc . '"',
                              $conf, 1, $count);
        if ($new === null || $count < 1) {
            return ['success' => false, 'countries' => $codes, 'enforced' => false,
                    'error' => 'saved in the panel but NOT applied: no CC_DENY '
                             . 'line found in ' . self::csfConf()];
        }

        $wrote = @file_put_contents(self::csfConf(), $new);
        if ($wrote === false || $wrote !== strlen($new)) {
            return ['success' => false, 'countries' => $codes, 'enforced' => false,
                    'error' => 'saved in the panel but NOT applied: the write to '
                             . self::csfConf() . ' failed or was short'];
        }

        $out = [];
        $rc  = 0;
        $r   = BoundedRun::shell(escapeshellarg(self::csfBin()) . ' -r 2>&1', self::lim(self::RUN_RELOAD));
        $out = BoundedRun::lines($r['out']);
        $rc  = $r['rc'];
        if ($rc !== 0) {
            return ['success' => false, 'countries' => $codes, 'enforced' => false,
                    'error' => 'CC_DENY written but CSF would not reload (exit '
                             . $rc . '): ' . substr(implode(' ', $out), 0, 200)];
        }

        $this->logEvent('geo_block_changed',
            'Geo block list set to ' . ($cc === '' ? '(none)' : $cc)
            . ' (' . $had . ' before)');

        return ['success' => true, 'countries' => $codes, 'enforced' => true];
    }

    /**
     * A library must not end the request.
     *
     * This printed its own JSON and called exit(), which bypasses the router's
     * error envelope, skips its headers, and makes the method impossible to
     * test or to call from cron -- a validation failure would silently kill a
     * scheduled task mid-run. Throwing lets the router decide the status code
     * and keeps every caller's control flow intact.
     */
    /** Widest range a detector may block at once: a /16 is 65,536 addresses. */
    public const RANGE_MIN_BITS = 16;

    /**
     * An IPv4 range a detector may block, normalised to its network address
     * ("198.51.100.7/24" -> "198.51.100.0/24"), or null. IPv4 only: the
     * engine's sets (nftables ipv4_addr, ipset hash:ip, CSF) hold IPv4 ranges.
     */
    public static function validRange(string $cidr): ?string
    {
        if (!preg_match('#^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$#', $cidr, $m)) { return null; }
        if (filter_var($m[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) { return null; }
        $bits = (int) $m[2];
        if ($bits < self::RANGE_MIN_BITS || $bits > 32) { return null; }
        $mask = $bits === 0 ? 0 : (~0 << (32 - $bits)) & 0xFFFFFFFF;
        return long2ip(ip2long($m[1]) & $mask) . '/' . $bits;
    }

    /**
     * Block an IPv4 range for $ttl seconds (SERV-183: WordPress sign-in brute
     * force spread over one /24). The caller has already refused ranges that
     * hold an address that must never be blocked. As blockIP() does for one
     * address, this refuses a range that overlaps a known proxy or a search
     * crawler, and one where any address seen ($seen) is a crawler by
     * forward-checked reverse DNS. Checks not finished in 20 s refuse too.
     * Same contract as blockIP(): success only when the firewall took it, the
     * row written only then, released by expireBlocks().
     */
    public function blockRange(string $cidr, string $reason, int $ttl, string $source = 'manual', array $seen = []): array
    {
        $source = preg_match('/^[a-z_]{1,32}$/', $source) ? $source : 'manual';
        $net = self::validRange($cidr);
        if ($net === null) {
            return ['success' => false, 'error' => $cidr . ' is not an IPv4 range of /' . self::RANGE_MIN_BITS . ' to /32'];
        }
        require_once __DIR__ . '/ProxyRanges.php';
        if (($proxy = ProxyRanges::rangeName($net)) !== null) {
            return ['success' => false, 'error' => $net . ' holds ' . $proxy . ' proxy addresses: blocking it drops real visitors',
                    'proxy' => $proxy, 'backend' => FirewallEngine::detect()];
        }
        $crawler = GoodBots::inRange($net);
        $stop = microtime(true) + 20;
        foreach ($crawler === null ? $seen : [] as $ip) {
            if (microtime(true) > $stop) {
                return ['success' => false, 'error' => 'could not check in time that no search crawler is in ' . $net,
                        'backend' => FirewallEngine::detect()];
            }
            if (($crawler = GoodBots::nameFor((string) $ip)) !== null) { break; }
        }
        if ($crawler !== null) {
            return ['success' => false, 'error' => $net . ' holds ' . $crawler . ': blocking it removes this server from search results',
                    'crawler' => $crawler, 'backend' => FirewallEngine::detect()];
        }
        $res = FirewallEngine::block($net);
        if (empty($res['success'])) {
            $why = trim((string) ($res['error'] ?? '')) ?: trim((string) ($res['output'] ?? '')) ?: 'the firewall backend rejected it';
            Logger::error("Firewall: could not block range {$net} — {$why}");
            return ['success' => false, 'error' => $why, 'backend' => FirewallEngine::detect()];
        }
        $now = time();
        if (Database::fetchOne('SELECT id FROM blocked_ips WHERE ip_address = ?', [$net])) {
            Database::query('UPDATE blocked_ips SET reason=?, permanent=0, blocked_at=?, expires_at=?, source=? WHERE ip_address=?',
                            [$reason, $now, $now + $ttl, $source, $net]);
        } else {
            Database::insert('blocked_ips', ['ip_address' => $net, 'reason' => $reason, 'permanent' => 0,
                                             'blocked_at' => $now, 'expires_at' => $now + $ttl, 'source' => $source]);
        }
        $enf = ExternalDefence::enforcement();
        $this->logEvent('block_ip', ExternalDefence::qualify("Blocked range $net — $reason"));
        return ['success' => true, 'range' => $net, 'backend' => FirewallEngine::detect(),
                'enforcement' => $enf['qualified'] ? $enf : null];
    }

    private function validateIP(string $ip): void {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new InvalidArgumentException('Invalid IP address');
        }
    }

    private function logEvent(string $type, string $msg): void {
        Database::insert('security_events', [
            'type'        => $type,
            'severity'    => 'info',
            'description' => $msg,
        ]);
    }
}
