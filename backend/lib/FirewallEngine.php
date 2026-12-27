<?php

/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/LogTrust.php';

/**
 * ServerScrub — built-in firewall engine
 *
 * A self-contained packet-filter manager, so the product does not require the
 * operator to install and learn a separate firewall first.
 *
 * ── PROVENANCE ───────────────────────────────────────────────────────────────
 * This is a clean-room implementation. It is NOT derived from CSF or CPGuard.
 *
 * That distinction is a licensing requirement, not a stylistic one. CSF was
 * discontinued on 2025-08-31 and released as-is under GPLv3 (cPanel now
 * maintains a fork for security fixes). GPLv3 is strong copyleft: code derived
 * from it makes the whole work a derivative, obliging us to publish
 * ServerScrub's source under GPLv3 — which would be incompatible with licensing it
 * commercially. CPGuard is proprietary, so copying from it is simply
 * infringement. Behaviour and features are not copyrightable; code is. So this
 * implements the same CAPABILITIES from first principles using the kernel's own
 * interfaces, and no CSF/CPGuard source was consulted.
 *
 * ── DESIGN ───────────────────────────────────────────────────────────────────
 * Everything lives in a DEDICATED table/chain that carries our name:
 *
 *   nftables : table inet serverscrub  { set sg_deny / sg_allow }
 *   iptables : chain SERVERSCRUB, jumped to from INPUT
 *
 * Nothing outside that namespace is ever touched. The alternative — writing
 * loose rules into INPUT, which the previous implementation did — means we
 * cannot tell our rules from anyone else's, cannot remove them cleanly, and
 * fight whatever else manages the firewall.
 *
 * Rules are written to disk and restored by a boot unit. Without that, blocks
 * silently vanish on reboot while the database still reports them as active —
 * a security product claiming protection it is not providing.
 */

if (!defined('SG_ROOT')) { die('Direct access denied'); }

class FirewallEngine
{
    const TABLE = 'serverscrub';     // nftables table
    const CHAIN = 'SERVERSCRUB';     // iptables chain
    const SET_DENY  = 'sg_deny';
    const SET_ALLOW = 'sg_allow';

    /** Persisted rule state, restored at boot. */
    const STATE_DIR = '/etc/serverscrub';

    private static $backend = null;
    /** Where CSF keeps its deny list; tests point it at a fixture. */
    public static $csfDeny = '/etc/csf/csf.deny';

    // ── Backend detection ────────────────────────────────────────────────────

    /**
     * Which subsystem is actually in charge.
     *
     * Order matters and is not arbitrary: we must defer to whatever is ALREADY
     * managing the firewall, or our rules get flushed the next time that tool
     * reloads. Detecting "iptables exists" first would be wrong on every modern
     * RHEL box, where iptables is present but firewalld owns the ruleset.
     */
    public static function detect(): string
    {
        if (self::$backend !== null) { return self::$backend; }

        // CSF, by its own files rather than by PATH.
        //
        // This used to require `command -v csf` AND /usr/sbin/csf. The first
        // fails whenever PATH lacks /usr/sbin, which is the normal case for a
        // CGI, so a cPanel box running CSF was detected as having no firewall
        // and every block was refused.
        //
        // /etc/csf/csf.conf is the authoritative marker: the binary moves
        // between /usr/sbin and /usr/local/sbin across installs, the config
        // directory does not.
        if (self::csfPath() !== null && is_dir('/etc/csf')) {
            self::$backend = 'csf';           // respect an existing CSF install
        } elseif (self::serviceActive('firewalld')) {
            self::$backend = 'firewalld';
        } elseif (self::has('nft')) {
            self::$backend = 'nftables';
        } elseif (self::has('iptables')) {
            self::$backend = 'iptables';
        } else {
            self::$backend = 'none';
        }
        return self::$backend;
    }

    public static function backendInfo(): array
    {
        $b = self::detect();
        return [
            'backend'     => $b,
            'name'        => [
                'csf'       => 'CSF (existing installation)',
                'firewalld' => 'firewalld',
                'nftables'  => 'nftables (built-in)',
                'iptables'  => 'iptables (built-in)',
                'none'      => 'No firewall available',
            ][$b] ?? $b,
            'builtin'     => in_array($b, ['nftables', 'iptables'], true),
            'installed'   => $b !== 'none',
            'initialised' => self::isInitialised(),
            'persistent'  => self::isPersistent(),
            'rule_count'  => self::countRules(),
        ];
    }

    // ── Initialisation ───────────────────────────────────────────────────────

    /**
     * Create our table/chain. Idempotent — safe to call on every boot and from
     * the UI, which matters because the installer, the boot unit and an admin
     * clicking "Enable" can all reach it.
     */
    public static function initialise(): array
    {
        $b = self::detect();
        if ($b === 'csf') {
            return ['success' => true, 'backend' => 'csf',
                    'message' => 'Using the existing CSF installation.'];
        }
        if ($b === 'none') {
            return ['success' => false, 'backend' => 'none',
                    'error' => 'No usable packet filter found (need nft or iptables).'];
        }

        @mkdir(self::STATE_DIR, 0750, true);

        if ($b === 'nftables') {
            // A named set gives O(1) matching regardless of how many addresses
            // are blocked. One rule per IP degrades badly past a few thousand.
            self::sh('nft add table inet ' . self::TABLE);
            self::sh('nft add set inet ' . self::TABLE . ' ' . self::SET_DENY .
                     ' { type ipv4_addr\; flags interval\; }');
            self::sh('nft add set inet ' . self::TABLE . ' ' . self::SET_ALLOW .
                     ' { type ipv4_addr\; flags interval\; }');
            self::sh('nft add chain inet ' . self::TABLE . ' input ' .
                     '{ type filter hook input priority -10\; policy accept\; }');
            // Allow is evaluated first so an allow entry always wins over a deny.
            self::sh('nft add rule inet ' . self::TABLE . ' input ip saddr @' .
                     self::SET_ALLOW . ' accept');
            self::sh('nft add rule inet ' . self::TABLE . ' input ip saddr @' .
                     self::SET_DENY . ' drop');

        } elseif ($b === 'firewalld') {
            // A reload replaces the running configuration with the saved one,
            // so an operator's rule added without --permanent would vanish
            // (Shakaal, 16 Dec 2026: `firewall-cmd --add-service=http` was
            // gone after install). Creating our ipset needs that one reload;
            // with unsaved rules present we stop and say so instead.
            if (($ro = self::firewalldRuntimeOnly()) !== []) {
                return ['success' => false, 'backend' => $b,
                        'error' => 'firewalld has rules that are not saved (' . implode('; ', array_slice($ro, 0, 3))
                                 . '). Setting up the ServerScrub ipset reloads firewalld and would drop them. Save them with '
                                 . '`firewall-cmd --runtime-to-permanent` (or remove them), then try again.'];
            }
            // Work through firewalld's own ipset so it survives its reloads.
            self::sh('firewall-cmd --permanent --new-ipset=' . self::SET_DENY .
                     ' --type=hash:ip 2>/dev/null');
            self::sh('firewall-cmd --permanent --add-rich-rule=' .
                     escapeshellarg('rule source ipset="' . self::SET_DENY . '" drop'));
            self::sh('firewall-cmd --reload');
            // A reload firewalld refuses leaves it "failed": on an AlmaLinux 8
            // server that meant first no firewall and then no network at all,
            // outgoing included, until a reboot from the console. So what we
            // added is taken out again at once and the step is a failure.
            if (trim(self::sh('firewall-cmd --state 2>&1')['out']) !== 'running') {
                self::sh('firewall-cmd --permanent --remove-rich-rule=' .
                         escapeshellarg('rule source ipset="' . self::SET_DENY . '" drop') . ' 2>/dev/null');
                self::sh('firewall-cmd --permanent --delete-ipset=' . self::SET_DENY . ' 2>/dev/null');
                self::sh('firewall-cmd --reload');
                $now = trim(self::sh('firewall-cmd --state 2>&1')['out']);
                return ['success' => false, 'backend' => $b,
                        'error' => 'firewalld refused the ServerScrub rule; it was removed again (firewalld: ' . $now . ').'];
            }

        } else { // iptables
            self::sh('iptables -N ' . self::CHAIN . ' 2>/dev/null');
            // -C tests for an existing jump; without it every call appends
            // another jump and INPUT grows without bound.
            if (self::sh('iptables -C INPUT -j ' . self::CHAIN . ' 2>/dev/null')['code'] !== 0) {
                self::sh('iptables -I INPUT 1 -j ' . self::CHAIN);
            }
        }

        Database::setSetting('fw_engine_initialised', '1');
        Database::setSetting('fw_engine_backend', $b);
        self::persist();
        return ['success' => true, 'backend' => $b,
                'message' => 'Built-in firewall active (' . $b . ').'];
    }

    public static function isInitialised(): bool
    {
        switch (self::detect()) {
            case 'nftables':
                return self::sh('nft list table inet ' . self::TABLE . ' >/dev/null 2>&1')['code'] === 0;
            case 'iptables':
                return self::sh('iptables -n -L ' . self::CHAIN . ' >/dev/null 2>&1')['code'] === 0;
            case 'firewalld':
                return strpos(self::sh('firewall-cmd --permanent --get-ipsets')['out'], self::SET_DENY) !== false;
            case 'csf':
                return true;
        }
        return false;
    }

    /** Probe memory (Shakaal 60): inbound new-connection attempts, kept 15 minutes. */
    const SET_PROBE   = 'sg_probe';
    const PROBE_TTL   = 900;
    const PROBE_MAX   = 65536;

    /**
     * Remember every inbound connection attempt for PROBE_TTL, by source and
     * port (Shakaal 60). A probe of a closed port is answered with a reset and
     * leaves no socket and no tracking entry, so sampling saw none of nmap
     * -sT, -sS or a connect scan of 4,000 ports. The kernel now writes each
     * new inbound SYN into a timed set in our own table (nftables) or an
     * ipset matched from our chain (iptables); the scheduler reads it every
     * 15 minutes. Only packets coming in are seen: our own connections out
     * never pass the input hook as a new SYN. Idempotent: checked before
     * adding.
     *
     * CSF and firewalld own their rules, and nothing here changes them or
     * their settings (Shakaal 63: a probe they drop never reaches connection
     * tracking, so under them nmap -sS counted 0). Their own drop log is read
     * instead: CSF with DROP_LOGGING="1" ("Firewall: *TCP_IN Blocked*"),
     * firewalld with LogDenied on. With logging off, scans are not seen, and
     * NetworkGuard says so in the panel.
     *
     * @return string 'set' (probes remembered), 'droplog' (the firewall's own
     *                drop log), 'off' (CSF/firewalld not logging drops),
     *                'conntrack' (sampled), or '' (none)
     */
    public static function ensureProbeLog(): string
    {
        switch (self::detect()) {
            case 'nftables':
                $t = 'inet ' . self::TABLE;
                if (self::sh('nft list chain ' . $t . ' input >/dev/null 2>&1')['code'] !== 0) { return ''; }
                if (self::sh('nft list set ' . $t . ' ' . self::SET_PROBE . ' >/dev/null 2>&1')['code'] !== 0) {
                    self::sh('nft add set ' . $t . ' ' . self::SET_PROBE . ' { type ipv4_addr . inet_service\; flags timeout\; timeout '
                             . self::PROBE_TTL . 's\; size ' . self::PROBE_MAX . '\; }');
                }
                if (strpos(self::sh('nft list chain ' . $t . ' input 2>/dev/null')['out'], '@' . self::SET_PROBE) === false) {
                    self::sh('nft add rule ' . $t . ' input tcp flags \& \(fin\|syn\|rst\|ack\) == syn ct state new update @'
                             . self::SET_PROBE . ' { ip saddr . tcp dport timeout ' . self::PROBE_TTL . 's }');
                }
                return strpos(self::sh('nft list chain ' . $t . ' input 2>/dev/null')['out'], '@' . self::SET_PROBE) !== false ? 'set' : '';
            case 'iptables':
                if (!self::has('ipset')) { return 'conntrack'; }
                self::sh('ipset create ' . self::SET_PROBE . ' hash:ip,port timeout ' . self::PROBE_TTL . ' maxelem ' . self::PROBE_MAX . ' -exist');
                $r = '-p tcp --syn -m conntrack --ctstate NEW -j SET --add-set ' . self::SET_PROBE . ' src,dst --exist';
                if (self::sh('iptables -C ' . self::CHAIN . ' ' . $r . ' 2>/dev/null')['code'] !== 0) {
                    self::sh('iptables -A ' . self::CHAIN . ' ' . $r);
                }
                return self::sh('iptables -C ' . self::CHAIN . ' ' . $r . ' 2>/dev/null')['code'] === 0 ? 'set' : 'conntrack';
            case 'csf':
            case 'firewalld':
                return self::dropLogging()['on'] ? 'droplog' : 'off';
        }
        return '';
    }

    /** DEVELOPMENT ONLY: where CSF's and firewalld's settings and the kernel ring buffer are read. */
    public static string $csfConf = '/etc/csf/csf.conf';
    public static string $firewalldConf = '/etc/firewalld/firewalld.conf';
    public static string $kmsg = '/dev/kmsg';
    public static string $uptime = '/proc/uptime';
    /**
     * DEVELOPMENT ONLY. Userspace (root) writing to /dev/kmsg is forced to the
     * user facility by the kernel; a real drop line is kernel facility 0. The
     * Docker tier's stand-in writer is userspace, so it alone sets this.
     */
    public static bool $kmsgAnyFacility = false;
    /** Ring-buffer records read per pass, at most. */
    const KMSG_MAX = 200000;
    /** Why the drop log could not be read on the last pass ('' read, or not tried). */
    public static string $dropLogProblem = '';

    /**
     * Does the firewall that owns the rules log what it drops? Read from its
     * own settings, never changed.
     * @return array{on:bool,by:string,setting:string}
     */
    public static function dropLogging(): array
    {
        $b = self::detect();
        if ($b === 'csf') {
            $c = (string) @file_get_contents(self::$csfConf, false, null, 0, 1048576);
            $v = preg_match('/^\s*DROP_LOGGING\s*=\s*"?\s*(\d)/m', $c, $m) ? $m[1] : '0';
            return ['on' => $v === '1', 'by' => 'csf', 'setting' => 'DROP_LOGGING = "' . $v . '"'];
        }
        if ($b === 'firewalld') {
            $c = (string) @file_get_contents(self::$firewalldConf, false, null, 0, 1048576);
            $v = preg_match('/^\s*LogDenied\s*=\s*(\w+)/m', $c, $m) ? strtolower($m[1]) : 'off';
            return ['on' => $v !== 'off', 'by' => 'firewalld', 'setting' => 'LogDenied=' . $v];
        }
        return ['on' => false, 'by' => $b, 'setting' => ''];
    }

    /**
     * Inbound TCP SYNs the firewall dropped and logged in the last PROBE_TTL
     * seconds: [source, local port, destination]. Null when no kernel log
     * could be read.
     *
     * ONLY FROM THE KERNEL (Shakaal 64). /var/log/messages took any line from
     * /dev/log, and `logger -t kernel 'Firewall: *TCP_IN Blocked* SRC=<victim>'`
     * from any account got the victim blocked. Read instead: the journal's
     * kernel transport (journalctl -k: _TRANSPORT=kernel, which only the kernel
     * and root's /dev/kmsg can produce), and the ring buffer itself (/dev/kmsg,
     * kernel facility only). Never a file syslog fills.
     * @return array<int,array{0:string,1:int,2:string}>|null
     */
    public static function dropLogProbes(?int $now = null): ?array
    {
        $now = $now ?? time();
        $since = $now - self::PROBE_TTL;
        self::$dropLogProblem = '';
        $out = []; $seen = []; $read = false;
        $add = function (string $msg, float $ts) use (&$out, &$seen, $since, $now): void {
            if ($ts < $since || $ts > $now + 300 || count($out) >= self::PROBE_MAX) { return; }
            $p = self::parseDropLine($msg);
            if ($p === null || isset($seen[$p[0] . '|' . $p[1]])) { return; }
            $seen[$p[0] . '|' . $p[1]] = true;
            $out[] = $p;
        };
        $es = LogTrust::journal([], '', $since, true);
        if ($es !== null) {
            $read = true;
            foreach ($es as $e) {
                if (($e['_TRANSPORT'] ?? '') !== 'kernel') { continue; }
                $add((string) ($e['MESSAGE'] ?? ''), ((int) ($e['__REALTIME_TIMESTAMP'] ?? 0)) / 1e6);
            }
        }
        $h = @fopen(self::$kmsg, 'rb');
        if ($h !== false) {
            $read = true;
            stream_set_blocking($h, false);
            $up = (float) explode(' ', (string) @file_get_contents(self::$uptime))[0];
            $fails = 0;
            for ($i = 0; $i < self::KMSG_MAX && $fails < 3; $i++) {
                $rec = @fread($h, 8192);        // /dev/kmsg: one record per read
                if ($rec === false || $rec === '') { $fails++; if (feof($h) || $rec === '') { break; } continue; }
                foreach (explode("\n", $rec) as $r) {
                    // PRI,SEQ,MICROSECONDS-SINCE-BOOT,FLAGS[,...];MESSAGE  (continuation lines start with a space)
                    if (!preg_match('/^(\d+),\d+,(\d+),[^;]*;(.*)$/', $r, $m)) { continue; }
                    if (((int) $m[1] >> 3) !== 0 && !self::$kmsgAnyFacility) { continue; }   // not the kernel
                    $add($m[3], $now - ($up - ((int) $m[2]) / 1e6));
                }
            }
            fclose($h);
        }
        if (!$read) { self::$dropLogProblem = 'no journal and /dev/kmsg cannot be read'; return null; }
        return $out;
    }

    /** One kernel message from CSF's or firewalld's drop logging: [source, port, destination], or null. */
    public static function parseDropLine(string $msg): ?array
    {
        $re = '/^(?:\[[\d.\s]+\]\s*)?(?:Firewall: \*TCP6?_?IN Blocked\*|(?:filter_IN_[\w-]+_(?:REJECT|DROP|DENY)|FINAL_REJECT):)'
            . ' ?IN=\S+ OUT=\S* .*?\bSRC=(\d{1,3}(?:\.\d{1,3}){3}) DST=(\d{1,3}(?:\.\d{1,3}){3}) .*?\bPROTO=TCP SPT=\d+ DPT=(\d{1,5})\b(.*)$/';
        if (strpos($msg, 'DPT=') === false || !preg_match($re, $msg, $m) || !preg_match('/\bSYN\b/', $m[4])) { return null; }
        return [$m[1], (int) $m[3], $m[2]];
    }

    /**
     * What the probe set holds: [source address, local port] pairs, bounded.
     * @return array<int,array{0:string,1:int}>
     */
    public static function probeEntries(): array
    {
        $b = self::detect();
        if ($b === 'nftables') {
            $txt = self::sh('nft list set inet ' . self::TABLE . ' ' . self::SET_PROBE . ' 2>/dev/null')['out'];
            $re  = '/(\d{1,3}(?:\.\d{1,3}){3}) \. (\d{1,5})\b/';
        } elseif ($b === 'iptables' && self::has('ipset')) {
            $txt = self::sh('ipset list ' . self::SET_PROBE . ' 2>/dev/null')['out'];
            $re  = '/^(\d{1,3}(?:\.\d{1,3}){3}),tcp:(\d{1,5})\b/m';
        } elseif (($b === 'csf' || $b === 'firewalld') && self::dropLogging()['on']) {
            return self::dropLogProbes() ?? [];
        } else {
            return [];
        }
        preg_match_all($re, $txt, $m, PREG_SET_ORDER);
        $out = [];
        foreach (array_slice($m, 0, self::PROBE_MAX) as $x) { $out[] = [$x[1], (int) $x[2]]; }
        return $out;
    }

    // ── Rules ────────────────────────────────────────────────────────────────

    public static function block(string $ip): array
    {
        if (!self::validIp($ip)) { return ['success' => false, 'error' => 'Invalid IP']; }
        switch (self::detect()) {
            case 'csf':
                $r = self::sh(escapeshellarg((string) self::csfPath()) . ' -d ' . escapeshellarg($ip) . ' "ServerScrub"'); break;
            case 'nftables':
                $r = self::sh('nft add element inet ' . self::TABLE . ' ' .
                              self::SET_DENY . ' { ' . escapeshellarg($ip) . ' }'); break;
            case 'firewalld':
                // A range is a rule of its own: our ipset is hash:ip and takes
                // no ranges, and a second ipset would need a reload (SERV-183).
                if (self::isRange($ip)) {
                    $r = self::sh('firewall-cmd --add-rich-rule=' . escapeshellarg(self::rangeRule($ip)) . ' 2>&1');
                    if ($r['code'] === 0) {
                        $r = self::sh('firewall-cmd --permanent --add-rich-rule=' . escapeshellarg(self::rangeRule($ip)) . ' 2>&1');
                        // Not half done: the caller is told "failed" and keeps no
                        // record, so nothing would ever release the running rule.
                        if ($r['code'] !== 0) { self::sh('firewall-cmd --remove-rich-rule=' . escapeshellarg(self::rangeRule($ip)) . ' 2>&1'); }
                    }
                    break;
                }
                // No ipset yet: set it up first. While the operator has unsaved
                // rules that is refused (it needs a reload), and the block says
                // why instead of firewalld's bare "INVALID_IPSET: sg_deny".
                if (!self::isInitialised()) {
                    $in = self::initialise();
                    if (empty($in['success'])) {
                        return ['success' => false, 'error' => 'Not blocked: ' . ($in['error'] ?? 'the ServerScrub ipset could not be set up in firewalld')];
                    }
                }
                // Saved and running, each changed directly: no reload, which
                // would drop the operator's unsaved rules.
                $r = self::sh('firewall-cmd --permanent --ipset=' . self::SET_DENY .
                              ' --add-entry=' . escapeshellarg($ip));
                self::sh('firewall-cmd --ipset=' . self::SET_DENY . ' --add-entry=' . escapeshellarg($ip));
                break;
            case 'iptables':
                if (self::sh('iptables -C ' . self::CHAIN . ' -s ' . escapeshellarg($ip) .
                             ' -j DROP 2>/dev/null')['code'] === 0) {
                    return ['success' => true, 'already' => true];
                }
                $r = self::sh('iptables -I ' . self::CHAIN . ' 1 -s ' .
                              escapeshellarg($ip) . ' -j DROP'); break;
            default:
                return ['success' => false, 'error' => 'No firewall backend available'];
        }
        self::persist();
        // On failure the tool's own words are the error. Returning only
        // `output` meant every caller that looked for `error` found nothing
        // and reported a generic "the firewall refused the block", which is
        // exactly as useful as saying nothing.
        $ok = $r['code'] === 0;
        return $ok
            ? ['success' => true, 'output' => $r['out']]
            : ['success' => false, 'output' => $r['out'],
               'error'   => trim($r['out']) !== ''
                   ? trim($r['out'])
                   : self::detect() . ' rejected the block (exit ' . $r['code'] . ')'];
    }

    public static function unblock(string $ip): array
    {
        if (!self::validIp($ip)) { return ['success' => false, 'error' => 'Invalid IP']; }
        switch (self::detect()) {
            case 'csf':
                $r = self::sh(escapeshellarg((string) self::csfPath()) . ' -dr ' . escapeshellarg($ip)); break;
            case 'nftables':
                $r = self::sh('nft delete element inet ' . self::TABLE . ' ' .
                              self::SET_DENY . ' { ' . escapeshellarg($ip) . ' }'); break;
            case 'firewalld':
                if (self::isRange($ip)) {
                    // Either one left behind is still a block: the saved rule comes back at the next reload.
                    $saved = self::sh('firewall-cmd --permanent --remove-rich-rule=' . escapeshellarg(self::rangeRule($ip)) . ' 2>&1');
                    $r = self::sh('firewall-cmd --remove-rich-rule=' . escapeshellarg(self::rangeRule($ip)) . ' 2>&1');
                    if ($saved['code'] !== 0) { $r = $saved; }
                    break;
                }
                $r = self::sh('firewall-cmd --permanent --ipset=' . self::SET_DENY .
                              ' --remove-entry=' . escapeshellarg($ip));
                self::sh('firewall-cmd --ipset=' . self::SET_DENY . ' --remove-entry=' . escapeshellarg($ip));
                break;
            case 'iptables':
                $r = self::sh('iptables -D ' . self::CHAIN . ' -s ' .
                              escapeshellarg($ip) . ' -j DROP'); break;
            default:
                return ['success' => false, 'error' => 'No firewall backend available'];
        }
        self::persist();
        return ['success' => $r['code'] === 0, 'output' => $r['out']];
    }

    public static function allow(string $ip): array
    {
        if (!self::validIp($ip)) { return ['success' => false, 'error' => 'Invalid IP']; }
        switch (self::detect()) {
            case 'csf':
                $r = self::sh(escapeshellarg((string) self::csfPath()) . ' -a ' . escapeshellarg($ip) . ' "ServerScrub"'); break;
            case 'nftables':
                $r = self::sh('nft add element inet ' . self::TABLE . ' ' .
                              self::SET_ALLOW . ' { ' . escapeshellarg($ip) . ' }'); break;
            case 'iptables':
                // Insert at position 1 so the accept precedes any drop below it.
                $r = self::sh('iptables -I ' . self::CHAIN . ' 1 -s ' .
                              escapeshellarg($ip) . ' -j ACCEPT'); break;
            case 'firewalld':
                $r = self::sh('firewall-cmd --permanent --add-rich-rule=' .
                      escapeshellarg('rule family=ipv4 source address="' . $ip . '" accept'));
                self::sh('firewall-cmd --add-rich-rule=' . escapeshellarg('rule family=ipv4 source address="' . $ip . '" accept'));
                break;
            default:
                return ['success' => false, 'error' => 'No firewall backend available'];
        }
        self::persist();
        return ['success' => $r['code'] === 0, 'output' => $r['out']];
    }

    public static function listBlocked(): array
    {
        switch (self::detect()) {
            case 'nftables':
                $o = self::sh('nft -j list set inet ' . self::TABLE . ' ' . self::SET_DENY)['out'];
                $j = json_decode($o, true);
                $out = [];
                foreach (($j['nftables'] ?? []) as $n) {
                    foreach (($n['set']['elem'] ?? []) as $e) {
                        // A range keeps its length: "x.x.x.0/24", not one address.
                        $out[] = !is_array($e) ? (string) $e
                               : (isset($e['prefix']['addr']) ? $e['prefix']['addr'] . '/' . (int) ($e['prefix']['len'] ?? 32) : '');
                    }
                }
                return array_values(array_filter($out));
            case 'iptables':
                $o = self::sh('iptables -S ' . self::CHAIN)['out'];
                preg_match_all('/-s (\S+?)(?:\/32)? -j DROP/', $o, $m);
                return $m[1] ?? [];
            case 'firewalld':
                $o = self::sh('firewall-cmd --permanent --ipset=' . self::SET_DENY . ' --get-entries')['out'];
                $ips = array_values(array_filter(array_map('trim', explode("\n", $o))));
                return array_merge($ips, self::firewalldRanges());
            case 'csf':
                $o = @file_get_contents(self::$csfDeny) ?: '';
                // IPv6 too: brute force reads this back to confirm a block, and
                // an IPv4-only pattern would call every IPv6 block a failure.
                // A range keeps its /prefix (SERV-183), so a range block reads back.
                preg_match_all('#^([0-9a-fA-F]{0,4}[:.][0-9a-fA-F:.]*(?:/\d{1,3})?)#m', $o, $m);
                return $m[1] ?? [];
        }
        return [];
    }

    private static function isRange(string $ip): bool
    {
        return strpos($ip, '/') !== false && substr($ip, -3) !== '/32';
    }

    /** firewalld's rule for one blocked range. */
    private static function rangeRule(string $cidr): string
    {
        return 'rule family="ipv4" source address="' . $cidr . '" drop';
    }

    /** Ranges dropped by a rule in firewalld's RUNNING configuration. @return string[] */
    private static function firewalldRanges(): array
    {
        $o = self::sh('firewall-cmd --list-rich-rules')['out'];
        preg_match_all('#^rule family="ipv4" source address="([0-9.]+/\d{1,2})" drop$#m', $o, $m);
        return $m[1];
    }

    private static function countRules(): int { return count(self::listBlocked()); }

    // ── Persistence ──────────────────────────────────────────────────────────

    /**
     * Save the live ruleset so a reboot does not silently drop every block.
     *
     * firewalld and CSF persist natively (--permanent / csf.deny), so they are
     * skipped. nftables and iptables do NOT: their rules are kernel state only,
     * and without this the database keeps reporting addresses as blocked while
     * the kernel has long since forgotten them.
     */
    public static function persist(): bool
    {
        @mkdir(self::STATE_DIR, 0750, true);
        switch (self::detect()) {
            case 'nftables':
                $r = self::sh('nft list table inet ' . self::TABLE .
                              ' > ' . self::STATE_DIR . '/nftables.rules 2>/dev/null');
                return $r['code'] === 0;
            case 'iptables':
                $r = self::sh('iptables-save > ' . self::STATE_DIR . '/iptables.rules 2>/dev/null');
                return $r['code'] === 0;
        }
        return true;   // csf / firewalld handle their own persistence
    }

    /** Re-apply saved rules. Invoked by the boot unit. */
    public static function restore(): array
    {
        // At boot this runs before the network, so before firewalld: detect()
        // would see no active firewalld and build an nftables table beside it.
        // firewalld keeps our ipset in its permanent config and restores it.
        if (!self::serviceActive('firewalld') && self::csfPath() === null
            && trim(self::sh('systemctl is-enabled firewalld 2>/dev/null')['out']) === 'enabled') {
            return ['success' => true, 'backend' => 'firewalld', 'message' => 'firewalld restores its own ipset'];
        }
        $b = self::detect();
        if ($b === 'nftables') {
            $f = self::STATE_DIR . '/nftables.rules';
            if (!is_readable($f)) { return self::initialise(); }
            self::sh('nft delete table inet ' . self::TABLE . ' 2>/dev/null');
            $r = self::sh('nft -f ' . escapeshellarg($f));
            return ['success' => $r['code'] === 0, 'backend' => $b];
        }
        if ($b === 'iptables') {
            $f = self::STATE_DIR . '/iptables.rules';
            if (!is_readable($f)) { return self::initialise(); }
            $r = self::sh('iptables-restore < ' . escapeshellarg($f));
            return ['success' => $r['code'] === 0, 'backend' => $b];
        }
        return ['success' => true, 'backend' => $b, 'message' => 'Backend persists natively'];
    }

    public static function isPersistent(): bool
    {
        switch (self::detect()) {
            case 'csf': case 'firewalld': return true;
            case 'nftables': return is_readable(self::STATE_DIR . '/nftables.rules');
            case 'iptables': return is_readable(self::STATE_DIR . '/iptables.rules');
        }
        return false;
    }

    /** Remove everything we created. Used by the uninstaller. */
    public static function teardown(): void
    {
        switch (self::detect()) {
            case 'nftables':
                self::sh('nft delete table inet ' . self::TABLE . ' 2>/dev/null'); break;
            case 'iptables':
                self::sh('iptables -D INPUT -j ' . self::CHAIN . ' 2>/dev/null');
                self::sh('iptables -F ' . self::CHAIN . ' 2>/dev/null');
                self::sh('iptables -X ' . self::CHAIN . ' 2>/dev/null');
                self::sh('ipset destroy ' . self::SET_PROBE . ' 2>/dev/null');   // the probe log (Shakaal 60)
                break;
            case 'firewalld':
                // Our range rules, by our own records: a rule the operator
                // wrote looks the same and stays.
                try {
                    foreach (Database::fetchAll("SELECT ip_address FROM blocked_ips WHERE ip_address LIKE '%/%'") as $b) {
                        if (self::validIp((string) $b['ip_address'])) { self::unblock((string) $b['ip_address']); }
                    }
                } catch (Throwable $e) { /* no database left to ask */ }
                // The rule first. Deleting only the ipset left
                // `rule source ipset="sg_deny" drop` behind, and firewalld
                // refuses a configuration naming a missing ipset: --reload
                // failed with INVALID_IPSET and firewalld ran with an empty
                // table, i.e. no firewall, at every boot after. Removing the
                // rule is also what repairs a server uninstalled that way.
                self::sh('firewall-cmd --permanent --remove-rich-rule=' .
                         escapeshellarg('rule source ipset="' . self::SET_DENY . '" drop') . ' 2>/dev/null');
                self::sh('firewall-cmd --remove-rich-rule=' .
                         escapeshellarg('rule source ipset="' . self::SET_DENY . '" drop') . ' 2>/dev/null');
                self::sh('firewall-cmd --permanent --delete-ipset=' . self::SET_DENY . ' 2>/dev/null');
                // The rule is gone from both; the empty ipset may stay in the
                // running set until firewalld's next reload rather than drop
                // the operator's unsaved rules now.
                if (self::firewalldRuntimeOnly() === []) { self::sh('firewall-cmd --reload'); }
                break;
        }
        @unlink(self::STATE_DIR . '/nftables.rules');
        @unlink(self::STATE_DIR . '/iptables.rules');
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /**
     * firewalld rules that are running but not saved, which a reload would
     * drop: services, ports, sources, protocols, forwards and rich rules per
     * zone, and direct rules. Interfaces are left out: NetworkManager assigns
     * them at runtime on every server. [] when they agree (or cannot be read).
     * @return string[]
     */
    public static function firewalldRuntimeOnly(): array
    {
        $pick = function (string $out): array {
            $o = []; $zone = '';
            foreach (preg_split('/\R/', $out) ?: [] as $l) {
                if (preg_match('/^(\S+)(?:\s+\(.*\))?\s*$/', $l, $m)) { $zone = $m[1]; continue; }
                if (preg_match('/^\s+(services|ports|sources|protocols|forward-ports|source-ports|masquerade):\s*(.*)$/', $l, $m)) {
                    foreach (preg_split('/\s+/', trim($m[2])) ?: [] as $v) { if ($v !== '') { $o[] = "$zone $m[1] $v"; } }
                } elseif (preg_match('/^\s+(rule\s.+)$/', $l, $m)) {
                    $o[] = "$zone " . trim($m[1]);
                }
            }
            return $o;
        };
        $run = self::sh('firewall-cmd --list-all-zones 2>/dev/null');
        $per = self::sh('firewall-cmd --permanent --list-all-zones 2>/dev/null');
        if ($run['code'] !== 0 || $per['code'] !== 0) { return []; }
        $diff = array_values(array_diff($pick($run['out']), $pick($per['out'])));
        $dr = self::sh('firewall-cmd --direct --get-all-rules 2>/dev/null');
        $dp = self::sh('firewall-cmd --permanent --direct --get-all-rules 2>/dev/null');
        if ($dr['code'] === 0 && $dp['code'] === 0) {
            foreach (array_diff(array_filter(array_map('trim', preg_split('/\R/', $dr['out']) ?: [])),
                                array_filter(array_map('trim', preg_split('/\R/', $dp['out']) ?: []))) as $l) { $diff[] = "direct $l"; }
        }
        return $diff;
    }

    private static function validIp(string $ip): bool
    {
        // CIDR is accepted: blocking a whole offending range is a normal action.
        if (strpos($ip, '/') !== false) {
            [$addr, $bits] = explode('/', $ip, 2);
            return filter_var($addr, FILTER_VALIDATE_IP) !== false
                && ctype_digit($bits) && (int)$bits >= 8 && (int)$bits <= 32;
        }
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }

    private static function has(string $bin): bool
    {
        // On disk first. `command -v` is kept only as a fallback for a tool
        // installed somewhere unusual, because it answers about the CALLER's
        // PATH -- which is how a server running CSF reported no firewall at
        // all when the panel asked, while the CLI on the same box was fine.
        if (self::binPath($bin) !== null) { return true; }
        $r = self::sh('command -v ' . escapeshellarg($bin));
        return $r['code'] === 0 && trim($r['out']) !== '';
    }

    private static function serviceActive(string $svc): bool
    {
        return trim(self::sh('systemctl is-active ' . escapeshellarg($svc) . ' 2>/dev/null')['out']) === 'active';
    }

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

    /**
     * Forget the detected backend.
     *
     * Detection is cached for the life of the request, which is right in
     * production and wrong in a test that needs to exercise more than one
     * backend. Without this the first detect() in the suite pinned every
     * later assertion to the same answer.
     */
    public static function resetBackend(): void
    {
        self::$backend = null;
    }

    /** @param (callable(string):array{out:string,code:int})|null $runner */
    public static function setRunner(?callable $runner): void
    {
        self::$runner = $runner;
    }

    /**
     * Where firewall tools actually live.
     *
     * Every one of them is in an sbin directory, and a CGI does not get an
     * interactive login shell's PATH. Under cPanel this process typically runs
     * with PATH=/usr/local/bin:/bin:/usr/bin -- no /usr/sbin -- so
     * `command -v csf` found nothing on a server with CSF plainly installed,
     * detection fell through to "none", and every block was refused with
     * "No firewall backend available".
     *
     * Exported for the duration of each command rather than relied upon.
     */
    private const SBIN_PATH =
        '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

    private static function sh(string $cmd): array
    {
        if (self::$runner !== null) {
            return (self::$runner)($cmd);
        }
        $out = [];
        $code = 0;
        // PATH first, so both detection and the commands themselves can find
        // tools in sbin. Without it this class was blind on exactly the
        // servers it is meant to run on.
        @exec('PATH=' . self::SBIN_PATH . ' ' . $cmd . ' 2>&1', $out, $code);
        return ['out' => implode("\n", $out), 'code' => $code];
    }

    /**
     * Absolute path of a tool, or null.
     *
     * Checked on disk rather than through the shell: `command -v` depends on
     * the PATH of whatever invoked us, and that varies between the panel CGI,
     * the CLI and cron. The firewall backend must not be decided by which of
     * those happened to run.
     */
    /** The csf binary, wherever this install put it. */
    public static function csfPath(): ?string
    {
        foreach (['/usr/sbin/csf', '/usr/local/sbin/csf', '/usr/bin/csf',
                  '/usr/local/csf/bin/csf.pl'] as $p) {
            if (@is_file($p) && @is_executable($p)) { return $p; }
        }
        return self::binPath('csf');
    }

    public static function binPath(string $bin): ?string
    {
        foreach (explode(':', self::SBIN_PATH) as $dir) {
            $p = $dir . '/' . $bin;
            if (@is_file($p) && @is_executable($p)) { return $p; }
        }
        return null;
    }
}
