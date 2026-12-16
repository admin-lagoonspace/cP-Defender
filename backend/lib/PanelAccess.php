<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Updater.php';
require_once __DIR__ . '/PanelAccessGate.php';

/**
 * Who can reach the standalone panel.
 *
 * It listens on 127.0.0.1 and is reached through an SSH tunnel. Opening it to
 * one address of the owner's choice is HTTPS only, for at most a week
 * (`serverscrub panel open`, daemon/panel_setup.py); never plain HTTP.
 * An installation from before this listened on every address: at the update it
 * moves, but only when SSH is there to take its place, and from a job of its
 * own after the update and the switch to the two panel processes have
 * finished, so that restarting the panel kills nothing. If the panel does not
 * answer after the move, the old setting comes back. cPanel mode does not use
 * any of this.
 *
 * What the web process binds and admits is daemon/panel_setup.py's web.json;
 * panel.json here is where the move stands.
 */
class PanelAccess
{
    const PORT       = 31150;
    const MOVED_DAYS = 30;
    const UNIT       = '/etc/systemd/system/serverscrub-web.service';
    const MOVED_UNIT = '/etc/systemd/system/serverscrub-moved.service';

    /** @var string|null test seam for the directory of panel.json and panel.env */
    public static $dir = null;
    /** @var (callable(string):array{0:int,1:string})|null test seam for commands */
    public static $run = null;
    /** @var string|null test seam for the web process's settings */
    public static $webConfig = null;
    /** @var (callable():int)|null */
    public static $clock = null;

    private static function now(): int { return self::$clock ? (int) (self::$clock)() : time(); }
    private static function dir(): string { return self::$dir ?? SG_ROOT . '/config'; }
    public static function stateFile(): string { return self::dir() . '/panel.json'; }
    public static function envFile(): string { return self::dir() . '/panel.env'; }
    public static function webConfig(): array
    {
        $c = json_decode((string) @file_get_contents(self::$webConfig ?? '/etc/serverscrub/panel/web.json'), true);
        return is_array($c) ? $c : [];
    }
    /** The one command that changes the web process's reach; nothing in it comes from a request. */
    private static function setup(string $sub): array
    {
        return self::run('/usr/bin/python3 -I -S -B ' . escapeshellarg(SG_ROOT . '/backend/daemon/panel_setup.py') . ' ' . escapeshellarg($sub));
    }

    /** @return array{0:int,1:string} exit code and output */
    private static function run(string $cmd): array
    {
        if (self::$run) { return (self::$run)($cmd); }
        exec($cmd . ' 2>&1', $out, $rc);
        return [$rc, implode("\n", $out)];
    }

    /** What panel.json says; [] when there is none (an installation from before). */
    public static function state(): array
    {
        $s = json_decode((string) @file_get_contents(self::stateFile()), true);
        return is_array($s) ? $s : [];
    }

    private static function save(array $s): void
    {
        @mkdir(self::dir(), 0755, true);
        $tmp = self::stateFile() . '.' . getmypid();
        file_put_contents($tmp, json_encode($s, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
        chmod($tmp, 0644);
        rename($tmp, self::stateFile());
    }

    /** panel.env, read by the page at the old address. True when it changed. */
    private static function writeEnv(array $s): bool
    {
        $want = 'SG_MOVED_UNTIL=' . (int) ($s['moved_until'] ?? 0) . "\n";
        if ((string) @file_get_contents(self::envFile()) === $want) { return false; }
        @mkdir(self::dir(), 0755, true);
        file_put_contents(self::envFile(), $want);
        return true;
    }

    /** May this request reach the panel? '' = yes. The router asks PanelAccessGate itself. */
    public static function refusal(string $remote, string $host): string
    {
        return PanelAccessGate::refusal(self::stateFile(), $remote, $host, self::now());
    }

    // ── SSH ─────────────────────────────────────────────────────────────────

    /** '' when SSH runs and allows forwarding; otherwise why not, or that it could not be told. */
    public static function sshProblem(): string
    {
        [$rc, $out] = self::run('sshd -T');
        if ($rc !== 0 || stripos($out, 'port ') === false) {
            return 'it could not be confirmed that SSH can carry a tunnel (sshd -T gave no answer)';
        }
        if (preg_match('/^allowtcpforwarding\s+(\S+)/mi', $out, $m) && !in_array(strtolower($m[1]), ['yes', 'all', 'local'], true)) {
            return 'SSH does not allow tunnels here (AllowTcpForwarding ' . $m[1] . ')';
        }
        if (preg_match('/^disableforwarding\s+yes/mi', $out)) { return 'SSH does not allow tunnels here (DisableForwarding yes)'; }
        $active = false;
        foreach (['sshd', 'ssh'] as $u) { if (self::run('systemctl is-active --quiet ' . $u)[0] === 0) { $active = true; } }
        return $active ? '' : 'the SSH service is not running';
    }

    // ── The steps ───────────────────────────────────────────────────────────

    /** A new installation: on 127.0.0.1 from the start. */
    public static function fresh(): void
    {
        if (is_file(self::stateFile())) { return; }
        $s = self::state();
        $s['listen'] = 'local';
        self::save($s);
        self::writeEnv($s);
    }

    /**
     * At an update (install.sh --register-only). Changes nothing that is
     * running: it writes what the panel should be, and leaves the restart to
     * a job of its own. Returns what it decided, for the terminal.
     */
    public static function atUpdate(): string
    {
        $s = self::state();
        if (($s['listen'] ?? '') === 'local') {
            self::writeEnv($s);
            return 'same';
        }
        $why = self::run('test -d /run/systemd/system')[0] === 0 ? self::sshProblem()
             : 'this server has no systemd, which restarts the panel safely';
        if ($why !== '') {
            $s['move_blocked'] = $why;
            $s['move_checked'] = self::now();
            self::save($s);
            self::writeEnv($s);
            Database::setSetting('panel_move_blocked', $why);
            Logger::warn('The panel still answers on every address: ' . $why . '. Checked again at the next update.');
            return 'blocked';
        }
        self::writeEnv($s);
        return 'move';
    }

    /** Wait for an update in progress, then for the switch to the two panel processes; at most $secs. */
    private static function afterUpdate(int $secs): void
    {
        for ($t = 0; $t < $secs && Updater::state()['running']; $t += 5) { sleep(5); }
        for ($t = 0; $t < $secs && trim(self::run("systemctl list-units --no-legend --state=active,activating 'serverscrub-panel-switch-*'")[1]) !== ''; $t += 5) { sleep(5); }
    }

    /** `serverscrub panel move`: to 127.0.0.1, for an installation from before. */
    public static function move(int $waitForUpdate = 1200): string
    {
        self::afterUpdate($waitForUpdate);
        $old = self::state();
        if (($old['listen'] ?? '') === 'local') { return 'already'; }
        $why = self::sshProblem();
        // The move narrows the new web process; the old root one stays as it was.
        if ($why === '' && self::run('grep -q panel_web.py ' . escapeshellarg(self::UNIT))[0] !== 0) {
            $why = 'the panel did not switch to its new service (see logs/panel-switch.json)';
        }
        if ($why !== '') {
            self::save($old + ['move_blocked' => $why]);
            Database::setSetting('panel_move_blocked', $why);
            return 'blocked: ' . $why;
        }
        $restore = ['state' => is_file(self::stateFile()) ? $old : null, 'env' => (string) @file_get_contents(self::envFile())];
        $s = $old;
        unset($s['move_blocked'], $s['move_checked']);
        $s['listen'] = 'local';
        $s['moved_at'] = self::now();
        $s['moved_until'] = self::now() + self::MOVED_DAYS * 86400;
        self::save($s);
        self::writeEnv($s);
        // panel_setup.py close: restart, answer within 10 s, else its old settings back.
        if (self::setup('close')[0] !== 0) {
            if ($restore['state'] === null) { @unlink(self::stateFile()); } else { self::save($restore['state']); }
            file_put_contents(self::envFile(), $restore['env']);
            Database::setSetting('panel_move_blocked', 'the panel did not answer on 127.0.0.1, so the old setting was put back');
            Logger::warn('Panel move undone: it did not answer on 127.0.0.1 within 10 seconds.');
            return 'undone';
        }
        Database::setSetting('panel_move_blocked', '');
        // The old password travelled unencrypted: a new one, and new sessions.
        Database::setSetting('local_admin_must_change', '1');
        @unlink(SG_ROOT . '/database/session.key');
        self::run('systemctl enable --now serverscrub-moved');
        Logger::info('The panel now listens on 127.0.0.1 only; the old address shows where it went for ' . self::MOVED_DAYS . ' days.');
        return 'moved';
    }

    /**
     * Before `serverscrub panel open`: the page at the old address holds the
     * panel's port on this server's other addresses, so it ends now.
     */
    public static function beforeOpen(): void
    {
        $s = self::state();
        if (!empty($s['moved_until'])) {
            unset($s['moved_until']);
            self::save($s);
            self::writeEnv($s);
        }
        self::run('systemctl disable --now serverscrub-moved');
    }

    /** Each scheduler run: the page at the old address ends on time. */
    public static function housekeeping(): array
    {
        if (!is_file(self::stateFile())) { return []; }   // cPanel mode has none
        $s = self::state();
        $did = [];
        // HTTPS to one address ends on time. The web process already refuses
        // it after open_until; this puts the listener back on 127.0.0.1.
        $w = self::webConfig();
        if (!empty($w['open_until']) && (int) $w['open_until'] <= self::now()) {
            $did[] = self::setup('close')[0] === 0 ? 'opening ended' : 'opening ended; the listener could not be restarted';
        }
        if (!empty($s['moved_until']) && (int) $s['moved_until'] <= self::now()) {
            self::run('systemctl disable --now serverscrub-moved');
            // The port rule the installer once added for every address, if it did.
            if (strpos((string) @file_get_contents(SG_ROOT . '/install-manifest.env'), 'FIREWALL_TOOL=') !== false) {
                self::run('firewall-cmd --permanent --remove-port=' . self::PORT . '/tcp');
            self::run('firewall-cmd --reload');
            self::run('ufw delete allow ' . self::PORT . '/tcp');
            self::run('iptables -D INPUT -p tcp --dport ' . self::PORT . ' -j ACCEPT');
            }
            unset($s['moved_until']);
            self::save($s);
            $did[] = 'moved page ended';
        }
        return $did;
    }

    /** Who can reach the panel, in a sentence: from web.json once the panel has switched. */
    public static function reach(): string
    {
        $w = self::webConfig();
        if ($w === []) {
            return (self::state()['listen'] ?? '') === 'local'
                ? 'The panel answers on this server only (127.0.0.1:' . self::PORT . ').'
                : 'The panel answers on every address of this server, on port ' . self::PORT . '.';
        }
        $from = array_values(array_filter((array) ($w['allow_from'] ?? []), 'is_string'));
        $port = (int) ($w['port'] ?? self::PORT);
        if (array_intersect($from, ['0.0.0.0/0', '::/0'])) {
            return 'The panel answers on every address of this server, on port ' . $port . '.';
        }
        if ($from !== [] && !empty($w['tls']) && (int) ($w['open_until'] ?? 0) > self::now()) {
            return 'The panel answers on this server and, over HTTPS on port ' . $port . ', to '
                 . implode(', ', $from) . ' until ' . gmdate('Y-m-d H:i', (int) $w['open_until']) . ' UTC.';
        }
        return 'The panel answers on this server only (127.0.0.1:' . $port . ').';
    }

    /** `serverscrub panel`: who can reach it, and how. */
    public static function describe(): string
    {
        $s = self::state();
        $t = 'ssh -N -L ' . self::PORT . ':127.0.0.1:' . self::PORT . ' root@THIS-SERVER';
        $lines = [self::reach()];
        if (($s['listen'] ?? '') !== 'local' && !empty($s['move_blocked'])) {
            $lines[] = 'It was not moved to 127.0.0.1: ' . $s['move_blocked'] . '.';
        }
        $lines[] = '';
        $lines[] = 'From your computer:';
        $lines[] = '  ' . $t;
        // While HTTPS is open the same listener speaks only HTTPS, the tunnel too.
        $scheme = strpos($lines[0], 'over HTTPS') !== false ? 'https' : 'http';
        $lines[] = '  then open ' . $scheme . '://localhost:' . self::PORT . '/';
        return implode(PHP_EOL, $lines);
    }
}
