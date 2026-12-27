<?php
/**
 * nginx's access logs owned by root, so the flood guard and the WP login
 * guard can believe them (SERV-218).
 *
 * Rocky 8 ships /var/log/nginx as nginx:root 0770 and logrotate "create 0664
 * nginx root"; Debian and Ubuntu "create 0640 www-data adm". Either way the
 * web server user -- the user every site's PHP runs as -- can write the log,
 * so any site could write lines into it and have visitors blocked. LogTrust
 * refuses such a log, and those servers read no nginx log at all.
 *
 * nginx's master process runs as root and opens the logs itself, so the files
 * can be root's. But a reopen (USR1, what the distributions' logrotate sends)
 * chowns every log back to the worker user: tested on Debian 12, a root:adm
 * file was www-data's after one USR1. A reload (HUP) opens the new files
 * without that. So:
 *   - the access logs and their folder are made root's, 0640 for the files;
 *   - logrotate's "create" makes them root's, with the group the distribution
 *     uses, and its postrotate reloads nginx (HUP) when the config is valid,
 *     and reopens (USR1) as before when it is not -- logging never stops; the
 *     panel then says the log is not believed;
 *   - the originals are kept and put back on uninstall.
 * Off cPanel only: cPanel's ea-nginx logs per domain, root's already.
 */

declare(strict_types=1);

require_once __DIR__ . '/SiteLogs.php';
require_once __DIR__ . '/LogTrust.php';
require_once __DIR__ . '/Logger.php';

class NginxLogOwner
{
    public const MARK = '# ServerScrub (SERV-218): root-owned access logs; reload, not reopen';
    /** Tests only: a root prefix and the state file. */
    public static string $root = '';
    public static ?string $stateFile = null;

    private static function p(string $abs): string { return self::$root . $abs; }

    private static function state(): string
    {
        return self::$stateFile ?? dirname(defined('SG_DB') ? SG_DB : '/usr/local/serverscrub/database/x') . '/nginx-logs-orig.json';
    }

    /** Does this server need it: nginx's own log folder, and none of cPanel's? */
    public static function applies(): bool
    {
        return @is_dir(self::p('/var/log/nginx')) && SiteLogs::dirs() === [];
    }

    /** The current access logs, and one level of per-site folders. @return string[] */
    public static function files(): array
    {
        $out = [];
        foreach ([self::p('/var/log/nginx/*access*log'), self::p('/var/log/nginx/*/*access*log')] as $g) {
            foreach (glob($g) ?: [] as $f) {
                if (strpos($f, '/nginx/domains/') === false && @is_file($f) && !@is_link($f)) { $out[] = $f; }
            }
        }
        return array_slice($out, 0, SiteLogs::LINUX_MAX);
    }

    /**
     * logrotate's nginx file, rewritten: "create" root's with the same group,
     * and the reopen replaced by a reload. null when there is nothing to change.
     */
    public static function rewrite(string $conf): ?string
    {
        if (strpos($conf, self::MARK) !== false) { return null; }
        $n = 0;
        $out = preg_replace_callback('/^([ \t]*)create\s+(\d+)\s+(\S+)\s+(\S+)\s*$/m', function ($m) {
            return $m[1] . 'create 0640 root ' . $m[4];
        }, $conf, -1, $n);
        if ($out === null) { return null; }
        $hup = 'if nginx -t -q >/dev/null 2>&1; then kill -HUP "$(cat /run/nginx.pid 2>/dev/null)" 2>/dev/null || true; '
             . 'else kill -USR1 "$(cat /run/nginx.pid 2>/dev/null)" 2>/dev/null || true; fi';
        $k = 0;
        $out = preg_replace_callback('/^([ \t]*)(?:[^\n]*-USR1[^\n]*|invoke-rc\.d nginx rotate[^\n]*|[^\n]*nginx -s reopen[^\n]*|[^\n]*nginx\.service[^\n]*reopen[^\n]*)$/m',
            function ($m) use ($hup) { return $m[1] . $hup; }, (string) $out, -1, $k);
        if ($out === null || ($n === 0 && $k === 0)) { return null; }
        return self::MARK . "\n" . $out;
    }

    /** @return array{done:bool,lines:string[]} */
    public static function apply(): array
    {
        $lines = [];
        if (!self::applies()) { return ['done' => false, 'lines' => ['nginx access logs: not applicable (no /var/log/nginx, or cPanel)']]; }
        $lr = self::p('/etc/logrotate.d/nginx');
        $dir = self::p('/var/log/nginx');
        $st = self::readState();
        if ($st === null) {
            $st = ['logrotate' => is_file($lr) ? (string) file_get_contents($lr) : null, 'dir' => self::own($dir), 'files' => []];
            foreach (self::files() as $f) { $st['files'][$f] = self::own($f); }
            if (!self::writeState($st)) { return ['done' => false, 'lines' => ['nginx access logs: could not keep the originals in ' . self::state() . ', nothing changed']]; }
        }
        // logrotate first: the next rotation creates root's files.
        if (is_file($lr)) {
            $new = self::rewrite((string) file_get_contents($lr));
            if ($new !== null) {
                $tmp = $lr . '.sg-tmp';
                $mode = @fileperms($lr) & 0777;
                if (@file_put_contents($tmp, $new) !== false && @chmod($tmp, $mode ?: 0644) && @rename($tmp, $lr)) {
                    $lines[] = 'logrotate: new nginx logs are root\'s, and nginx is reloaded, not reopened';
                } else { @unlink($tmp); $lines[] = 'logrotate: could not change ' . $lr; }
            }
        } else {
            $lines[] = 'logrotate: no ' . $lr . ' (rotation by something else keeps its own owner)';
        }
        $d = @stat($dir);
        if ($d !== false && (int) $d['uid'] !== 0) {
            @chown($dir, 0);
            $lines[] = $dir . ': owner root (was uid ' . (int) $d['uid'] . ')';
        }
        if ($d !== false && ($d['mode'] & 0002)) { @chmod($dir, ($d['mode'] & 0777) & ~0002); }
        $grp = self::group($st['logrotate'] ?? null);
        $n = 0;
        foreach (self::files() as $f) {
            if (!isset($st['files'][$f])) { $st['files'][$f] = self::own($f); }
            @chown($f, 0);
            if ($grp !== null) { @chgrp($f, $grp); }
            @chmod($f, 0640);
            $n++;
        }
        self::writeState($st);
        $lines[] = $n . ' nginx access log(s): root\'s, 0640';
        return ['done' => true, 'lines' => $lines];
    }

    /** Put back what apply() changed. @return string[] */
    public static function restore(): array
    {
        $st = self::readState();
        if ($st === null) { return ['nginx access logs: nothing to restore']; }
        $out = [];
        $lr = self::p('/etc/logrotate.d/nginx');
        if (is_string($st['logrotate'] ?? null) && is_file($lr)
            && strpos((string) file_get_contents($lr), self::MARK) !== false) {
            @file_put_contents($lr, $st['logrotate']);
            $out[] = 'logrotate: the original nginx file is back';
        }
        $dir = self::p('/var/log/nginx');
        if (is_array($st['dir'] ?? null)) { self::setOwn($dir, $st['dir']); }
        // Files since created take the owner the original logrotate gives them.
        $create = preg_match('/^\s*create\s+(\d+)\s+(\S+)\s+(\S+)/m', (string) ($st['logrotate'] ?? ''), $m) ? $m : null;
        foreach (self::files() as $f) {
            if (isset($st['files'][$f])) { self::setOwn($f, $st['files'][$f]); }
            elseif ($create) { @chown($f, $create[2]); @chgrp($f, $create[3]); @chmod($f, octdec($create[1])); }
        }
        @unlink(self::state());
        $out[] = 'nginx access logs: original owners back';
        return $out;
    }

    /** The group "create" gave the files, kept as the distribution has it. */
    private static function group(?string $conf): ?string
    {
        return $conf !== null && preg_match('/^\s*create\s+\d+\s+\S+\s+(\S+)/m', $conf, $m) ? $m[1] : null;
    }

    private static function own(string $p): ?array
    {
        $s = @stat($p);
        return $s === false ? null : ['uid' => (int) $s['uid'], 'gid' => (int) $s['gid'], 'mode' => (int) ($s['mode'] & 07777)];
    }

    private static function setOwn(string $p, ?array $o): void
    {
        if ($o === null || !file_exists($p)) { return; }
        @chown($p, $o['uid']); @chgrp($p, $o['gid']); @chmod($p, $o['mode']);
    }

    private static function readState(): ?array
    {
        $j = json_decode((string) @file_get_contents(self::state()), true);
        return is_array($j) ? $j : null;
    }

    private static function writeState(array $st): bool
    {
        $f = self::state();
        $old = umask(077);
        $ok = @file_put_contents($f . '.tmp', (string) json_encode($st)) !== false && @rename($f . '.tmp', $f);
        umask($old);
        return $ok;
    }
}
