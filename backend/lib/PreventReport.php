<?php

/**
 * The morning report (SERV-45 R5).
 *
 * One plain-text email a day listing what "Stop reinfection automatically"
 * did in the last 24 hours, what it left for a person, and where it could not
 * protect. Sent EVERY day, including days with nothing to say: a missing
 * email then means something is wrong, instead of meaning all is well.
 *
 * This is the first thing in the product that sends mail. The "Email Alerts"
 * switch has never sent anything; that is a separate decision (see the spec's
 * out-of-scope list) and this does not change it.
 */

declare(strict_types=1);
// The morning report's plugin/theme section (SERV-123).
require_once __DIR__ . '/WPComponents.php';

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Prevent.php';

class PreventReport
{
    public const MAX_BYTES = 1048576;

    /** @return array{to:?string,error:string} */
    public static function recipient(): array
    {
        $to = trim((string) Database::setting('alert_email', ''));
        if ($to === '') {
            $f = getenv('SG_WWWACCT') ?: '/etc/wwwacct.conf';
            foreach ((array) @file($f, FILE_IGNORE_NEW_LINES) as $l) {
                if (preg_match('/^CONTACTEMAIL\s+(\S+)/', (string) $l, $m)) { $to = $m[1]; break; }
            }
        }
        if ($to === '') { return ['to' => null, 'error' => 'no address configured']; }
        // One address, no header injection.
        $to = preg_split('/[\s,;]+/', $to)[0];
        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) { return ['to' => null, 'error' => 'the configured address is not valid']; }
        return ['to' => $to, 'error' => ''];
    }

    /**
     * @return array{subject:string,body:string,counts:array<string,int>,left:int}
     */
    public static function build(?int $until = null): array
    {
        $until = $until ?? time();
        $since = $until - 86400;
        $host  = (string) (gethostname() ?: 'this server');
        $rows  = Database::fetchAll('SELECT * FROM prevent_actions WHERE at > ? AND at <= ? ORDER BY id', [$since, $until]);

        $cls = ['quarantined' => [], 'locks' => [], 'core' => [], 'core_extra' => [], 'wpconfig' => [],
                'perms' => [], 'blocks' => [], 'left' => [], 'cleaned' => []];
        foreach ($rows as $r) {
            $done = $r['status'] === 'done';
            if (!$done) {
                if ($r['kind'] === 'core_missing' || $r['status'] !== 'done') { $cls['left'][] = $r; }
                continue;
            }
            switch ($r['kind']) {
                case 'quarantine':      $cls[$r['rule'] === 'lock_htaccess' ? 'locks' : 'quarantined'][] = $r; break;
                case 'official_restore': $cls['locks'][] = $r; break;
                case 'core_restore':    $cls['core'][] = $r; break;
                case 'core_extra':      $cls['core_extra'][] = $r; break;
                case 'wpconfig_repair': $cls['wpconfig'][] = $r; break;
                case 'permission':      $cls['perms'][] = $r; break;
                case 'htaccess_clean':  $cls['cleaned'][] = $r; break;     // SERV-81
                case 'htaccess_clean_stop': $cls['left'][] = $r + ['status' => 'stopped']; break;
                case 'webshell_block':  $cls['blocks'][] = $r; break;     // SERV-47 R8
            }
        }
        $back = Database::fetchAll("SELECT file_path, threat_name FROM threats WHERE threat_name LIKE '%.recurring'
                                     AND detected_at > ? AND detected_at <= ? ORDER BY id", [$since, $until]);
        $back = array_values(array_filter($back, function ($t) { return Prevent::isIndicator((string) $t['threat_name']); }));

        $counts = ['quarantined' => count($cls['quarantined']), 'lock files' => count($cls['locks']),
                   'core restored' => count($cls['core']), 'extra core PHP' => count($cls['core_extra']),
                   'wp-config repaired' => count($cls['wpconfig']), 'permissions' => count($cls['perms']),
                   '.htaccess cleaned' => count($cls['cleaned']),
                   'web-shell senders blocked' => count($cls['blocks']),
                   'came back' => count($back)];
        $handled = array_sum($counts) - $counts['came back'];
        $left = count($cls['left']);

        $cov = Prevent::coverage();
        $notVerified = Database::fetchAll("SELECT install_path, state, detail FROM core_verify
                                            WHERE state IN ('not_verified','skipped','too_many','mixed') ORDER BY install_path");

        $top = [];
        $hb = (int) Database::setting('rt_heartbeat', '0');
        if (!$cov['running'] || ($hb > 0 && $until - $hb > 600)) {
            $hours = $hb > 0 ? min(24, (int) ceil(($until - $hb) / 3600)) : 24;
            $top[] = 'Live monitor was not running for ' . $hours . ' hour(s). Files written in that time are only found by the daily scan.';
        }
        $panel = (string) Database::setting('panel_move_blocked', '');
        if ($panel !== '') { $top[] = 'The panel still answers on every address of this server: ' . $panel . '. Run `serverscrub panel`.'; }
        $failed = (string) Database::setting('prevent_report_failed', '');
        if ($failed !== '') { $top[] = 'Yesterday\'s report was NOT sent: ' . $failed; }
        if (($on = Prevent::enabled()) !== true) {
            $top[] = $on === null ? 'The auto_prevent setting could not be read: nothing was changed automatically.'
                                  : 'Stop reinfection automatically is OFF: indicators were reported, nothing was changed.';
        }

        // Outdated plugins and themes (SERV-123): counts, top 10, and what could not be checked.
        $comp = WPComponents::reportLines(10);
        $make = function (int $cap) use ($cls, $back, $counts, $handled, $left, $cov, $notVerified, $top, $comp): string {
            $L = [];
            foreach ($top as $t) { $L[] = '*** ' . $t; }
            if ($top) { $L[] = ''; }
            if ($handled === 0 && $left === 0 && !$back) {
                $L[] = 'Nothing was handled automatically in the last 24 hours. Coverage: ' . $cov['line'];
            } else {
                $parts = [];
                foreach ($counts as $k => $n) { if ($n) { $parts[] = $n . ' ' . $k; } }
                $L[] = 'In the last 24 hours: ' . ($parts ? implode(', ', $parts) : 'nothing handled') . '; '
                     . $left . ' left in place for review.';
            }
            $table = function (string $title, array $items, callable $line) use (&$L, $cap) {
                if (!$items) { return; }
                $L[] = '';
                $L[] = $title . ' (' . count($items) . ')';
                foreach (array_slice($items, 0, $cap) as $i) { $L[] = '  ' . $line($i); }
                if (count($items) > $cap) { $L[] = '  ... and ' . (count($items) - $cap) . ' more, see the panel'; }
            };
            $pr = function ($r) { return $r['path'] . '  [' . $r['rule'] . ']'; };
            $table('Files quarantined', $cls['quarantined'], $pr);
            $table('Lock .htaccess files removed', $cls['locks'], $pr);
            // Plain text only: the removed lines are an attacker's (R36).
            $table('Lock lines removed from a site\'s own .htaccess', $cls['cleaned'], function ($r) {
                return $r['path'] . (!empty($r['reverted_at']) ? '  (UNDONE)' : '') . '  ' . mb_substr(str_replace(["\r", "\n"], ' ', (string) $r['detail']), 0, 300);
            });
            $table('WordPress core files restored', $cls['core'], function ($r) { return $r['path'] . '  (' . $r['action'] . ')'; });
            $table('Extra PHP in core folders quarantined', $cls['core_extra'], $pr);
            $table('wp-config.php repaired', $cls['wpconfig'], function ($r) { return $r['path']; });
            $table('Web-shell senders blocked', $cls['blocks'], function ($r) { return $r['detail'] . ' -> ' . $r['path'] . '  (' . $r['action'] . ')'; });
            if ($cls['perms']) {
                $by = [];
                foreach ($cls['perms'] as $r) { $by[$r['cpanel_user'] ?: '(no account)'] = ($by[$r['cpanel_user'] ?: '(no account)'] ?? 0) + 1; }
                $L[] = '';
                $L[] = 'Permission repairs (' . count($cls['perms']) . ')';
                foreach (array_slice($by, 0, $cap, true) as $a => $n) { $L[] = '  ' . $a . ': ' . $n; }
                $L[] = '  sample:';
                foreach (array_slice($cls['perms'], 0, 10) as $r) { $L[] = '    ' . $r['path'] . '  (' . $r['action'] . ')'; }
            }
            $table('Came back after being removed', $back, function ($t) { return $t['file_path'] . '  [' . $t['threat_name'] . ']'; });

            $L[] = '';
            $L[] = 'LEFT IN PLACE FOR REVIEW (' . count($cls['left']) . ')';
            if (!$cls['left']) { $L[] = '  none'; }
            foreach (array_slice($cls['left'], 0, $cap) as $r) {
                $L[] = '  ' . strtoupper((string) $r['status']) . ' ' . $r['path'] . '  [' . $r['rule'] . '] ' . $r['detail'];
            }
            if (count($cls['left']) > $cap) { $L[] = '  ... and ' . (count($cls['left']) - $cap) . ' more, see the panel'; }

            $L[] = '';
            foreach ($comp as $c) { $L[] = $c; }

            $L[] = '';
            $L[] = 'NOT PROTECTED';
            $L[] = '  ' . ($cov['amber'] ? '[!] ' : '') . $cov['line'];
            if (!$notVerified) { $L[] = '  Every WordPress install checked has verified core files, or none has been checked yet.'; }
            foreach (array_slice($notVerified, 0, $cap) as $v) { $L[] = '  ' . $v['install_path'] . ': ' . $v['detail']; }
            if (count($notVerified) > $cap) { $L[] = '  ... and ' . (count($notVerified) - $cap) . ' more, see the panel'; }

            $L[] = '';
            $L[] = 'To undo any of this: ServerScrub > Settings > Stop reinfection automatically > Recent automatic '
                 . 'actions has an Undo button on each row; quarantined files and backups are kept for at least '
                 . Prevent::RETAIN_DAYS . ' days.';
            return implode("\n", $L) . "\n";
        };
        $body = '';
        foreach ([500, 100, 20, 5] as $cap) {
            $body = $make($cap);
            if (strlen($body) <= self::MAX_BYTES - 4096) { break; }
        }
        if (strlen($body) > self::MAX_BYTES - 4096) { $body = substr($body, 0, self::MAX_BYTES - 4096) . "\n... truncated, see the panel\n"; }

        $subject = '[ServerScrub] ' . $host . ': ' . ($handled === 0 && $left === 0 && !$back
            ? 'nothing handled automatically'
            : $handled . ' handled, ' . $left . ' left for review' . ($back ? ', ' . count($back) . ' came back' : ''));
        return ['subject' => $subject, 'body' => $body, 'counts' => $counts, 'left' => $left];
    }

    /**
     * Build and send. A failure is recorded (setting + event) and said in the
     * next email; a success clears it.
     *
     * @return array{sent:bool,error:string,to:?string}
     */
    public static function send(?int $until = null): array
    {
        $rc = self::recipient();
        if ($rc['to'] === null) {
            Logger::event('prevent_report_failed', 'high', '', '', 'Morning report not sent: ' . $rc['error']);
            Database::setSetting('prevent_report_failed', date('Y-m-d') . ': ' . $rc['error']);
            return ['sent' => false, 'error' => $rc['error'], 'to' => null];
        }
        $r = self::build($until);
        $host = (string) (gethostname() ?: 'localhost');
        $msg = 'To: ' . $rc['to'] . "\n"
             . 'From: ServerScrub <root@' . preg_replace('/[^A-Za-z0-9.-]/', '', $host) . ">\n"
             . 'Subject: ' . str_replace(["\r", "\n"], ' ', $r['subject']) . "\n"
             . "MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n"
             . $r['body'];
        $bin = getenv('SG_SENDMAIL') ?: '/usr/sbin/sendmail';
        $err = '';
        if (!is_file($bin) || !is_executable($bin)) {
            $err = 'no mail transfer agent at ' . $bin;
        } else {
            $p = @proc_open([$bin, '-t', '-i'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            if (!is_resource($p)) {
                $err = 'sendmail could not be started';
            } else {
                fwrite($pipes[0], $msg);
                fclose($pipes[0]);
                $o = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
                fclose($pipes[1]);
                fclose($pipes[2]);
                $code = proc_close($p);
                if ($code !== 0) { $err = 'sendmail exited ' . $code . ($o !== '' ? ': ' . mb_substr(trim($o), 0, 200) : ''); }
            }
        }
        if ($err !== '') {
            Logger::event('prevent_report_failed', 'high', '', $rc['to'], 'Morning report not sent: ' . $err);
            Database::setSetting('prevent_report_failed', date('Y-m-d') . ': ' . $err);
            return ['sent' => false, 'error' => $err, 'to' => $rc['to']];
        }
        Database::setSetting('prevent_report_failed', '');
        Database::setSetting('prevent_report_last_sent', (string) time());
        return ['sent' => true, 'error' => '', 'to' => $rc['to']];
    }
}
