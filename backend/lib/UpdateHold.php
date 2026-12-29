<?php

/**
 * ServerScrub: the scheduler stands aside while an update installs (SERV-246).
 *
 * On a production server a scheduled scan job started at 06:52, in the middle
 * of an install, and died: the installer stops every scan before it replaces
 * the code, and this one started after that stop, against half-replaced
 * files. The scheduler and the minute cron had no idea an update was running.
 *
 * Held while either is true:
 *   - update.sh's progress file says "running" (it already writes one, with
 *     its pid, for the dashboard). Its exit handler turns that into
 *     success / failed / idle, so a failed update clears the hold itself;
 *   - install.sh's hold file exists. install.sh writes it before touching
 *     anything and removes it on exit, success or failure. It covers a manual
 *     `bash install.sh` too, which writes no progress file.
 *
 * Neither holds for ever: a holder whose pid is gone, or a hold older than
 * MAX_AGE (30 minutes), is ignored. A scheduler stuck behind a killed update
 * is how a server stops blocking attackers without anyone noticing.
 *
 * No database: this is read before anything else in the tick, and the
 * database is one of the things an install migrates.
 */
final class UpdateHold
{
    public const MAX_AGE = 1800;
    public const HOLD_FILE  = '/var/lib/serverscrub/scheduler-hold';
    public const STATE_FILE = '/var/lib/serverscrub/update-state.json';

    /** @var ?string tests */
    public static $holdFile = null;
    /** @var ?string tests */
    public static $stateFile = null;
    /** @var ?callable tests: fn(int $pid): bool */
    public static $alive = null;

    /**
     * @return array{held:bool,why:string,ignored:string}
     *   why: what holds it; ignored: a stale hold that was disregarded
     */
    public static function check(?int $now = null): array
    {
        $now = $now ?? time();
        $out = ['held' => false, 'why' => '', 'ignored' => ''];

        $hf = self::$holdFile ?? self::HOLD_FILE;
        $raw = @file_get_contents($hf);
        if ($raw !== false) {
            $p = preg_split('/\s+/', trim($raw));
            $at = (int) ($p[0] ?? 0);
            $pid = (int) ($p[1] ?? 0);
            if ($at <= 0) { $at = (int) @filemtime($hf); }
            $age = $now - $at;
            if ($age >= self::MAX_AGE) {
                $out['ignored'] = sprintf('install hold from %d min ago ignored (over %d min)', (int) ($age / 60), self::MAX_AGE / 60);
            } elseif ($pid > 0 && !self::alive($pid)) {
                $out['ignored'] = 'install hold ignored: installer pid ' . $pid . ' is gone';
            } else {
                $out['held'] = true;
                $out['why'] = 'install.sh is running' . ($pid > 0 ? ' (pid ' . $pid . ')' : '') . ', started ' . max(0, (int) ($age / 60)) . ' min ago';
                return $out;
            }
        }

        $j = json_decode((string) @file_get_contents(self::$stateFile ?? self::STATE_FILE), true);
        if (is_array($j) && (string) ($j['status'] ?? '') === 'running') {
            $age = $now - (int) ($j['updated_at'] ?? 0);
            $pid = (int) ($j['pid'] ?? 0);
            if ($age >= self::MAX_AGE) {
                $out['ignored'] = trim($out['ignored'] . '; update progress silent for ' . (int) ($age / 60) . ' min, ignored', '; ');
            } elseif ($pid > 0 && !self::alive($pid)) {
                $out['ignored'] = trim($out['ignored'] . '; update pid ' . $pid . ' is gone, ignored', '; ');
            } else {
                $out['held'] = true;
                $out['why'] = 'an update is running (' . (string) ($j['phase'] ?? '?') . ', '
                            . (string) ($j['from_version'] ?? '') . ' -> ' . (string) ($j['to_version'] ?? '') . ')';
            }
        }
        return $out;
    }

    private static function alive(int $pid): bool
    {
        if (self::$alive !== null) { return (bool) (self::$alive)($pid); }
        if (!is_dir('/proc/self')) { return true; }   // cannot tell: the age cap still applies
        return is_dir('/proc/' . $pid);
    }
}
