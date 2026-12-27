<?php
/**
 * ServerScrub -- what a signed-in site owner sees and may do (SERV-142).
 *
 * The standalone panel's equivalent of the cPanel user page: the owner's
 * findings, their quarantine with Restore for their own files, a scan of
 * their own home, and the same report the cPanel page reads.
 *
 * "Their own" is decided here, as root, from the system user the login maps
 * to -- never from anything in the request. A path is theirs when it lies in
 * their home or in the document root of a site the inventory says they own.
 * Everything else is refused with 403 and looks exactly like a file that
 * does not exist, so another user's quarantine cannot even be probed.
 */

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/UserReport.php';
require_once __DIR__ . '/UserScanRequest.php';
require_once __DIR__ . '/AccountFiles.php';
require_once __DIR__ . '/OwnerSites.php';
require_once __DIR__ . '/MailGuard.php';
require_once __DIR__ . '/MailServer.php';

final class OwnerPortal
{
    /** Findings listed at most, newest first. */
    public const MAX_FINDINGS = 500;
    /** Roots (home + document roots) used for one owner at most. */
    public const MAX_ROOTS = 50;

    /** @var callable|null test seam: fn(int $id, string $by): array, as QuarantineRestore::byId */
    public static $restorer = null;
    /** @var callable|null test seam: fn(string $user): ?string, as UserReport::homeDir */
    public static $home = null;

    private static function homeOf(string $user): ?string
    {
        return self::$home !== null ? (self::$home)($user) : UserReport::homeDir($user);
    }

    /**
     * The places that are this user's: home and their sites' document roots.
     *
     * @return array{roots:string[],sites:?array,sites_error:string,home:?string}
     */
    public static function scope(string $user): array
    {
        $home  = self::homeOf($user);
        $inv   = OwnerSites::of($user);
        $roots = [];
        if ($home !== null && self::cleanPath($home)) { $roots[$home] = true; }
        foreach ((array) $inv['sites'] as $s) {
            $d = (string) $s['docroot'];
            // '/' or a system folder is never anybody's.
            if (!self::cleanPath($d) || substr_count($d, '/') < 2) { continue; }
            $roots[$d] = true;
            if (count($roots) >= self::MAX_ROOTS) { break; }
        }
        // A root inside another adds nothing.
        $list = array_keys($roots);
        sort($list);
        $out = [];
        foreach ($list as $r) {
            $inside = false;
            foreach ($out as $o) { if (strpos($r . '/', $o . '/') === 0) { $inside = true; break; } }
            if (!$inside) { $out[] = $r; }
        }
        return ['roots' => $out, 'sites' => $inv['sites'], 'sites_error' => $inv['error'], 'home' => $home];
    }

    /** One plain absolute spelling: no '.', '..', '//' or control characters. */
    public static function cleanPath(string $p): bool
    {
        if ($p === '' || $p[0] !== '/' || preg_match('/[\x00-\x1f\x7f\\\\]/', $p)) { return false; }
        $parts = explode('/', substr($p, 1));
        foreach ($parts as $x) { if ($x === '' || $x === '.' || $x === '..') { return false; } }
        return true;
    }

    /** Is this path inside one of these roots? */
    public static function owns(array $roots, string $path): bool
    {
        if (!self::cleanPath($path)) { return false; }
        foreach ($roots as $r) {
            if (strpos($path, rtrim($r, '/') . '/') === 0) { return true; }
        }
        return false;
    }

    /**
     * Findings in this user's places, with the id a Restore needs.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function findings(array $roots): array
    {
        if ($roots === []) { return []; }
        $where = [];
        $args  = [];
        foreach ($roots as $r) {
            // A prefix compared as text: no LIKE, so '_' and '%' in a path are just characters.
            $where[] = 'substr(file_path, 1, ?) = ?';
            $args[]  = strlen($r) + 1;
            $args[]  = $r . '/';
        }
        $rows = Database::fetchAll(
            "SELECT id, file_path, threat_name, threat_type, severity, status, detected_at, action_taken
               FROM threats
              WHERE status != 'deleted' AND (" . implode(' OR ', $where) . ")
              ORDER BY detected_at DESC
              LIMIT " . self::MAX_FINDINGS, $args);
        $out = [];
        foreach ($rows as $r) {
            // The SQL prefix is a first cut; this is the decision.
            if (!self::owns($roots, (string) $r['file_path'])) { continue; }
            $r['id'] = (int) $r['id'];
            $r['detected_at'] = (int) $r['detected_at'];
            $r['restorable'] = $r['status'] === 'quarantined';
            $out[] = $r;
        }
        return $out;
    }

    /**
     * Put one of this user's quarantined files back.
     *
     * @return array{success:bool,error?:string,code?:int}
     */
    public static function restore(string $user, string $login, int $id): array
    {
        $refused = ['success' => false, 'code' => 403,
                    'error' => 'That file is not in your quarantine.'];
        if ($id <= 0) { return $refused; }
        $row = Database::fetchOne('SELECT id, file_path, status FROM threats WHERE id = ?', [$id]);
        $scope = self::scope($user);
        if ($row === null || !self::owns($scope['roots'], (string) $row['file_path'])) {
            if ($row !== null) {
                Logger::event('owner_refused', 'medium', '', (string) $row['file_path'],
                              "Site owner {$login} ({$user}) asked to restore a file that is not theirs");
            }
            return $refused;
        }
        if ((string) $row['status'] !== 'quarantined') {
            return ['success' => false, 'code' => 409, 'error' => 'That file is not in quarantine any more.'];
        }
        $by = 'site owner ' . $login . ' (' . $user . ')';
        $r = self::$restorer !== null ? (self::$restorer)($id, $by)
                                      : self::restoreNow($id, $by);
        if (!empty($r['confirm'])) {
            // Only the administrator may accept a copy that differs from the one taken.
            return ['success' => false, 'code' => 409,
                    'error' => 'The quarantined copy is not the one that was taken. Ask the server administrator to restore it.'];
        }
        return !empty($r['success']) ? ['success' => true]
            : ['success' => false, 'code' => 409, 'error' => (string) ($r['error'] ?? 'Not restored.')];
    }

    private static function restoreNow(int $id, string $by): array
    {
        require_once __DIR__ . '/QuarantineRestore.php';
        return QuarantineRestore::byId($id, $by, false);
    }

    /** Ask for a scan of this user's own home: the same request the cPanel page leaves. */
    public static function requestScan(string $user): array
    {
        if (!UserScanRequest::enabled()) {
            return ['success' => false, 'code' => 409, 'error' => 'Scans on request are switched off on this server.'];
        }
        if (UserScanRequest::atLimit($user)) {
            return ['success' => false, 'code' => 429,
                    'error' => 'You have used your scans for now. Try again in ' . max(1, (int) ceil(UserScanRequest::retryIn($user) / 60)) . ' min.'];
        }
        $ok = AccountFiles::put($user, 'scan-request.json',
                                (string) json_encode(['requested_at' => time(), 'source' => 'owner-panel']));
        return $ok ? ['success' => true]
            : ['success' => false, 'code' => 500, 'error' => 'The request could not be left: ' . AccountFiles::lastError()];
    }

    /** Stop this user's own scan: drop a request not yet picked up, and ask to stop a running one. */
    public static function cancelScan(string $user): array
    {
        $ok = AccountFiles::put($user, 'scan-cancel.json',
                                (string) json_encode(['requested_at' => time(), 'source' => 'owner-panel']));
        AccountFiles::remove($user, 'scan-request.json');
        return $ok ? ['success' => true]
            : ['success' => false, 'code' => 500, 'error' => 'The request could not be left: ' . AccountFiles::lastError()];
    }

    /** Rows of mail activity shown at most. */
    public const MAX_MAIL_ROWS = 50;
    /** @var callable|null test seam: fn(): ?string, as MailGuard::logPath */
    public static $mailLog = null;

    /**
     * Mail this system user sent: the same per-account counts the
     * administrator's Mail page reads (mail_activity), filled from Exim's log
     * or, with SERV-139, Postfix's. Never a zero that was not counted: when
     * the module is off or no mail log can be read, 'counted' is false and
     * 'why' says so.
     *
     * @return array{counted:bool,why:string,mta:string,day:array,week:array,by_script:array}
     */
    public static function mail(string $user): array
    {
        $mta = 'unknown';
        $d = MailServer::detect();
        $mta = is_array($d) ? (string) ($d['mta'] ?? 'unknown') : 'unknown';
        $out = ['counted' => false, 'why' => '', 'mta' => $mta, 'day' => null, 'week' => null, 'by_script' => []];
        if (!MailGuard::enabled()) {
            $out['why'] = 'Mail monitoring is switched off on this server, so your mail is not counted.';
            return $out;
        }
        $log = self::$mailLog !== null ? (self::$mailLog)() : MailGuard::logPath();
        if ($log === null) {
            $out['why'] = 'No mail log can be read on this server, so your mail is not counted.';
            return $out;
        }
        try {
            MailGuard::ensureSchema();
            $sum = function (int $since) use ($user): array {
                $r = Database::fetchOne(
                    'SELECT COALESCE(SUM(sent),0) AS sent, COALESCE(SUM(recipients),0) AS recipients,
                            COALESCE(SUM(failed),0) AS failed
                       FROM mail_activity WHERE account = ? AND bucket >= ?', [$user, $since]);
                return ['sent' => (int) ($r['sent'] ?? 0), 'recipients' => (int) ($r['recipients'] ?? 0),
                        'failed' => (int) ($r['failed'] ?? 0)];
            };
            $out['day']  = $sum(time() - 86400);
            $out['week'] = $sum(time() - 7 * 86400);
            $out['by_script'] = array_map(function (array $r): array {
                return ['source' => (string) $r['source'], 'script' => (string) ($r['script'] ?? ''),
                        'sent' => (int) $r['sent'], 'last_seen' => (int) $r['last_seen']];
            }, Database::fetchAll(
                'SELECT source, script, SUM(sent) AS sent, MAX(bucket) AS last_seen
                   FROM mail_activity WHERE account = ? AND bucket >= ?
               GROUP BY source, script ORDER BY SUM(sent) DESC LIMIT ' . self::MAX_MAIL_ROWS,
                [$user, time() - 7 * 86400]));
            $out['counted'] = true;
        } catch (Throwable $e) {
            $out['why'] = 'Your mail could not be read: ' . $e->getMessage();
            $out['day'] = $out['week'] = null;
            $out['by_script'] = [];
        }
        return $out;
    }

    /** Everything the owner page shows. */
    public static function page(string $user, string $login): array
    {
        $scope = self::scope($user);
        $report = null;
        $reportError = '';
        try {
            $report = UserReport::build($user, $scope['home']);
            unset($report['threats'], $report['scan_threats']);   // replaced by findings, with ids
        } catch (Throwable $e) {
            $reportError = 'Your report could not be built: ' . $e->getMessage();
        }
        $sitesError = '';
        if ($scope['sites'] === null) {
            $sitesError = 'Your sites could not be listed: ' . $scope['sites_error'] . '. '
                        . 'Only files in your home folder are shown.';
        }
        if ($scope['home'] === null) {
            $sitesError = trim($sitesError . ' Your home folder could not be found, so nothing in it can be shown.');
        }
        return [
            'login'        => $login,
            'system_user'  => $user,
            'home'         => $scope['home'],
            'sites'        => $scope['sites'],
            'sites_error'  => $sitesError,
            'findings'     => self::findings($scope['roots']),
            'report'       => $report,
            'report_error' => $reportError,
            'scan'         => UserScanRequest::statusFor($user),
            'mail'         => self::mail($user),
        ];
    }
}
