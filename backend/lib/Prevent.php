<?php

/**
 * "Stop reinfection automatically" (SERV-45 / SERV-46).
 *
 * A December 2026 compromise was cleaned by hand, and the attacker came back
 * the next day through files the clean-up had missed. This is the part of the
 * product that makes that a machine's job: the December indicators are
 * quarantined as soon as they are seen, whatever auto_quarantine says, and the
 * WordPress files the attacker changed are put back.
 *
 * Three rules hold everywhere in here:
 *
 *  - NEVER DELETE. An indicator is quarantined with a restore record; a repair
 *    takes a backup first, kept in the quarantine store at least 30 days and
 *    restorable through QuarantineRestore.
 *  - NEVER CLAIM WHAT DID NOT HAPPEN. Every automatic action writes one
 *    prevent_actions row, and a failed one says failed and why.
 *  - NEVER ACT ON A GUESS ABOUT THE OPERATOR'S SETTING. If auto_prevent cannot
 *    be read, nothing is changed and that is reported.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Heuristics.php';
require_once __DIR__ . '/ThreatStore.php';
require_once __DIR__ . '/PathGuard.php';

class Prevent
{
    /** The shipped, screened incident fingerprints (SERV-39 and SERV-45 R1.1). */
    public const KIT_FROM = ['web-shell-kit-2026-12', 'web-shell-kit-2026-12b', 'sql-admin-creator-2026-12', 'packed-shell-2026-12', 'incident-2026-12-12', 'incident-2026-12-13', 'incident-2026-12-13b', 'incident-2026-12-13c', 'cache-dropin-2026-12-13'];

    /** SERV-39 rules that count as SERV-45 indicators (R1.6, R1.7). */
    public const KIT_INDICATORS = ['random_dir_chain', 'kit_php_ini', 'lock_htaccess'];

    /** Quarantined files and backups from these actions are kept at least this long (R0.4). */
    public const RETAIN_DAYS = 30;

    /** Nothing is written to the quarantine store below this much free space. */
    public const MIN_FREE_BYTES = 2147483648;

    /** Mode repairs per account per day (R2.6). */
    public const PERM_CAP = 5000;

    /** Threat-name prefix of the backups repairs take. */
    public const BACKUP_PREFIX = 'SG.Prevent.backup.';

    /**
     * The SERV-45 rule a finding belongs to, or null when it is not one.
     * 'exact_hash' for a shipped incident fingerprint.
     */
    public static function indicatorRule(string $threatName): ?string
    {
        $n = preg_replace('/\.recurring$/', '', $threatName) ?? $threatName;
        if (strpos($n, 'SG.WP.') === 0) {
            $r = substr($n, 6);
            if (in_array($r, Heuristics::PREVENT_RULES, true) || in_array($r, self::KIT_INDICATORS, true)) {
                return $r;
            }
            return null;
        }
        if (strpos($n, 'SG.Learned.exact.') === 0) {
            $from = substr($n, strlen('SG.Learned.exact.'));
            return in_array($from, self::KIT_FROM, true) ? 'exact_hash' : null;
        }
        return null;
    }

    public static function isIndicator(string $threatName): bool
    {
        return self::indicatorRule($threatName) !== null;
    }

    /** Is this row something Prevent moved or backed up, kept at least 30 days? */
    public static function keptLonger(string $threatName): bool
    {
        return self::isIndicator($threatName) || strpos($threatName, 'SG.Prevent.') === 0;
    }

    /**
     * auto_prevent as the operator set it: true, false, or null when it could
     * not be read. Null means take no action -- never act on a default that
     * could not be confirmed against the setting.
     */
    public static function enabled(): ?bool
    {
        try {
            $v = Database::setting('auto_prevent', null);
        } catch (\Throwable $e) {
            return null;
        }
        if ($v === null) { return null; }
        return trim($v) === '1';
    }

    /**
     * Outside MassDetection's bound (R1.12): a screened exact sha256 of an
     * incident file cannot be a broad signature, and the lock .htaccess
     * arrives in its thousands by design. Every other rule stays under it.
     */
    public static function massExempt(string $threatName): bool
    {
        $r = self::indicatorRule($threatName);
        return $r === 'exact_hash' || $r === 'lock_htaccess';
    }

    /**
     * Why an indicator .htaccess must stay where it is, or null when it may be
     * quarantined (R1.7a). Read again here, on the file as it is now.
     *
     * A document root is no longer a reason on its own. A site root holds PHP
     * the site runs, so a lock there is the attack, not the customer's
     * configuration; what protects the customer's own rules is the test
     * below -- a lock that shares its file with WordPress's block, Directory
     * Privacy or a plugin's section is left and reported, and only a file that
     * is the lock and nothing else is moved (SERV-46 .htaccess handling).
     */
    public static function htaccessKeep(string $path, string $rule, string $recordedHash): ?string
    {
        if (is_link($path))  { return 'it is a symbolic link'; }
        if (!is_file($path)) { return 'it is not a regular file'; }
        $size = @filesize($path);
        if ($size === false || $size > Heuristics::KIT_CONFIG_MAX) { return 'it is too large to check'; }
        $c = @file_get_contents($path);
        if ($c === false) { return 'it could not be read to check what else it holds'; }
        if ($recordedHash !== '' && !hash_equals(strtolower($recordedHash), hash('sha256', $c))) {
            return 'it has changed since detection';
        }
        if ($rule === 'lock_htaccess' && !Heuristics::lockHtaccessWhole($c, $path)) {
            return 'it also holds rules that are not the lock\'s (WordPress, Directory Privacy or a plugin); '
                 . 'removing it would remove those too, so review it and remove the lock lines by hand';
        }
        return null;
    }

    /** @var array<string,bool>|null */
    private static $docroots = null;

    /** Document roots from cPanel's userdata, read once per process. Bounded. */
    public static function docroots(): array
    {
        if (self::$docroots !== null) { return self::$docroots; }
        $out = [];
        $base = getenv('SG_USERDATA_DIR') ?: '/var/cpanel/userdata';
        $n = 0;
        foreach ((array) @glob($base . '/*/*', GLOB_NOSORT) as $f) {
            if (++$n > 20000) { break; }                       // cap: 20,000 vhost files
            if (!is_string($f) || !is_file($f) || substr($f, -6) === '.cache' || substr($f, -5) === '.json') { continue; }
            $h = @fopen($f, 'r');
            if (!$h) { continue; }
            $lines = 0;
            while (($l = fgets($h)) !== false && ++$lines < 400) {
                if (preg_match('/^documentroot:\s*(\S+)/', $l, $m)) { $out[rtrim($m[1], '/')] = true; break; }
            }
            fclose($h);
        }
        return self::$docroots = $out;
    }

    /** For tests: forget what docroots() read. */
    public static function resetCache(): void
    {
        self::$docroots = null;
        self::$wpRoots  = [];
    }

    /** Is this directory a site's document root? */
    public static function isDocroot(string $dir): bool
    {
        $d = rtrim(str_replace('\\', '/', $dir), '/');
        if (isset(self::docroots()[$d])) { return true; }
        if (basename($d) === 'public_html') { return true; }
        // A WordPress root is a document root for this purpose even when it
        // is an addon domain's folder the userdata could not be read for.
        return @is_file($d . '/wp-load.php') || @is_file($d . '/wp-config.php');
    }

    /** @var array<string,string> dir => WordPress root ('' for none) */
    private static $wpRoots = [];

    /**
     * The WordPress install a path is inside (the directory holding
     * wp-load.php and wp-includes/), or null. Up to 12 levels; cached.
     */
    public static function wpRoot(string $path): ?string
    {
        $d = rtrim(str_replace('\\', '/', is_dir($path) && !is_link($path) ? $path : dirname($path)), '/');
        $seen = [];
        for ($i = 0; $i < 12 && $d !== '' && $d !== '/' && $d !== '.'; $i++) {
            if (isset(self::$wpRoots[$d])) {
                $r = self::$wpRoots[$d];
                foreach ($seen as $s) { self::$wpRoots[$s] = $r; }
                return $r === '' ? null : $r;
            }
            $seen[] = $d;
            if (@is_file($d . '/wp-load.php') && @is_dir($d . '/wp-includes')) {
                if (count(self::$wpRoots) > 8192) { self::$wpRoots = []; }
                foreach ($seen as $s) { self::$wpRoots[$s] = $d; }
                return $d;
            }
            if (preg_match('#^/home\d*/[^/]+$#', $d) || self::homeOf($d . '/x')[0] === $d) { break; }   // an account's home: no higher
            $d = dirname($d);
        }
        foreach ($seen as $s) { self::$wpRoots[$s] = ''; }
        return null;
    }

    /** The cPanel account a path belongs to, from /home*\/<user>/. */
    public static function account(string $path): string
    {
        return self::homeOf($path)[1];
    }

    /**
     * [account home, account name] for a path under /home*, or ['', ''].
     * SG_HOME_ROOT adds one more root, for the test suite's sandbox.
     */
    public static function homeOf(string $path): array
    {
        $p = str_replace('\\', '/', $path);
        if (preg_match('#^(/(?:usr/)?home\d*/([^/]+))/#', $p, $m)) { return [$m[1], $m[2]]; }
        $extra = rtrim(str_replace('\\', '/', (string) getenv('SG_HOME_ROOT')), '/');
        if ($extra !== '' && strpos($p, $extra . '/') === 0
            && preg_match('#^([^/]+)/#', substr($p, strlen($extra) + 1), $m)) {
            return [$extra . '/' . $m[1], $m[1]];
        }
        return ['', ''];
    }

    /** Why nothing may be written to the quarantine store now, or null. */
    public static function storeProblem(): ?string
    {
        $dir = Database::storagePath('quarantine');
        $probe = is_dir($dir) ? $dir : dirname($dir);
        $free = @disk_free_space($probe);
        if ($free === false) { return 'the free space of the quarantine store could not be read'; }
        $min = (int) (getenv('SG_PREVENT_MIN_FREE') !== false ? getenv('SG_PREVENT_MIN_FREE') : self::MIN_FREE_BYTES);
        if ($free < $min) {
            return 'the quarantine store has less than ' . round($min / 1073741824, 1) . ' GB free ('
                 . round($free / 1073741824, 2) . ' GB)';
        }
        return null;
    }

    /**
     * One row an operator can see (R0.6). Returns its id, or 0 if it could not
     * be written -- which is logged, because an action nobody can see is the
     * failure this table exists to prevent.
     *
     * @param array<string,mixed> $a kind, path, rule, action, status, detail,
     *        threat_id, old_mode, new_mode, new_hash
     */
    public static function record(array $a): int
    {
        $path = (string) ($a['path'] ?? '');
        try {
            return (int) Database::insert('prevent_actions', [
                'at'          => time(),
                'kind'        => (string) ($a['kind'] ?? 'quarantine'),
                'path'        => $path,
                'cpanel_user' => (string) ($a['cpanel_user'] ?? self::account($path)),
                'rule'        => (string) ($a['rule'] ?? ''),
                'action'      => (string) ($a['action'] ?? ''),
                'status'      => (string) ($a['status'] ?? 'done'),
                'detail'      => mb_substr((string) ($a['detail'] ?? ''), 0, 2000),
                'threat_id'   => isset($a['threat_id']) ? (int) $a['threat_id'] : null,
                'old_mode'    => isset($a['old_mode']) ? (int) $a['old_mode'] : null,
                'new_mode'    => isset($a['new_mode']) ? (int) $a['new_mode'] : null,
                'new_hash'    => isset($a['new_hash']) ? (string) $a['new_hash'] : null,
            ]);
        } catch (\Throwable $e) {
            Logger::error('Prevent: could not record ' . ($a['kind'] ?? '?') . ' on ' . $path . ': ' . $e->getMessage());
            return 0;
        }
    }

    /**
     * Before a quarantine or a restore: make 0555 directories between the file
     * and its WordPress root writable again (R2.3), so the action can complete
     * and the account owner can remove what is left. Recorded, so reversible.
     *
     * @return int how many were changed
     */
    public static function unlockParents(string $path, string $why): int
    {
        $root = self::wpRoot($path);
        if ($root === null) { return 0; }
        // By the helper, on folders it opened without following a link, and
        // only the account's own.
        $r = PathGuard::unlock(DIRECTORY_SEPARATOR === '/' ? $path : str_replace('\\', '/', $path), $root);
        if (empty($r['ok'])) {
            self::record(['kind' => 'permission', 'path' => dirname($path), 'rule' => 'parent_unlock',
                          'action' => 'mode 0555 -> 0755', 'status' => 'failed', 'detail' => 'not done: ' . $r['error']]);
            return 0;
        }
        foreach ((array) $r['unlocked'] as $d) {
            self::record(['kind' => 'permission', 'path' => $d, 'rule' => 'parent_unlock',
                          'action' => 'mode 0555 -> 0755', 'status' => 'done',
                          'detail' => 'made writable so ' . $why . ' could complete',
                          'old_mode' => 0555, 'new_mode' => 0755]);
        }
        return count((array) $r['unlocked']);
    }

    /**
     * Copy a file into the quarantine store as a restorable backup, recorded
     * as a quarantined finding named SG.Prevent.backup.<kind> so the existing
     * restore path can put it back. The original is left where it is.
     *
     * @return array{ok:bool,threat_id?:int,dest?:string,hash?:string,error?:string}
     */
    public static function backup(string $path, string $kind, string $why): array
    {
        if (($p = self::storeProblem()) !== null) { return ['ok' => false, 'error' => 'no backup taken: ' . $p]; }
        if (is_link($path) || !is_file($path)) { return ['ok' => false, 'error' => 'not a regular file']; }
        // Where the helper can reach it, through no link: the copy is made from what it opens.
        $st = PathGuard::stat($path);
        if (empty($st['ok']) || empty($st['exists'])) { return ['ok' => false, 'error' => 'not taken: ' . ($st['error'] ?? 'gone')]; }
        $hash = @hash_file('sha256', $path);
        if ($hash === false) { return ['ok' => false, 'error' => 'it could not be read'];  }
        try {
            // Through the verdict gate like every other writer: bytes an
            // operator has already marked not-malware at this path are theirs,
            // and are not repaired.
            $tid = ThreatStore::record([
                'scan_job_id' => null,
                'file_path'   => $path,
                'threat_name' => self::BACKUP_PREFIX . $kind,
                'threat_type' => 'backup',
                'severity'    => 'medium',
                'hash'        => $hash,
                'size'        => (int) $st['size'],
                'status'      => 'active',
                'cpanel_user' => self::account($path),
                'detail'      => 'Backup taken before an automatic repair: ' . $why,
            ]);
            if ($tid === null) {
                return ['ok' => false, 'error' => 'an operator marked this file\'s current content not-malware; not repaired'];
            }
            $tid = (int) $tid;
        } catch (\Throwable $e) {
            return ['ok' => false, 'error' => 'the backup record could not be written: ' . $e->getMessage()];
        }
        $qDir = Database::storagePath('quarantine') . '/' . date('Y-m-d');
        if (!is_dir($qDir) && !@mkdir($qDir, 0700, true) && !is_dir($qDir)) {
            Database::query('DELETE FROM threats WHERE id=?', [$tid]);
            return ['ok' => false, 'error' => 'the quarantine directory could not be created'];
        }
        $dest = $qDir . '/' . basename($path) . '_' . $tid . '.quarantine';
        $c = PathGuard::copy($path, $dest);
        if (empty($c['ok']) || ($c['sha256'] ?? '') !== $hash || [$c['dev'], $c['ino']] !== [$st['dev'], $st['ino']]) {
            @unlink($dest);
            Database::query('DELETE FROM threats WHERE id=?', [$tid]);
            return ['ok' => false, 'error' => 'the backup copy could not be written and verified'];
        }
        @chmod($dest, 0600);
        $at = time();
        // Where it really is, as Scanner::quarantine() records it: without
        // this, a link changed later would lead the restore somewhere else.
        $real = (string) ($c['real'] ?? '') ?: null;
        Database::query(
            "UPDATE threats SET status='quarantined', action_taken='backup before repair', resolved_at=?,
                    quarantined_at=?, quarantine_path=?, quarantine_expires_at=?, quarantine_state='known',
                    quarantine_hash=?, orig_real=?, orig_uid=?, orig_gid=?, prev_mode=? WHERE id=?",
            [$at, $at, $dest, Quarantine::deadline($at, null, self::BACKUP_PREFIX . $kind),
             $hash, $real, (int) $st['uid'], (int) $st['gid'], ((int) $st['mode']) & 07777, $tid]);
        return ['ok' => true, 'threat_id' => $tid, 'dest' => $dest, 'hash' => $hash];
    }

    /**
     * Write $bytes over $path atomically (temp file and rename in the same
     * directory), keeping owner and group; $mode null keeps the current mode.
     * A file that is not there gets the owner and group of $like.
     */
    public static function atomicWrite(string $path, string $bytes, ?int $mode, string $like = ''): bool
    {
        // The owner a new file gets is all that is read from $like.
        $l = $like !== '' ? PathGuard::stat($like) : [];
        $r = PathGuard::write($path, $bytes, $mode, isset($l['uid']) ? (int) $l['uid'] : null, isset($l['gid']) ? (int) $l['gid'] : null);
        clearstatcache(true, $path);
        return !empty($r['ok']);
    }

    /**
     * Undo one automatic action. A quarantine goes back through
     * QuarantineRestore; a repair puts the backup back, but only over the
     * bytes the repair wrote -- if anyone has changed the file since, it is
     * refused rather than overwrite their work. A mode change is reversed.
     *
     * @return array{success:bool,error?:string}
     */
    public static function undo(int $actionId, string $by = 'panel'): array
    {
        $a = Database::fetchOne('SELECT * FROM prevent_actions WHERE id=?', [$actionId]);
        if (!$a) { return ['success' => false, 'error' => 'no such action']; }
        if (!empty($a['reverted_at'])) { return ['success' => false, 'error' => 'already undone']; }
        if (($a['status'] ?? '') !== 'done') { return ['success' => false, 'error' => 'only a completed action can be undone']; }
        $path = (string) $a['path'];
        if ($a['kind'] === 'permission') {
            if ($a['old_mode'] === null || !file_exists($path)) { return ['success' => false, 'error' => 'nothing to put back']; }
            $c = PathGuard::chmod($path, (int) $a['old_mode']);
            if (empty($c['ok'])) { return ['success' => false, 'error' => 'not undone: ' . $c['error']];  }
        } else {
            $tid = (int) ($a['threat_id'] ?? 0);
            if ($tid <= 0) { return ['success' => false, 'error' => 'this action kept no copy'];  }
            if (in_array($a['kind'], ['core_restore', 'wpconfig_repair', 'official_restore', 'htaccess_clean'], true)) {
                $now = is_file($path) ? AccountRead::sha256($path) : false;
                if ($now === false || !hash_equals((string) $a['new_hash'], $now)) {
                    return ['success' => false, 'error' => 'the file has changed since the repair; restore the backup by hand (finding #' . $tid . ')'];
                }
                // Aside into our own store, not beside it: the folder is the account's.
                if (($sp = self::storeProblem()) !== null) { return ['success' => false, 'error' => $sp]; }
                $aside = Database::storagePath('quarantine') . '/undo-' . bin2hex(random_bytes(6));
                $st = PathGuard::stat($path);
                $m = PathGuard::move($path, $aside, false);
                if (empty($m['ok'])) { return ['success' => false, 'error' => 'the repaired file could not be moved aside: ' . $m['error']]; }
                $r = QuarantineRestore::run(['id' => (string) $tid], ['apply' => true, 'by' => $by, 'keep_flagged' => true]);
                if ((int) ($r['restored'] ?? 0) !== 1) {
                    PathGuard::write($path, (string) @file_get_contents($aside), (int) ($st['mode'] ?? 0644), $st['uid'] ?? null, $st['gid'] ?? null, '');
                    @unlink($aside);
                    return ['success' => false, 'error' => 'the backup could not be restored; the repaired file was put back'];
                }
                @unlink($aside);
            } else {
                $r = QuarantineRestore::run(['id' => (string) $tid], ['apply' => true, 'by' => $by, 'keep_flagged' => true]);
                if ((int) ($r['restored'] ?? 0) !== 1) {
                    $why = '';
                    foreach (['skipped', 'failed'] as $k) {
                        foreach ((array) ($r[$k] ?? []) as $reason => $n) { if ($n) { $why = (string) $reason; } }
                    }
                    return ['success' => false, 'error' => 'not restored' . ($why !== '' ? ': ' . $why : '')];
                }
            }
        }
        Database::query('UPDATE prevent_actions SET reverted_at=? WHERE id=?', [time(), $actionId]);
        Logger::event('prevent_undone', 'medium', '', $path, 'Automatic action #' . $actionId . ' (' . $a['kind'] . ') undone by ' . $by);
        return ['success' => true];
    }

    /**
     * The monitor's coverage, as the panel and the morning report state it
     * (R1.14). 'amber' is true whenever files can land somewhere unwatched.
     *
     * @return array{running:bool,watched:int,capped:bool,reason:string,accounts:int,unwatched:int,amber:bool,line:string,total_dirs:int,percent:?float,highrisk_watched:int,highrisk_total:int}
     */
    public static function coverage(?bool $running = null): array
    {
        $g = function (string $k, string $d = '') { try { return (string) Database::setting($k, $d); } catch (\Throwable $e) { return $d; } };
        if ($running === null) {   // tests pass it; everything else asks the monitor
            try { $running = (new RealTimeMonitor())->isRunning(); } catch (\Throwable $e) { $running = false; }
        }
        $watched = (int) $g('rt_watch_count', '0');
        $capped  = $g('rt_watch_capped', '0') === '1';
        $reason  = $g('rt_watch_cap_reason', '');
        $acc     = (int) $g('rt_accounts_total', '0');
        $unw     = (int) $g('rt_accounts_unwatched', '0');
        // Folder count and high-risk share come from the monitor's set-up walk
        // (SERV-46): on production 639,742 folders against a 100,000 cap was
        // 16% coverage, and nothing on screen said so.
        $total   = (int) $g('rt_watch_total_dirs', '0');
        $pct     = $total > 0 ? min(100.0, $watched * 100.0 / $total) : null;
        $hr      = $g('rt_watch_highrisk', '');
        $hrOk = $hrAll = 0;
        if (preg_match('/^(\d+)\/(\d+)$/', $hr, $m)) { $hrOk = (int) $m[1]; $hrAll = (int) $m[2]; }
        $amber   = !$running || $capped || $unw > 0 || ($hrAll > 0 && $hrOk < $hrAll);
        if (!$running) {
            $line = 'Live monitor is not running: new files are only found by the daily scan.';
        } else {
            $line = 'Live monitor watching ' . number_format($watched) . ' directories';
            if ($pct !== null) {
                $line .= ' of ' . number_format($total) . ' (' . self::pct($pct) . '%)';
            }
            if ($hrAll > 0) {
                $line .= $hrOk >= $hrAll
                    ? '; all ' . number_format($hrAll) . ' high-risk folders (site roots, wp-content, mu-plugins, uploads, wp-includes, wp-admin) watched'
                    : '; only ' . number_format($hrOk) . ' of ' . number_format($hrAll) . ' high-risk folders watched';
            }
            if ($capped) {
                $line .= '; the watch limit was reached (' . ($reason === 'kernel'
                    ? 'the kernel\'s fs.inotify.max_user_watches' : 'the rt_max_watches setting')
                    . '), so files in unwatched directories are only found by the daily scan';
            }
            if ($unw > 0) { $line .= '; ' . $unw . ' of ' . $acc . ' accounts have no watched directory at all'; }
            // Lost events (SERV-46 finding 1): a burst during a plugin update
            // overflowed the kernel queue and 1,031 files were never seen,
            // while this line said 100%.
            $lostAt = (int) $g('rt_events_lost_at', '0');
            if ($lostAt > 0 && time() - $lostAt < 86400) {
                $amber = true;
                $rs = $g('rt_rescan_state', '');
                $line .= '; file events were LOST at ' . date('H:i', $lostAt) . ' ('
                       . $g('rt_events_lost_why', 'unknown') . ')';
                if (preg_match('/^done (\d+) (\d+) (\d+)$/', $rs, $rm) && (int) $rm[1] >= $lostAt) {
                    $line .= ', and every watched folder was rescanned (' . number_format((int) $rm[3]) . ' changed file(s) checked)';
                } else {
                    $line .= '; the rescan has not finished, so recent files may not have been checked';
                }
            }
            $line .= '.';
        }
        return ['running' => $running, 'watched' => $watched, 'capped' => $capped, 'reason' => $reason,
                'accounts' => $acc, 'unwatched' => $unw, 'amber' => $amber, 'line' => $line,
                'total_dirs' => $total, 'percent' => $pct === null ? null : round($pct, 1),
                'highrisk_watched' => $hrOk, 'highrisk_total' => $hrAll];
    }

    /** 16.0 -> "16", 99.96 -> "99.9": never round a gap up to 100. */
    private static function pct(float $p): string
    {
        if ($p >= 100.0) { return '100'; }
        $f = floor($p * 10) / 10;
        return $f == floor($f) ? (string) (int) $f : number_format($f, 1);
    }
}

require_once __DIR__ . '/Quarantine.php';
require_once __DIR__ . '/QuarantineRestore.php';
require_once __DIR__ . '/RealTimeMonitor.php';
