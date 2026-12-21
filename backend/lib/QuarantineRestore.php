<?php

/* Pulls in what it calls rather than trusting the caller. This runs from the
 * CLI, and a missing require_once in a cron or CLI path is a fatal nobody
 * sees. require_once is idempotent and safe across the cycles these form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Verdicts.php';
// legacyQuarantineDirs(): a file quarantined before the rename, or
// before quarantine was relocated, is not under the active directory.
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/Quarantine.php';
require_once __DIR__ . '/AccountFiles.php';
// isDocroot(): what a file with no recorded mode gets depends on it.
require_once __DIR__ . '/Prevent.php';

/**
 * ServerScrub — putting quarantined files back.
 *
 * ── WHY THIS EXISTS ──────────────────────────────────────────────────────────
 *
 * On 10 Nov scan job 12457 quarantined 154,323 customer files in one run, from
 * a single third-party ClamAV signature:
 *
 *     {HEX}linux.ransom.sessionscribe.qtox.toxid.171.UNOFFICIAL   154,323
 *     {HEX}php.cmdshell.gifheader.400.UNOFFICIAL                        1
 *
 * across at least twelve unrelated accounts. 154,252 of them were `.md`:
 * README.md and CHANGELOG.md inside node_modules and vendor trees, matched by
 * a signature that looks for long hex strings — changelogs are full of git
 * SHAs. Not one .php, .js or .html. Plus 72 archives that are plausibly
 * customer backups.
 *
 * The product had no way to put any of it back. The CLI had status, sweep,
 * prune and move; `restoreFromQuarantine()` existed for ONE id, was reachable
 * only from an API route, reconstructed the quarantine path by guessing a date
 * directory instead of reading the path it had recorded, verified nothing,
 * restored no ownership, and returned a bare bool. So an operator facing a
 * false positive at scale had no supported path at all.
 *
 * ── THE RULES THIS FOLLOWS ───────────────────────────────────────────────────
 *
 * 1. SCOPED, ALWAYS. There is no "restore everything". The caller says which
 *    job, which signature, which account, which file — and anything outside
 *    that is not touched. A blanket restore would undo real detections along
 *    with the false ones, which is the mirror image of the fault it fixes.
 * 2. DRY RUN BY DEFAULT. run() moves nothing unless it is told to apply. The
 *    default answer to "restore 154,323 files" is a list, not an action.
 * 3. VERIFIED BEFORE MOVED. The quarantined copy is hashed against the hash
 *    recorded when it was taken, where one was recorded. A mismatch is
 *    reported and the file is left alone: restoring the wrong bytes over a
 *    customer's file is worse than leaving it in quarantine. Older records
 *    have only the hash from the detection, and the owner may have edited the
 *    file since: those are restored when the operator confirms it.
 * 4. NEVER OVERWRITES. A file that exists at the destination again means the
 *    customer, or their deployment, has put something there. Those are
 *    reported separately and skipped, never replaced.
 * 5. OWNERSHIP AND MODE. These are files in customer homes. Root writing them
 *    back as root:root would break the site a different way, so the owner and
 *    mode recorded at quarantine time are used — and where an older record has
 *    none, the owner is inferred from the directory the file is going back
 *    into, the mode is 644 or 600 (keepPrivate()), and the report says which
 *    of the two happened. Setuid, setgid, sticky and world-writable never come back.
 * 6. RESUMABLE AND BOUNDED. Restoring is one batch at a time, paging by id, and
 *    a restored row leaves the selection as it is processed — so an
 *    interrupted run is re-runnable and does no work twice. 154,323 files is
 *    not a single transaction.
 * 7. A REFUSAL IS KEPT, NOT FORGOTTEN. The reason goes on the finding, and
 *    the copy has no deadline from then on.
 * 8. NO BARE SUCCESS COUNT. Restored, skipped-with-reason, failed-with-reason,
 *    and examples of each.
 *
 * ── WHAT IT DELIBERATELY DOES NOT DO ─────────────────────────────────────────
 *
 * It does not stop the next scan quarantining the same files again. That is a
 * different decision with two different answers — clear the file (a verdict
 * per file) or suppress the signature (one row for all of them) — and quietly
 * choosing one on the operator's behalf would hide a hole in the defence. The
 * CLI says so in its output and names both.
 */

if (!defined('SG_ROOT')) { die('Direct access denied'); }

class QuarantineRestore
{
    /** Paths put back in this batch. @var string[] */
    private static $done = [];

    /** Rows per page. Big enough to be quick, small enough to interrupt. */
    const DEFAULT_BATCH = 500;

    /** The mode a restored file gets when nothing better was recorded: in a
     *  web folder, and everywhere else. See keepPrivate(). */
    /** SERV-8: the panel hashes one file per request, at most this big; larger goes to the CLI. */
    const PANEL_MAX_BYTES = 536870912;
    const FALLBACK_MODE = 0644;
    const PRIVATE_MODE  = 0600;

    /** No setuid, setgid, sticky or world-writable, whatever was recorded. */
    const MODE_MAX = 0775;

    private const PYTHON = ['/usr/bin/python3', '/usr/libexec/platform-python', '/usr/local/bin/python3'];

    /** Asked of the operator before an older record like that is restored. */
    const CHANGED = 'The file was changed after it was detected, so this copy is not the one that was checked. '
                  . 'Look at it before you restore it.';

    /** @var string[]|null test seam: interpreters to try */
    public static $interpreters = null;

    /** @var array{0:resource,1:resource,2:resource}|null the running helper */
    private static $helper = null;

    /** @var array<string,bool> folder => inside a document root */
    private static $web = [];

    /**
     * Build the WHERE clause for a scope.
     *
     * @param array<string,mixed> $scope job|signature|account|path|id
     * @return array{sql:string,args:array,desc:string}|array{error:string}
     */
    public static function selector(array $scope): array
    {
        /* Both spellings. Everything in this product writes 'quarantined'
         * with action_taken 'quarantine', and the live server's rows were
         * reported to me as status 'quarantine' -- almost certainly the pair
         * being read as one, but a recovery tool that silently matches
         * nothing is the last thing an operator needs at 2am, and accepting
         * the singular costs nothing because nothing writes it. */
        $where = ["status IN ('quarantined', 'quarantine')"];
        $args  = [];
        $desc  = [];

        /* NARROW SCOPES, counted separately from broad ones.
         *
         * Refusing an EMPTY scope is not enough, and that is what this did.
         * `--signature='*'` became `threat_name LIKE '%'` -- every quarantined
         * row, in every job, for every account, under every signature -- and
         * `--ext=md` alone is the same thing by another route: on job 12457
         * that is 154,252 files, which are the 30 Apr qTox ransom notes. One
         * command, no dry run needed, put a webshell back under a live
         * docroot and exited 0.
         *
         * So a wildcard or an extension may NARROW a restore and may not
         * define one. An operator reaching for restore during a live
         * ransomware event must not be one wildcard away from handing the
         * attacker's files back. 04aefc1 applies the same floor to a
         * suppression prefix, which only switches detection off; this path
         * writes attacker code onto a customer's disk. */
        $narrow = 0;

        if (!empty($scope['id'])) {
            // A list, because the narrowest possible scope -- "these exact
            // findings and nothing else" -- is the one a frightened operator
            // reaches for first.
            $ids = [];
            foreach (explode(',', (string) $scope['id']) as $raw) {
                $n = (int) trim($raw);
                if ($n > 0) { $ids[] = $n; }
            }
            if ($ids === []) {
                return ['error' => 'No usable finding id in: ' . $scope['id']];
            }
            $where[] = 'id IN (' . implode(',', array_fill(0, count($ids), '?')) . ')';
            $args    = array_merge($args, $ids);
            $narrow++;
            $desc[]  = count($ids) === 1
                ? 'finding #' . $ids[0]
                : count($ids) . ' named findings';
        }
        if (!empty($scope['job'])) {
            $where[] = 'scan_job_id = ?';
            $args[]  = (int) $scope['job'];
            $desc[]  = 'scan job ' . (int) $scope['job'];
            $narrow++;
        }
        if (!empty($scope['signature'])) {
            $sig = (string) $scope['signature'];
            /* A trailing * is the only wildcard, and it is explicit. ClamAV
             * signature names carry braces, dots and digits; letting a whole
             * LIKE pattern through would make `%` in a name mean something
             * nobody intended. */
            if (substr($sig, -1) === '*') {
                $bare = rtrim($sig, '*');
                /* The same eight-character floor as a suppression prefix.
                 * `--signature='*'` is a bare `LIKE '%'`: it matched every
                 * quarantined file on the server and restored a webshell to a
                 * live docroot. Six characters of "{HEX}" would reach a whole
                 * class of signatures. */
                if (mb_strlen($bare) < 8) {
                    return ['error' => 'A signature wildcard needs at least 8 '
                                     . 'characters before the *, or it matches '
                                     . 'every quarantined file on the server '
                                     . '-- including the real detections. Name '
                                     . 'the signature, or narrow the restore '
                                     . 'with --job=, --account= or --id=.'];
                }
                $where[] = 'threat_name LIKE ?';
                $args[]  = str_replace(['%', '_'], ['\%', '\_'], $bare) . '%';
                $desc[]  = 'signature starting "' . $bare . '"';
                /* Eight characters in, this names a signature FAMILY --
                 * undoing one bad feed's work across a server is what the
                 * wildcard is for -- so it counts as a scope. Shorter than
                 * that it was refused above. An extension never counts,
                 * because ".md" says nothing about what the file is. */
                $narrow++;
            } else {
                $where[] = 'threat_name = ?';
                $args[]  = $sig;
                $desc[]  = 'signature "' . $sig . '"';
                $narrow++;
            }
        }
        if (!empty($scope['account'])) {
            $user = (string) $scope['account'];
            if (!preg_match('/^[a-z0-9][a-z0-9_.-]{0,31}$/i', $user)) {
                return ['error' => 'Not a username: ' . $user];
            }
            // cpanel_user is recorded per finding, but it was added later, so
            // the path is checked as well or an older row would be missed.
            $where[] = '(cpanel_user = ? OR file_path LIKE ?)';
            $args[]  = $user;
            $args[]  = '/home/' . $user . '/%';
            $desc[]  = 'account ' . $user;
            $narrow++;
        }
        if (!empty($scope['ext'])) {
            /* THE 72 THAT MATTER. Of job 12457's 154,323 files, 154,252 are
             * markdown inside node_modules and vendor trees -- documentation,
             * breaking nothing -- and 72 are archives (34 .tar, 34 .gz, 4
             * .zip) which are plausibly a customer's own backups. Those are
             * the ones to hand back first, and an extension is how an operator
             * says so without composing a list of 72 ids. */
            $exts = [];
            foreach (explode(',', (string) $scope['ext']) as $raw) {
                $e = strtolower(ltrim(trim($raw), '.'));
                if ($e === '' || !preg_match('/^[a-z0-9]{1,16}$/', $e)) { continue; }
                $exts[] = $e;
            }
            if ($exts === []) {
                return ['error' => 'No usable extension in: ' . $scope['ext']];
            }
            $parts = [];
            foreach ($exts as $e) {
                // LOWER() both sides: README.MD and readme.md are the same
                // file to an operator naming an extension.
                $parts[] = 'LOWER(file_path) LIKE ?';
                $args[]  = '%.' . $e;
            }
            $where[] = '(' . implode(' OR ', $parts) . ')';
            $desc[]  = 'extension ' . implode('/', $exts);
        }
        if (!empty($scope['path'])) {
            $p = (string) $scope['path'];
            if ($p === '' || $p[0] !== '/') {
                return ['error' => 'A path must be absolute: ' . $p];
            }
            $where[] = 'file_path = ?';
            $args[]  = $p;
            $desc[]  = $p;
            $narrow++;
        }

        if ($desc === []) {
            return ['error' => 'Refusing to restore without a scope. Name a job '
                             . '(--job=), a signature (--signature=), an account '
                             . '(--account=), a path (--path=) or a finding '
                             . '(--id=). "Everything" would put real detections '
                             . 'back as well as false ones.'];
        }

        /* A broad matcher on its own is "everything" wearing a scope. It
         * passed the check above because it produced a description. */
        if ($narrow === 0) {
            return ['error' => 'Refusing to restore on ' . implode(' + ', $desc)
                             . ' alone: that matches every quarantined file on '
                             . 'the server, in every job, for every account. A '
                             . 'wildcard signature or an extension narrows a '
                             . 'restore; it cannot define one. Add --job=, '
                             . '--account=, --path= or --id=.'];
        }

        return ['sql' => implode(' AND ', $where), 'args' => $args,
                'desc' => implode(' + ', $desc)];
    }

    /** How many findings a scope covers, and how many bytes they hold. */
    public static function count(array $scope): array
    {
        $sel = self::selector($scope);
        if (isset($sel['error'])) { return $sel; }
        $row = Database::fetchOne(
            'SELECT COUNT(*) AS c, COALESCE(SUM(size),0) AS b FROM threats WHERE ' . $sel['sql'],
            $sel['args']
        );
        return ['count' => (int) ($row['c'] ?? 0), 'bytes' => (int) ($row['b'] ?? 0),
                'desc'  => $sel['desc']];
    }

    /**
     * What a scope is made of, so an operator can sanity-check it before
     * moving 154,323 files: the signatures, the accounts and the extensions.
     */
    public static function breakdown(array $scope, int $top = 8): array
    {
        $sel = self::selector($scope);
        if (isset($sel['error'])) { return $sel; }

        $bySig = Database::fetchAll(
            'SELECT threat_name AS k, COUNT(*) AS c FROM threats WHERE ' . $sel['sql']
          . ' GROUP BY threat_name ORDER BY c DESC LIMIT ' . (int) $top, $sel['args']);
        $byUser = Database::fetchAll(
            'SELECT COALESCE(NULLIF(cpanel_user, \'\'), \'(unknown)\') AS k, COUNT(*) AS c '
          . 'FROM threats WHERE ' . $sel['sql']
          . ' GROUP BY k ORDER BY c DESC LIMIT ' . (int) $top, $sel['args']);

        /* Extensions are counted in PHP: SQLite has no right-of-last-dot
         * function, and the alternative is a LIKE per extension guessed in
         * advance. Bounded by the same page size as everything else. */
        $ext = [];
        $rows = Database::fetchAll(
            'SELECT file_path FROM threats WHERE ' . $sel['sql'] . ' LIMIT 200000', $sel['args']);
        foreach ($rows as $r) {
            $e = strtolower((string) pathinfo((string) $r['file_path'], PATHINFO_EXTENSION));
            if ($e === '') { $e = '(none)'; }
            $ext[$e] = ($ext[$e] ?? 0) + 1;
        }
        arsort($ext);

        return ['signatures' => $bySig, 'accounts' => $byUser,
                'extensions' => array_slice($ext, 0, $top, true)];
    }

    /**
     * Restore the files a scope covers.
     *
     * @param array<string,mixed> $scope see selector()
     * @param array{apply?:bool,limit?:int,batch?:int,mode?:int,by?:string,
     *              keep_flagged?:bool,accept_changed?:bool} $opts
     *
     * An operator's restore records the bytes as not malware (Verdicts), which
     * also forgets what was learned from them; keep_flagged puts the file back
     * without that. 4.40.3 learned WP Toolkit's sign-in, and a restore without
     * a verdict was undone by the next scan, on every site, every time.
     * @return array<string,mixed>
     */
    public static function run(array $scope, array $opts = []): array
    {
        $sel = self::selector($scope);
        if (isset($sel['error'])) { return ['success' => false, 'error' => $sel['error']]; }

        $apply  = !empty($opts['apply']);
        $limit  = max(0, (int) ($opts['limit'] ?? 0));
        $batch  = max(1, min(5000, (int) ($opts['batch'] ?? self::DEFAULT_BATCH)));
        $by     = mb_substr(trim((string) ($opts['by'] ?? 'cli')), 0, 64);
        $clear  = empty($opts['keep_flagged']);
        $mode   = isset($opts['mode']) ? (int) $opts['mode'] : null;
        $yes    = !empty($opts['accept_changed']);

        $total = self::count($scope);
        $out = self::report(!$apply, (string) $sel['desc'], (int) ($total['count'] ?? 0));

        $lastId = 0;
        self::$done = [];
        while (true) {
            if ($limit > 0 && $out['considered'] >= $limit) { break; }

            $take = $batch;
            if ($limit > 0) { $take = min($take, $limit - $out['considered']); }

            /* Paged by id rather than OFFSET. A row that cannot be restored
             * stays 'quarantined' and would be selected again for ever by an
             * OFFSET-free query; paging past it means one pass does one pass,
             * and a re-run after an interruption picks up where this stopped
             * because restored rows leave the selection. */
            $rows = Database::fetchAll(
                'SELECT * FROM threats WHERE ' . $sel['sql'] . ' AND id > ?'
              . ' ORDER BY id LIMIT ' . (int) $take,
                array_merge($sel['args'], [$lastId])
            );
            if ($rows === []) { break; }

            foreach ($rows as $row) {
                $lastId = (int) $row['id'];
                $out['considered']++;
                self::one($row, $apply, $mode, $by, $clear, $yes, $out);
            }
            // Once per batch, not once per file.
            AccountFiles::tidyNotes(self::$done);
            self::$done = [];
            self::endHelper();

            if ($apply) {
                Logger::info('quarantine restore: ' . $out['restored'] . ' restored, '
                             . array_sum($out['skipped']) . ' skipped, '
                             . array_sum($out['failed']) . ' failed (scope: '
                             . $sel['desc'] . ')');
            }
        }

        $after = self::count($scope);
        $out['remaining'] = (int) ($after['count'] ?? 0);

        if ($apply) {
            Logger::event('quarantine_restored', 'medium', '', '',
                'Restored ' . $out['restored'] . ' file(s) from quarantine (scope: '
                . $sel['desc'] . '; ' . array_sum($out['skipped']) . ' skipped, '
                . array_sum($out['failed']) . ' failed)');
        }
        return $out;
    }

    /** @return array<string,mixed> an empty report */
    private static function report(bool $dry, string $desc, int $matched): array
    {
        return [
            'success'    => true,
            'dry_run'    => $dry,
            'scope'      => $desc,
            'matched'    => $matched,
            'considered' => 0,
            'restored'   => 0,
            'bytes'      => 0,
            'skipped'    => [],
            'failed'     => [],
            'examples'   => ['restored' => [], 'skipped' => [], 'failed' => []],
            'ownership'  => ['from_record' => 0, 'inferred' => 0, 'not_changed' => 0],
            'default_mode' => 0,
            // Would be restored with accept_changed.
            'confirm'    => 0,
            'verdicts'   => 0,
        ];
    }

    /**
     * The Restore button: one finding, by its id, and why not when it was not.
     *
     * The same steps as a bulk restore. It had its own, a bare rename(), and
     * every file came back with the 0600 that quarantine gives its copies, so
     * pictures and style sheets answered 403. Unlike run() it does not ask for
     * the status: a finding marked not malware can still hold its copy.
     *
     * 'confirm' => 'changed' means: ask the operator, then call again with
     * $acceptChanged.
     *
     * @return array{success:bool,error?:string,confirm?:string}
     */
    public static function byId(int $id, string $by = 'panel', bool $acceptChanged = false): array
    {
        $row = Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]);
        if (!$row) { return ['success' => false, 'error' => 'Threat ' . $id . ' not found.']; }
        $out = self::report(false, 'id ' . $id, 1);
        self::$done = [];
        // SERV-8 bound: the panel hashes one file per request; above 512 MB it
        // hands over to the CLI, which checks it the same way.
        if ($by === 'panel') {
            $why = '';
            $src = self::quarantinedCopy($row, $why);
            if ($src !== null && (int) (@filesize($src) ?: 0) > self::PANEL_MAX_BYTES) {
                return ['success' => false, 'error' => 'Not restored here: the file is larger than 512 MB. Run on the server: '
                        . 'serverscrub quarantine restore --id=' . $id . ' --apply'];
            }
        }
        // The panel's Restore is an operator's decision, as on the CLI.
        self::one($row, true, null, $by, true, $acceptChanged, $out);
        self::endHelper();
        AccountFiles::tidyNotes(self::$done);
        self::$done = [];
        if ($out['confirm'] > 0) { return ['success' => false, 'confirm' => 'changed', 'error' => self::CHANGED]; }
        if ($out['restored'] !== 1) {
            return ['success' => false, 'error' => 'Not restored: ' . (string) (array_keys($out['failed'] + $out['skipped'])[0] ?? 'unknown reason')];
        }
        Logger::event('quarantine_restored', 'medium', '', (string) $row['file_path'], 'Restored from quarantine by ' . $by);
        // SERV-8 R5-R7: a restore that is not the whole story says so.
        $notes = [];
        if ($out['ownership']['not_changed'] > 0) {
            $notes[] = 'its owner or mode could not be set, so the site may not be able to read it';
        } elseif ($out['ownership']['inferred'] > 0 || $out['default_mode'] > 0) {
            $notes[] = 'no owner or mode was recorded, so they were inferred (the folder\'s owner, mode 0644)';
        }
        if (!empty($out['unchecked'])) {
            $notes[] = 'no hash was recorded, so the copy could not be checked';
        }
        return $notes
            ? ['success' => true, 'partial' => $out['ownership']['not_changed'] > 0,
               'warning' => 'Restored, but ' . implode('; ', $notes) . '.']
            : ['success' => true];
    }

    /**
     * One file. Appends to the report rather than returning, so the caller's
     * counters and the reasons stay in one shape.
     */
    private static function one(array $row, bool $apply, ?int $modeOverride,
                                string $by, bool $clear, bool $acceptChanged, array &$out): void
    {
        // Why not, in the report and, when it was asked for in earnest, on the finding.
        $no = static function (string $bucket, string $why) use ($row, $apply, &$out): void {
            self::tally($out, $bucket, $why, (string) $row['file_path']);
            if ($apply) { self::noteRefusal((int) $row['id'], $why); }
        };
        $dest = (string) $row['file_path'];
        $lookWhy = '';
        $src  = self::quarantinedCopy($row, $lookWhy);

        if ($src === null) {
            if ($lookWhy !== '') { $no('skipped', $lookWhy); return; }
            self::tally($out, 'skipped',
                        'the quarantined copy is not on disk any more', $dest);
            return;
        }
        if (is_link($src)) {
            // What it points to is not what was taken.
            $no('failed', 'the quarantined copy is a symbolic link');
            return;
        }
        if (file_exists($dest) || is_link($dest)) {
            // The customer, or a deployment, has put something there since.
            $no('skipped', 'a file already exists at the original path');
            return;
        }
        $dir = dirname($dest);
        if (!is_dir($dir)) {
            // Not created: re-making a directory tree that has been deleted is
            // a different decision, and one an operator should take knowingly.
            $no('skipped', 'the original directory no longer exists');
            return;
        }
        // Where it is written: the path with every link in it worked out.
        $real = self::realPlace($row, $dest, $why);
        if ($real === null) {
            $no('skipped', $why);
            return;
        }

        $taken  = strtolower(trim((string) ($row['quarantine_hash'] ?? '')));
        $wanted = $taken !== '' ? $taken : strtolower(trim((string) ($row['hash'] ?? '')));
        $actual = '';
        if ($wanted === '') { $out['unchecked'] = ($out['unchecked'] ?? 0) + 1; }
        if ($wanted !== '') {
            $actual = strtolower((string) (@hash_file('sha256', $src) ?: ''));
            // With only the hash from the detection, the difference may be the
            // owner's own edit: the operator decides.
            if ($actual !== $wanted && ($actual === '' || $taken !== '' || !$acceptChanged)) {
                $no('failed', 'the quarantined copy does not match the hash recorded when it was taken');
                if ($actual !== '' && $taken === '') {
                    $out['confirm']++;
                    if ($apply) { self::noteRefusal((int) $row['id'], self::CHANGED); }
                }
                return;
            }
        }

        $size = (int) (@filesize($src) ?: 0);

        if (!$apply) {
            self::tally($out, 'restored', '', $dest);
            $out['bytes'] += $size;
            return;
        }

        $id = self::applyOwnership($row, $real, $modeOverride);
        $r  = self::move($src, $real, ['uid' => $id['uid'], 'gid' => $id['gid'], 'mode' => $id['mode']], $actual);
        if (empty($r['ok'])) {
            // The helper looks again, at the moment it writes.
            $skip = in_array($r['code'] ?? '', ['exists', 'gone', 'link'], true);
            $no($skip ? 'skipped' : 'failed', $skip ? (string) $r['error']
                : 'the file could not be moved back (' . ($r['error'] ?? 'no reason given') . ')');
            return;
        }
        clearstatcache(true, $dest);
        if (!$id['mode_recorded']) { $out['default_mode']++; }
        if (empty($r['owner']) || empty($r['mode'])) {
            // Not a failure of the restore -- the file is back -- but it is not
            // silent either: a file in a customer's home owned by root is a
            // site that breaks in a new way.
            $out['ownership']['not_changed']++;
            Logger::warn('quarantine restore: restored ' . $dest . ' but could not set its '
                         . (empty($r['owner']) ? 'owner' : 'mode'));
        } else {
            $out['ownership'][$id['recorded'] ? 'from_record' : 'inferred']++;
        }
        Database::query(
            // SERV-8 R10: the old copy's path, time and deadline go, so a
            // second quarantine of this finding starts a new clock.
            "UPDATE threats SET status='restored', restore_refused=NULL, resolved_at=?,"
          . " quarantine_path=NULL, quarantined_at=NULL, quarantine_expires_at=NULL,"
          . " action_taken=? WHERE id=?",
            [time(), 'restored from quarantine by ' . $by, (int) $row['id']]
        );

        if ($clear) {
            // The file is at its original path again and hashes the same, so
            // this records "these bytes at this path are not malware" and the
            // next scan leaves it alone.
            $v = Verdicts::clearThreat((int) $row['id'],
                                       'restored from quarantine', $by);
            if (!empty($v['success'])) {
                $out['verdicts']++;
                // The row stays the record of the restore, and says what else it did.
                Database::query("UPDATE threats SET status='restored', action_taken=? WHERE id=?",
                    ['restored from quarantine by ' . $by . '; marked not malware', (int) $row['id']]);
            }
        }

        self::tally($out, 'restored', '', $dest);
        $out['bytes'] += $size;
        self::$done[] = $dest;
    }

    /**
     * Where the quarantined copy actually is, or null.
     *
     * quarantine_path is authoritative. The legacy guess below is for rows
     * written before that column existed — and it is a guess, which is why
     * restoreFromQuarantine() used to fail silently on anything whose
     * resolved_at landed on a different day from the directory it was written
     * into.
     */
    private static function quarantinedCopy(array $row, ?string &$why = null): ?string
    {
        $why = '';
        $p = trim((string) ($row['quarantine_path'] ?? ''));
        if ($p !== '' && is_file($p)) { return $p; }

        // SERV-8 R2: by its exact name in ANY dated directory of the active
        // and legacy quarantines (bounded by Quarantine::dirs()), not only
        // the day of resolved_at, which the sweep rewrites. Two candidates:
        // refuse rather than guess.
        $c = Quarantine::copiesOf($row);
        if (count($c['files']) === 1) { return $c['files'][0]; }
        if (count($c['files']) > 1 || count($c['unsure']) > 1) {
            $why = 'more than one quarantined copy matches this finding ('
                 . (count($c['files']) + count($c['unsure'])) . '); restore it by hand from: '
                 . implode(', ', array_slice(array_merge($c['files'], $c['unsure']), 0, 3));
            return null;
        }
        if (count($c['unsure']) === 1) { return $c['unsure'][0]; }
        if (!$c['complete']) {
            $why = 'the quarantine is not available: a quarantine directory could not be read';
        }

        $when = (int) ($row['resolved_at'] ?? 0) ?: (int) ($row['detected_at'] ?? 0);
        $name = basename((string) $row['file_path']) . '_' . (int) $row['id'] . '.quarantine';

        /* The active directory, then the legacy ones. A file quarantined
         * before the product was renamed, or before an operator relocated
         * quarantine, is not under the current path -- `quarantine status`
         * reports /home/.sentinel-gate/quarantine for exactly that reason. A
         * restore that looked only at the active directory would report those
         * files as "not on disk any more" when they are sitting there. */
        $bases = array_merge([Database::storagePath('quarantine')],
                             Scanner::legacyQuarantineDirs());
        foreach ($bases as $base) {
            foreach ([$when, $when - 86400, $when + 86400] as $t) {
                if ($t <= 0) { continue; }
                $cand = rtrim($base, '/') . '/' . date('Y-m-d', $t) . '/' . $name;
                if (is_file($cand)) { return $cand; }
            }
        }
        return null;
    }

    /**
     * Everywhere quarantinedCopy() will look, for the report.
     *
     * Printed by the CLI, so "the quarantined copy is not on disk any more"
     * can be read as "and here is where it looked" rather than taken on
     * trust.
     *
     * @return string[]
     */
    public static function searchedDirs(): array
    {
        return array_values(array_unique(array_merge(
            [Database::storagePath('quarantine')], Scanner::legacyQuarantineDirs())));
    }

    /**
     * Move the file back, with its owner and mode already on it.
     *
     * The folder belongs to the account and this runs as root, so on a server
     * the work is done by daemon/restore_file.py, which can open a folder and
     * stay in it. PHP can only name a path, and what a path leads to can be
     * changed between a check and the write. If the helper cannot run, nothing
     * is moved and the reason is given.
     *
     * @param array{uid:?int,gid:?int,mode:int} $id
     * @return array{ok:bool,code?:string,error?:string,owner?:bool,mode?:bool}
     */
    private static function move(string $src, string $dest, array $id, string $hash): array
    {
        if (DIRECTORY_SEPARATOR === '/') {
            return self::ask(['src' => base64_encode($src), 'dest' => base64_encode($dest), 'hash' => $hash] + $id);
        }
        // A developer's Windows machine: no owners, no modes, no root.
        return @rename($src, $dest) ? ['ok' => true, 'owner' => true, 'mode' => true]
            : ['ok' => false, 'code' => 'failed', 'error' => self::lastError()];
    }

    /**
     * One request to the helper. It is started once per run and answers one
     * line per file, so a large restore does not start a process for each.
     *
     * @return array<string,mixed>
     */
    private static function ask(array $req): array
    {
        $no = static function (string $why): array { return ['ok' => false, 'code' => 'failed', 'error' => $why]; };
        if (self::$helper === null) {
            if (!function_exists('proc_open')) { return $no('proc_open is not available'); }
            $py = '';
            foreach (self::$interpreters ?? self::PYTHON as $p) {
                if (@is_executable($p)) { $py = $p; break; }
            }
            if ($py === '') { return $no('python3 was not found'); }
            $proc = @proc_open([$py, '-I', '-S', '-B', dirname(__DIR__) . '/daemon/restore_file.py'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']],
                $pipes, '/', ['PATH' => '/usr/bin:/bin', 'LC_ALL' => 'C']);
            if (!is_resource($proc)) { return $no('the restore helper could not be started'); }
            self::$helper = [$proc, $pipes[0], $pipes[1]];
        }
        $line = json_encode($req) . "\n";
        $r = @fwrite(self::$helper[1], $line) === strlen($line)
            ? json_decode((string) fgets(self::$helper[2]), true) : null;
        if (is_array($r)) { return $r; }
        self::endHelper();
        return $no('the restore helper gave no answer');
    }

    private static function endHelper(): void
    {
        if (self::$helper === null) { return; }
        [$proc, $in, $out] = self::$helper;
        self::$helper = null;
        fclose($in);
        fclose($out);
        proc_close($proc);
    }

    /**
     * The owner, group and mode a file goes back with. Decided here, set by
     * move() before the file can be seen at its path.
     *
     * prev_mode, orig_uid and orig_gid are recorded at quarantine time. Older
     * rows — including every one of the 154,323 from job 12457 — have none, so
     * the owner is taken from the directory the file is going back into, which
     * in a customer's home is the account that owns the site, and the mode
     * is 644, or 600 where keepPrivate() says so. The report says which of the two was used, because
     * "restored" with the wrong owner is a different kind of broken and the
     * operator has to know which files to look at.
     *
     * @return array{uid:?int,gid:?int,mode:int,recorded:bool,mode_recorded:bool}
     */
    private static function applyOwnership(array $row, string $dest, ?int $modeOverride): array
    {
        $num = static function ($v, int $min, int $max): ?int {
            $n = filter_var($v, FILTER_VALIDATE_INT, ['options' => ['min_range' => $min, 'max_range' => $max]]);
            return $n === false ? null : $n;
        };
        $uid = $num($row['orig_uid'] ?? null, 0, 4294967294);
        $gid = $num($row['orig_gid'] ?? null, 0, 4294967294);
        // 0000 is what this product sets on a file it disables, never a record.
        $mode = $modeOverride ?? $num($row['prev_mode'] ?? null, 1, 07777);
        $out = ['recorded' => $uid !== null || $mode !== null, 'mode_recorded' => $mode !== null];

        if ($uid === null || $gid === null) {
            $st = @stat(dirname($dest));
            if (is_array($st)) {
                $uid = $uid ?? (int) $st['uid'];
                $gid = $gid ?? (int) $st['gid'];
            }
        }
        return $out + ['uid' => $uid, 'gid' => $gid,
                       'mode' => ($mode ?? (self::keepPrivate((string) $row['file_path'], $dest) ? self::PRIVATE_MODE : self::FALLBACK_MODE)) & self::MODE_MAX];
    }

    /**
     * For a file whose own mode was never recorded: 600 instead of 644?
     *
     * FALLBACK_MODE inside a web folder, because the web server runs as
     * another user and answers 403 for a picture it cannot read. PRIVATE_MODE
     * for a file that holds passwords, and for anything outside a web folder,
     * where nothing but the account needs it.
     */
    private static function keepPrivate(string $path, string $real): bool
    {
        return self::holdsCredentials(basename($path)) || (!self::inWebFolder($path) && !self::inWebFolder($real));
    }

    /**
     * Does a file of this name hold passwords or keys? Copies count
     * (wp-config.php.bak, configuration_old.php, .env.save). A PHP file works
     * at 600 too, so when in doubt the answer is yes; a picture or a script
     * for the browser does not, so those are never matched by a part of their
     * name. .htpasswd is left out: the web server itself has to read it.
     */
    private static function holdsCredentials(string $name): bool
    {
        $n = strtolower($name);
        if (strpos($n, '.env') === 0) { return true; }
        if (preg_match('/\.(?:png|jpe?g|gif|webp|avif|svg|ico|css|m?js|map|woff2?|ttf|otf|eot|mp4|webm|mp3)$/D', $n)) { return false; }
        if (strpos($n, 'wp-config') !== false || preg_match('/\.env(?![a-z0-9])/', $n)
            || preg_match('/\.(?:pem|key|p12|pfx|ppk|sql|sql\.(?:gz|bz2|xz|zip))$/D', $n) || in_array($n, ['local.xml', 'appsettings.json'], true)
            || preg_match('/^(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.my\.cnf|\.pgpass|\.netrc|\.npmrc|\.git-credentials|auth\.json|credentials.*)/', $n)) {
            return true;
        }
        return (bool) preg_match('/(?<![a-z0-9])(?:configuration|configure|localsettings|settings|config|database|dbconfig|db|conn|env|parameters|secrets|credentials)'
            . '(?:[ ._()-]*(?:inc|old|bak|backup|copy|orig|original|save|saved|new|local|default|dist|production|prod|live|staging|development|dev|\d+))*'
            . '[ )]*\.(?:php\d?|phtml|inc|ini|ya?ml)/', $n);
    }

    /** Is this path inside a site's document root? Remembered per folder. */
    private static function inWebFolder(string $path): bool
    {
        $dir = dirname(str_replace('\\', '/', $path));
        if (isset(self::$web[$dir])) { return self::$web[$dir]; }
        if (count(self::$web) >= 5000) { self::$web = []; }
        $web = (bool) preg_match('#/(?:public_html|www|htdocs|httpdocs)(?:/|$)#D', $dir);
        for ($d = $dir, $i = 0; !$web && $i < 40 && strlen($d) > 1 && $d !== dirname($d); $i++, $d = dirname($d)) {
            $web = Prevent::isDocroot($d);
        }
        return self::$web[$dir] = $web;
    }

    /**
     * The path a file goes back to, with no link left in it, or null and why.
     *
     * A site may well live behind a link: the administrator's, to another
     * disk, or the account's own. A link the account made must lead somewhere
     * in its own home, or root would write there for it. And where the file
     * really was is known for newer records: the path must still lead there,
     * so a folder swapped for a link since is refused.
     */
    private static function realPlace(array $row, string $dest, ?string &$why): ?string
    {
        $why = '';
        if (DIRECTORY_SEPARATOR !== '/') { return $dest; }
        $bad = 'a folder in the original path is a link or not a folder';
        $r = self::resolve(dirname($dest));
        if ($r === null) { $why = $bad; return null; }
        $real = rtrim($r['dir'], '/') . '/' . basename($dest);
        $was  = (string) ($row['orig_real'] ?? '');
        if ($was !== '' && $was !== $real) {
            $why = $bad . ', and it leads somewhere else than when the file was taken';
            return null;
        }
        foreach ($r['owners'] as $uid) {
            $home = self::homeOf($dest, $uid);
            if ($home === null || strpos($r['dir'] . '/', $home . '/') !== 0) {
                $why = $bad . ': a link made by the account leads outside its home';
                return null;
            }
        }
        return $real;
    }

    /**
     * Follow a path from / down, one name at a time. 'owners' is who made the
     * links on the way, root left out. Null when it ends nowhere or in a circle.
     *
     * @return array{dir:string,owners:int[]}|null
     */
    private static function resolve(string $dir): ?array
    {
        clearstatcache(true);
        $todo = array_reverse(explode('/', $dir));
        $at = '';
        $owners = [];
        $hops = 0;
        while ($todo) {
            $n = (string) array_pop($todo);
            if ($n === '' || $n === '.') { continue; }
            if ($n === '..') { $at = (string) substr($at, 0, (int) strrpos($at, '/')); continue; }
            $st = @lstat("$at/$n");
            if (!is_array($st)) { return null; }
            if (($st['mode'] & 0170000) !== 0120000) { $at .= '/' . $n; continue; }
            $to = @readlink("$at/$n");
            if ($to === false || $to === '' || ++$hops > 40) { return null; }
            if ((int) $st['uid'] !== 0) { $owners[(int) $st['uid']] = (int) $st['uid']; }
            if ($to[0] === '/') { $at = ''; }
            foreach (array_reverse(explode('/', $to)) as $x) { $todo[] = $x; }
        }
        return ['dir' => $at === '' ? '/' : $at, 'owners' => array_values($owners)];
    }

    /** The home a link made by this user must stay in: the one $path is in, else the user's. It must be theirs. */
    private static function homeOf(string $path, int $uid): ?string
    {
        if (preg_match('#^(/(?:usr/)?home\d*/[^/]+)/#', $path, $m)) { $h = $m[1]; }
        else { $h = function_exists('posix_getpwuid') ? (string) (@posix_getpwuid($uid)['dir'] ?? '') : ''; }
        $h = $h === '' ? false : @realpath($h);
        return $h !== false && $h !== '/' && @fileowner($h) === $uid ? $h : null;
    }

    /** A restore that was asked for and refused: why, on the finding, and no deadline for its copy. */
    public static function noteRefusal(int $id, string $why): void
    {
        Database::query("UPDATE threats SET restore_refused=?, quarantine_expires_at=NULL WHERE id=? AND status='quarantined'",
                        [mb_substr($why, 0, 500), $id]);
    }

    /** @param array<string,mixed> $out */
    private static function tally(array &$out, string $bucket, string $reason,
                                  string $path): void
    {
        if ($bucket === 'restored') {
            $out['restored']++;
            if (count($out['examples']['restored']) < 5) {
                $out['examples']['restored'][] = $path;
            }
            return;
        }
        $out[$bucket][$reason] = ($out[$bucket][$reason] ?? 0) + 1;
        if (!isset($out['examples'][$bucket][$reason])) {
            $out['examples'][$bucket][$reason] = [];
        }
        if (count($out['examples'][$bucket][$reason]) < 3) {
            $out['examples'][$bucket][$reason][] = $path;
        }
    }

    private static function lastError(): string
    {
        $e = error_get_last();
        return $e === null ? 'no error reported' : (string) $e['message'];
    }
}
