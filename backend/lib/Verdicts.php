<?php
/**
 * Operator verdicts on findings: "this is not malware".
 *
 * WHY THIS IS NOT AN EXCLUSION
 * ---------------------------
 * An exclusion is a path rule. Once /opt/ai-bolit/ is excluded the scanner
 * never looks inside it again, so a backdoor dropped there next week is
 * invisible forever. That is a permanent blind spot bought to silence five
 * rows in a table, and it is the wrong trade on a shared host.
 *
 * A verdict is a judgement about ONE FILE AS IT IS RIGHT NOW, keyed on
 * (file_path, sha256). The file is still opened, still read, still matched
 * against every signature on every scan. All the verdict does is suppress the
 * REPORT when the bytes are byte-for-byte the ones the operator already looked
 * at and cleared.
 *
 * The moment those bytes change the hash changes, no verdict matches, and the
 * file is reported again at full severity. Replacing a cleared
 * /opt/ai-bolit/procu2.php with a shell does not inherit its clearance.
 *
 * Consequences of that design, all deliberate:
 *
 *   - A verdict cannot be created without a readable file to hash. There is no
 *     such thing as a verdict on a path. Refusing is correct: a verdict with an
 *     empty hash would match whatever later appeared at that path, which is an
 *     exclusion wearing a different hat.
 *
 *   - A legitimate vendor UPDATE re-flags the file. That is not a defect. A new
 *     ai-bolit release is new code nobody has read yet, and one click clears it
 *     again.
 *
 *   - Verdicts are per-path, and carry to the SAME PLACE on another site.
 *     What makes a file benign is partly where it lives -- the basis of the
 *     drop-in detection in Heuristics -- so the same bytes somewhere else are
 *     judged again. But "the same place" is the place within a site, not the
 *     account name: GoDaddy's SSO mu-plugin (wp-content/mu-plugins/sso.php)
 *     was cleared on three sites and reported again on a fourth with the same
 *     hash (prod, 16 Dec 2026). A verdict now covers the same sha256 at the
 *     same site-relative path (from wp-content/, wp-admin/ or wp-includes/,
 *     else from the account's home), under any /homeN/<user>/. Never outside
 *     /homeN, never by hash alone.
 */

declare(strict_types=1);


/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/LearnedSignatures.php';
require_once __DIR__ . '/LinkWatch.php';

class Verdicts
{
    /** Only ever this one verdict today; the column exists so other verdicts
     *  can be added later without a migration. */
    public const NOT_MALWARE = 'not_malware';

    /** A sha256 and nothing else. Guards against '', '0', 'null', truncation. */
    private const SHA256_RE = '/^[a-f0-9]{64}$/';

    // -- Reading -------------------------------------------------------------

    /**
     * Has the operator already cleared exactly these bytes at exactly this path?
     *
     * Both arguments must be present and the hash must be a real sha256. A null
     * or malformed hash returns false: it must never be possible for a FAILED
     * hash to read as "cleared", because that would turn an unreadable file
     * into a silently trusted one.
     */
    /** Largest file whose content clearThreat() reads to forget learned shapes. */
    public const CONTENT_MAX = 4194304;

    public static function isCleared(string $path, ?string $hash): bool
    {
        return self::covering($path, $hash) !== null || self::markedFinding($path, $hash) !== null;
    }

    /**
     * A finding on these bytes at this path already closed as not malware,
     * with no verdict row: set by hand in the database, or by an older build
     * (SERV-206: a Loginizer file marked that way was raised again twice in
     * four hours). Its id, or null. Same path only; never carried to a copy.
     * Not a row closed BY a verdict: a verdict withdrawn must stop counting.
     */
    public static function markedFinding(string $path, ?string $hash): ?int
    {
        $path = trim($path);
        $hash = strtolower(trim((string) $hash));
        if ($path === '' || !preg_match(self::SHA256_RE, $hash)) {
            return null;
        }
        $r = Database::fetchOne(
            "SELECT id FROM threats WHERE status = 'not_malware' AND file_path = ? AND lower(hash) = ?
               AND COALESCE(action_taken, '') <> 'marked not malware'
               AND COALESCE(detail, '') NOT LIKE 'Left in place: an operator marked these bytes not malware%' LIMIT 1",
            [$path, $hash]
        );
        return $r ? (int) $r['id'] : null;
    }

    /** The verdict row covering these bytes, for explaining a suppression. */
    public static function covering(string $path, ?string $hash): ?array
    {
        $path = trim($path);
        $hash = strtolower(trim((string) $hash));
        if ($path === '' || !preg_match(self::SHA256_RE, $hash)) {
            return null;
        }
        $row = Database::fetchOne(
            'SELECT * FROM file_verdicts WHERE file_path = ? AND sha256 = ? LIMIT 1',
            [$path, $hash]
        );
        if ($row) {
            return $row;
        }
        // The same bytes at the same place on another site (see the header).
        $rel = self::siteRelative($path);
        if ($rel === null) {
            return null;
        }
        $rows = Database::fetchAll(
            "SELECT * FROM file_verdicts WHERE sha256 = ? AND verdict = 'not_malware' ORDER BY id LIMIT 500",
            [$hash]
        );
        foreach ($rows as $r) {
            if (self::siteRelative((string) $r['file_path']) === $rel) {
                $r['carried_from'] = $r['file_path'];
                return $r;
            }
        }
        return null;
    }

    /**
     * Where a file sits within its site: from wp-content/, wp-admin/ or
     * wp-includes/ when the path has one, else relative to the account's home.
     * Null outside /homeN/<user>/ -- a verdict never carries there.
     * Mirrored by site_relative() in backend/daemon/monitor.py.
     */
    public static function siteRelative(string $path): ?string
    {
        $path = str_replace('\\', '/', trim($path));
        if (strpos($path, '/../') !== false || strpos($path, '/./') !== false) {
            return null;
        }
        if (!preg_match('#^/home\d*/[^/]+/(.+)$#', $path, $m)) {
            return null;
        }
        $rest = $m[1];
        if (preg_match('#(?:^|/)((?:wp-content|wp-admin|wp-includes)/.+)$#', $rest, $w)) {
            return $w[1];
        }
        return $rest;
    }

    /**
     * Every verdict, newest first, annotated with what the file looks like NOW.
     *
     * `drifted` is the field that matters: the file at that path no longer
     * hashes to the cleared value, so the verdict is dormant and the file is
     * being reported again. The operator needs to see that, because a dormant
     * verdict looks identical to a live one in a plain list.
     */
    public static function listAll(int $limit = 500): array
    {
        $limit = max(1, min(2000, $limit));
        $rows  = Database::fetchAll(
            'SELECT * FROM file_verdicts ORDER BY created_at DESC LIMIT ' . $limit
        ) ?: [];

        foreach ($rows as &$r) {
            $p      = (string) ($r['file_path'] ?? '');
            $exists = $p !== '' && @is_file($p);
            $now    = $exists ? (string) (@hash_file('sha256', $p) ?: '') : '';
            $r['file_exists']    = $exists;
            $r['current_sha256'] = $now;
            // Only a hash that successfully differs counts as drift. An
            // unreadable file is unknown, not changed.
            $r['drifted'] = $exists && $now !== '' && $now !== (string) $r['sha256'];
        }
        unset($r);
        return $rows;
    }

    public static function stats(): array
    {
        $all = self::listAll(2000);
        $drifted = 0;
        $missing = 0;
        foreach ($all as $r) {
            if (empty($r['file_exists'])) { $missing++; }
            elseif (!empty($r['drifted'])) { $drifted++; }
        }
        return [
            'total'   => count($all),
            'active'  => count($all) - $drifted - $missing,
            'drifted' => $drifted,
            'missing' => $missing,
        ];
    }

    // -- Writing -------------------------------------------------------------

    /**
     * Clear one finding.
     *
     * The hash is recomputed from the file on disk rather than taken from the
     * threat row. The stored hash can be null (the realtime daemon wrote rows
     * without one before 4.14.0) or stale (the file changed after detection),
     * and a verdict recorded against a hash nobody verified is worthless.
     *
     * @return array{success:bool,error?:string,verdict_id?:int,sha256?:string,path?:string}
     */
    /** Findings about a running process, not a file's bytes (SERV-165). */
    public const PROCESS_FINDINGS = ['SG.WP.cron_php_daemon_process'];

    /**
     * What a process finding's verdict is keyed on: the finding and the place
     * it names (the script, or the folder a renamed process works in). A PID
     * changes on every restart; this does not, so "not malware" holds.
     */
    public static function processHash(string $threatName, string $path): string
    {
        return hash('sha256', "process\0" . $threatName . "\0" . trim($path));
    }

    public static function clearThreat(int $threatId, string $note = '',
                                       string $by = ''): array
    {
        $t = Database::fetchOne('SELECT * FROM threats WHERE id = ?', [$threatId]);
        if (!$t) {
            return ['success' => false, 'error' => "Finding #$threatId no longer exists"];
        }

        $path = trim((string) ($t['file_path'] ?? ''));
        if ($path === '') {
            return ['success' => false, 'error' => "Finding #$threatId has no file path"];
        }

        // A link: the verdict holds while it leads to the same place (SERV-88).
        // Reading it as a file would read what it points to.
        if (is_link($path) && LinkWatch::isFinding((string) ($t['threat_name'] ?? ''))) {
            $hash = LinkWatch::hash((string) @readlink($path));
            if (!self::covering($path, $hash)) {
                Database::insert('file_verdicts', ['file_path' => $path, 'sha256' => $hash, 'verdict' => self::NOT_MALWARE,
                    'threat_name' => (string) $t['threat_name'], 'size' => 0, 'note' => mb_substr(trim($note), 0, 500),
                    'created_by' => mb_substr(trim($by) !== '' ? trim($by) : 'unknown', 0, 64)]);
            }
            Database::query("UPDATE threats SET status='not_malware', resolved_at=?, action_taken='marked not malware' WHERE id=?", [time(), $threatId]);
            return ['success' => true, 'verdict_id' => (int) (self::covering($path, $hash)['id'] ?? 0), 'sha256' => $hash, 'path' => $path];
        }

        // A process finding has no bytes of its own: its file may be a folder
        // or long gone. It was refused here as "File is gone from disk", so a
        // backup daemon flagged by mistake could not be cleared (SERV-165).
        if (in_array((string) ($t['threat_name'] ?? ''), self::PROCESS_FINDINGS, true)) {
            $hash = self::processHash((string) $t['threat_name'], $path);
            $by   = mb_substr(trim($by) !== '' ? trim($by) : 'unknown', 0, 64);
            $row  = self::covering($path, $hash);
            $vid  = (int) ($row['id'] ?? 0);
            if ($vid === 0) {
                $vid = Database::insert('file_verdicts', ['file_path' => $path, 'sha256' => $hash, 'verdict' => self::NOT_MALWARE,
                    'threat_name' => (string) $t['threat_name'], 'size' => 0, 'note' => mb_substr(trim($note), 0, 500), 'created_by' => $by]);
            }
            Database::query("UPDATE threats SET status='not_malware', resolved_at=strftime('%s','now'), action_taken='marked not malware', hash=? WHERE id=?", [$hash, $threatId]);
            Logger::event('verdict_not_malware', 'low', '', $path,
                'Marked not malware: the process finding ' . $t['threat_name'] . ' at ' . $path
              . (trim($note) !== '' ? ' - ' . mb_substr(trim($note), 0, 200) : ''));
            return ['success' => true, 'verdict_id' => $vid, 'sha256' => $hash, 'path' => $path];
        }

        // A quarantined file is not at its original path any more. Hash where it
        // actually IS, but record the verdict against where it will be when
        // restored, otherwise restoring re-flags it immediately.
        $readAt = $path;
        if (($t['status'] ?? '') === 'quarantined' && !empty($t['quarantine_path'])
            && @is_file((string) $t['quarantine_path'])) {
            $readAt = (string) $t['quarantine_path'];
        }

        if (!@is_file($readAt)) {
            return ['success' => false,
                    'error'   => 'File is gone from disk, so there are no bytes to clear. '
                               . 'Dismiss the finding instead: ' . $path];
        }
        if (!@is_readable($readAt)) {
            return ['success' => false,
                    'error'   => 'Cannot read the file to hash it: ' . $path];
        }

        // Not malware: whatever was learned from these bytes goes too, so a
        // mistake is not repeated on every other account.
        // Content only for a file small enough to have been learned from: a
        // restored 3 GB cPanel backup read whole here ran out of memory before
        // the verdict was written, and the next scan took it again (prod,
        // 16 Dec 2026).
        $sz0 = (int) @filesize($readAt);
        $forgot = LearnedSignatures::forget((string) @hash_file('sha256', $readAt))
                + ($sz0 <= self::CONTENT_MAX ? LearnedSignatures::forgetMatching((string) @file_get_contents($readAt)) : 0);
        if ($forgot) { Logger::info("Forgot $forgot learned fingerprint(s) from finding #$threatId"); }

        $hash = strtolower((string) (@hash_file('sha256', $readAt) ?: ''));
        if (!preg_match(self::SHA256_RE, $hash)) {
            return ['success' => false, 'error' => 'Could not hash the file: ' . $path];
        }

        $size = @filesize($readAt);
        $size = ($size === false) ? 0 : (int) $size;

        // Same path + same bytes twice is not an error: two operators can reach
        // the same conclusion, and a second click should be a no-op rather than
        // a failure.
        $existing  = self::covering($path, $hash);
        $verdictId = (int) ($existing['id'] ?? 0);

        if ($verdictId === 0) {
            $verdictId = Database::insert('file_verdicts', [
                'file_path'   => $path,
                'sha256'      => $hash,
                'verdict'     => self::NOT_MALWARE,
                'threat_name' => (string) ($t['threat_name'] ?? ''),
                'size'        => $size,
                'note'        => mb_substr(trim($note), 0, 500),
                'created_by'  => mb_substr(trim($by) !== '' ? trim($by) : 'unknown', 0, 64),
            ]);
        }

        // The finding is resolved, not deleted. The row stays as the record that
        // this was once flagged and who decided otherwise.
        Database::query(
            "UPDATE threats SET status = 'not_malware',"
          . " resolved_at = strftime('%s','now'),"
          . " action_taken = 'marked not malware', hash = ? WHERE id = ?",
            [$hash, $threatId]
        );

        Logger::event(
            'verdict_not_malware', 'low', '', $path,
            'Marked not malware: ' . $path . ' (sha256 ' . substr($hash, 0, 16) . ')'
          . (trim($note) !== '' ? ' - ' . mb_substr(trim($note), 0, 200) : '')
        );

        return ['success' => true, 'verdict_id' => $verdictId,
                'sha256' => $hash, 'path' => $path];
    }

    /**
     * Clear several findings, reporting each one.
     *
     * Per-file results, never one pass/fail for the batch: with five selected
     * and two gone from disk, "some failed" is not something anyone can act on.
     */
    public static function clearMany(array $threatIds, string $note = '',
                                     string $by = ''): array
    {
        $ok = 0; $failed = 0; $results = [];
        foreach ($threatIds as $raw) {
            $id = (int) $raw;
            if ($id <= 0) { continue; }
            $r = self::clearThreat($id, $note, $by);
            if (!empty($r['success'])) { $ok++; } else { $failed++; }
            $results[] = [
                'id'    => $id,
                'ok'    => !empty($r['success']),
                'path'  => (string) ($r['path'] ?? ''),
                'error' => (string) ($r['error'] ?? ''),
            ];
        }
        return ['success' => true, 'ok' => $ok, 'failed' => $failed,
                'results' => $results];
    }

    /**
     * Withdraw a verdict. The file becomes reportable again on the next scan.
     *
     * Deliberately does NOT recreate the old threat row: whether the file is
     * still a finding is for the scanner to decide against today's signatures,
     * not for this function to assert from history.
     */
    public static function revoke(int $verdictId): array
    {
        $v = Database::fetchOne('SELECT * FROM file_verdicts WHERE id = ?', [$verdictId]);
        if (!$v) {
            return ['success' => false, 'error' => "Verdict #$verdictId not found"];
        }
        Database::query('DELETE FROM file_verdicts WHERE id = ?', [$verdictId]);
        Logger::event('verdict_revoked', 'medium', '', (string) $v['file_path'],
                      'Not-malware verdict withdrawn for ' . $v['file_path']
                    . ' - it will be reported again if it still matches');
        return ['success' => true, 'path' => (string) $v['file_path']];
    }

    /**
     * Withdraw several verdicts, reporting each (17 Dec 2026: 143 verdicts
     * marked in one go had to be undone one click at a time, by hand).
     * At most REVOKE_MAX per call.
     */
    public const REVOKE_MAX = 500;

    public static function revokeMany(array $verdictIds): array
    {
        $ok = 0; $failed = 0; $results = [];
        foreach (array_slice(array_values(array_unique(array_map('intval', $verdictIds))), 0, self::REVOKE_MAX) as $id) {
            if ($id <= 0) { continue; }
            $r = self::revoke($id);
            if (!empty($r['success'])) { $ok++; } else { $failed++; }
            $results[] = ['id' => $id, 'ok' => !empty($r['success']), 'path' => (string) ($r['path'] ?? ''),
                          'error' => (string) ($r['error'] ?? '')];
        }
        return ['success' => true, 'ok' => $ok, 'failed' => $failed, 'results' => $results];
    }

    /** Drop verdicts whose file no longer exists. Audit-safe: they match nothing. */
    public static function pruneMissing(): array
    {
        $n = 0;
        foreach (self::listAll(2000) as $r) {
            if (empty($r['file_exists'])) {
                Database::query('DELETE FROM file_verdicts WHERE id = ?', [(int) $r['id']]);
                $n++;
            }
        }
        return ['success' => true, 'pruned' => $n];
    }
}
