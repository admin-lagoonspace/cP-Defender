<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';

/**
 * ServerScrub: what to do when the nightly SQLite check finds damage (SERV-245).
 *
 * The nightly integrity check found index damage on production
 * (blocked_ips) and only wrote a log line and an event. Nothing on the
 * dashboard said so, and the fix (a REINDEX, done by hand with the user's
 * yes) is safe and mechanical. Now:
 *
 *   - every check's result is kept in a file beside the database (not IN
 *     it: a damaged database is the one place that write can fail) and the
 *     dashboard shows a red banner while it is bad;
 *   - damage confined to indexes ("wrong # of entries in index", "row N
 *     missing from index") is repaired with REINDEX, automatically at night
 *     (setting db_auto_reindex, on by default) or with one click. A backup
 *     is taken FIRST, and the repair is refused when the disk cannot hold it;
 *   - anything else (page damage, a broken tree, duplicates in a UNIQUE
 *     index) is never touched automatically. It is shown with the manual
 *     steps, because a rebuild from a damaged file needs a human to compare
 *     row counts.
 *
 * The backup is LOGICAL: each table is copied row by row into a new file
 * through ATTACH, inside one write transaction. A copy of the file itself is
 * not consistent under WAL (another process may checkpoint while it is
 * read), and table scans do not read the damaged indexes.
 */
final class DbRepair
{
    /** Backups kept; older ones are removed after a new one is verified. */
    public const KEEP_BACKUPS = 3;
    /** Room needed besides the backup itself, in bytes. */
    public const SPARE_BYTES = 52428800;

    /** @var ?callable tests: fn(string $dir): float|false, instead of disk_free_space() */
    public static $freeBytes = null;

    public static function healthFile(): string { return dirname(SG_DB) . '/db-health.json'; }
    public static function backupDir(): string { return dirname(SG_DB) . '/backups'; }

    /**
     * What kind of damage the integrity_check lines describe.
     * @return array{kind:string,indexes:string[]} kind: ok | index | unique | page
     */
    public static function classify(array $problems): array
    {
        if (!$problems) { return ['kind' => 'ok', 'indexes' => []]; }
        $idx = [];
        $unique = false;
        foreach ($problems as $p) {
            $p = trim((string) $p);
            if (preg_match('/^(?:wrong # of entries in index|row \d+ missing from index) ([A-Za-z0-9_]+)$/', $p, $m)) { $idx[$m[1]] = true; continue; }
            if (preg_match('/^non-unique entry in index ([A-Za-z0-9_]+)$/', $p)) { $unique = true; continue; }
            return ['kind' => 'page', 'indexes' => array_keys($idx)];          // anything else: not ours to touch
        }
        return ['kind' => $unique ? 'unique' : 'index', 'indexes' => array_keys($idx)];
    }

    /** The last check and repair, for the dashboard. */
    public static function status(): array
    {
        $h = json_decode((string) @file_get_contents(self::healthFile()), true);
        if (!is_array($h)) { return ['checked' => false, 'ok' => true]; }
        $h['checked'] = true;
        $h['repairable'] = empty($h['ok']) && ($h['kind'] ?? '') === 'index';
        return $h;
    }

    /** Keep one check's result. */
    public static function record(array $check): array
    {
        $c = self::classify($check['ok'] ? [] : (array) ($check['problems'] ?? []));
        $h = self::status();
        $h = ['ok' => !empty($check['ok']), 'at' => time(), 'kind' => $c['kind'], 'indexes' => $c['indexes'],
              'problems' => array_slice(array_map('strval', (array) ($check['problems'] ?? [])), 0, 20),
              'repair' => $h['repair'] ?? null];
        $h['advice'] = $h['ok'] ? '' : self::advice($c['kind']);
        @file_put_contents(self::healthFile(), (string) json_encode($h), LOCK_EX);
        @chmod(self::healthFile(), 0600);
        return self::status();
    }

    private static function advice(string $kind): string
    {
        switch ($kind) {
            case 'index':  return 'Only indexes are damaged. They can be rebuilt from the tables (REINDEX) after a backup.';
            case 'unique': return 'A UNIQUE index holds duplicate rows. A REINDEX would fail; the duplicates need a decision first. Run `serverscrub db-check`.';
            default:       return 'The database file itself is damaged (pages or tree structure). Not repaired automatically: run `serverscrub db-check` for the rebuild steps, and compare row counts before replacing the file.';
        }
    }

    /**
     * The nightly job: record, alert once, and repair index-only damage when
     * db_auto_reindex is on.
     */
    public static function nightly(array $check, string $by = 'nightly check'): array
    {
        $h = self::record($check);
        if (!empty($h['ok'])) { return $h; }
        if ($h['repairable'] && Database::setting('db_auto_reindex', '1') === '1') {
            $r = self::repairIndexes($by);
            return self::status() + ['repair_result' => $r];
        }
        return $h;
    }

    /**
     * Back up, then REINDEX the damaged indexes, then check again.
     * @return array{ok:bool,error:string,backup:string,indexes:string[]}
     */
    public static function repairIndexes(string $by = ''): array
    {
        $h = self::status();
        $out = ['ok' => false, 'error' => '', 'backup' => '', 'indexes' => (array) ($h['indexes'] ?? [])];
        $done = function (array $out) use ($by): array {
            $h = self::status();
            $h['repair'] = ['at' => time(), 'by' => $by, 'ok' => $out['ok'], 'error' => $out['error'], 'backup' => $out['backup']];
            @file_put_contents(self::healthFile(), (string) json_encode(array_diff_key($h, ['checked' => 1, 'repairable' => 1])), LOCK_EX);
            return $out;
        };
        if (empty($h['checked']) || !empty($h['ok'])) { $out['error'] = 'no damage is recorded; run the check first'; return $done($out); }
        if (($h['kind'] ?? '') !== 'index' || !$out['indexes']) {
            $out['error'] = 'not repaired: the damage is not confined to indexes (' . ($h['kind'] ?? '?') . '). ' . self::advice((string) ($h['kind'] ?? 'page'));
            return $done($out);
        }

        $dir = self::backupDir();
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) { $out['error'] = 'could not create ' . $dir . '; nothing was changed'; return $done($out); }
        $size = (int) @filesize(SG_DB) + (int) @filesize(SG_DB . '-wal');
        $free = self::$freeBytes !== null ? (self::$freeBytes)($dir) : @disk_free_space($dir);
        $need = $size + self::SPARE_BYTES;
        if ($free === false || $free < $need) {
            $out['error'] = sprintf('not repaired: not enough disk space for the backup in %s (need %d MB, %s free); nothing was changed',
                                    $dir, (int) ceil($need / 1048576), $free === false ? 'unknown' : (int) floor($free / 1048576) . ' MB');
            self::alert('critical', 'Damaged database indexes NOT rebuilt: ' . $out['error']);
            return $done($out);
        }

        $bk = $dir . '/serverscrub-' . date('Ymd-His') . '-' . bin2hex(random_bytes(3)) . '.db';
        $db = Database::get();
        $attached = false;
        try {
            $db->exec('ATTACH DATABASE ' . $db->quote($bk) . ' AS bk');
            $attached = true;
            $db->exec('BEGIN IMMEDIATE');
            $objs = $db->query("SELECT type, name, sql FROM main.sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' "
                             . "AND type IN ('table','index') ORDER BY type = 'index', rowid")->fetchAll(PDO::FETCH_ASSOC);
            $counts = [];
            foreach ($objs as $o) {
                if ($o['type'] === 'table') {
                    // Only plain tables are copied; anything else (a virtual table,
                    // say) stops the repair rather than leaving a partial backup.
                    $sql = (string) preg_replace('/^\s*CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?/i', 'CREATE TABLE $1bk.', (string) $o['sql'], 1, $hit);
                    if ($hit !== 1) { throw new RuntimeException('cannot back up ' . $o['name'] . ' (not a plain table)'); }
                    $db->exec($sql);
                    $q = '"' . str_replace('"', '""', (string) $o['name']) . '"';
                    // Rows are read and counted from the TABLE: the indexes are what
                    // is damaged. A COUNT(*) answered through an index short of
                    // entries made a sound backup look short and stopped the repair
                    // (SERV-245 #9). COUNT(*) is not enough even with NOT INDEXED:
                    // SQLite 3.26 (AlmaLinux 8) still counts via a covering index.
                    // SUM(1) with NOT INDEXED is a real table scan.
                    $db->exec("INSERT INTO bk.$q SELECT * FROM main.$q NOT INDEXED");
                    $counts[$o['name']] = (int) $db->query("SELECT COALESCE(SUM(1), 0) FROM main.$q NOT INDEXED")->fetchColumn();
                } else {
                    $sql = (string) preg_replace('/^\s*CREATE\s+(UNIQUE\s+)?INDEX\s+(IF\s+NOT\s+EXISTS\s+)?/i', 'CREATE $1INDEX $2bk.', (string) $o['sql'], 1, $hit);
                    if ($hit !== 1) { throw new RuntimeException('cannot back up index ' . $o['name']); }
                    $db->exec($sql);
                }
            }
            if ((int) $db->query("SELECT COUNT(*) FROM main.sqlite_master WHERE name = 'sqlite_sequence'")->fetchColumn() > 0) {
                $db->exec('DELETE FROM bk.sqlite_sequence');
                $db->exec('INSERT INTO bk.sqlite_sequence SELECT * FROM main.sqlite_sequence');
            }
            $bkCheck = (string) $db->query('PRAGMA bk.quick_check')->fetchColumn();
            foreach ($counts as $t => $n) {
                $q = '"' . str_replace('"', '""', (string) $t) . '"';
                if ((int) $db->query("SELECT COALESCE(SUM(1), 0) FROM bk.$q NOT INDEXED")->fetchColumn() !== $n) { $bkCheck = 'row count differs in ' . $t; break; }
            }
            if ($bkCheck !== 'ok') { throw new RuntimeException('the backup did not verify (' . $bkCheck . ')'); }
            foreach ($out['indexes'] as $i) { $db->exec('REINDEX main."' . str_replace('"', '""', (string) $i) . '"'); }
            $db->exec('COMMIT');
        } catch (Throwable $e) {
            try { $db->exec('ROLLBACK'); } catch (Throwable $ignored) { }
            if ($attached) { try { $db->exec('DETACH DATABASE bk'); } catch (Throwable $ignored) { } }
            $out['error'] = 'not repaired: ' . $e->getMessage() . '; nothing in the database was changed';
            @unlink($bk);
            self::alert('critical', 'Damaged database indexes NOT rebuilt: ' . $out['error']);
            return $done($out);
        }
        try { $db->exec('DETACH DATABASE bk'); } catch (Throwable $ignored) { }
        @chmod($bk, 0600);
        $out['backup'] = $bk;
        self::prune();

        $again = self::record(Database::integrityCheck(50));
        $out['ok'] = !empty($again['ok']);
        if ($out['ok']) {
            self::alert('high', 'Damaged database indexes rebuilt (' . implode(', ', $out['indexes'])
                . ')' . ($by !== '' ? ' by ' . $by : '') . '; the check passes again. Backup taken first: ' . $bk);
        } else {
            $out['error'] = 'rebuilt ' . implode(', ', $out['indexes']) . ', but the check still fails: '
                          . implode('; ', array_slice((array) ($again['problems'] ?? []), 0, 3)) . '. Backup: ' . $bk;
            self::alert('critical', 'Database still damaged after REINDEX: ' . $out['error']);
        }
        return $done($out);
    }

    /** The event write can itself fail on a damaged file: the log line goes first. */
    private static function alert(string $severity, string $desc): void
    {
        Logger::error('Database: ' . $desc);
        try {
            Database::insert('security_events', ['type' => 'database_corruption', 'severity' => $severity,
                                                 'target' => 'database', 'description' => mb_substr($desc, 0, 800)]);
        } catch (Throwable $e) { }
    }

    private static function prune(): void
    {
        // Only our own backups: files named serverscrub-*.db directly in the
        // backup dir beside our database, never a link out of it.
        $dir = realpath(self::backupDir());
        if ($dir === false) { return; }
        $all = glob($dir . '/serverscrub-*.db') ?: [];
        rsort($all);                                    // names sort by time
        foreach (array_slice($all, self::KEEP_BACKUPS) as $old) {
            if (!is_link($old) && is_file($old) && dirname((string) realpath($old)) === $dir) { @unlink($old); }
        }
    }
}
