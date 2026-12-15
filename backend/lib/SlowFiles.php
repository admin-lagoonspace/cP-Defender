<?php
/**
 * Files a scan could not finish, by name, and the files that were slow before
 * (SERV-65).
 *
 * One slow file cost 200 and the rest of the job its fast engine, and the next
 * night the same file did it again. A file that slowed two scans is now tried
 * on its own from the start, for 30 days or until it changes. Never skipped.
 */

require_once __DIR__ . '/Database.php';

class SlowFiles
{
    /** How many are remembered, and how many of one job are kept by name. */
    public const KEPT  = 10000;
    public const NAMED = 1000;
    private const DAYS = 30;

    private static function sig(string $path): string
    {
        clearstatcache(true, $path);
        return (int) @filesize($path) . ':' . (int) @filemtime($path);
    }

    /** It ran into the time limit of a single file in this job. */
    public static function slowed(string $path, int $jobId): void
    {
        $now = time();
        $sig = self::sig($path);
        $was = Database::fetchOne('SELECT sig, hits, job_id FROM scan_slow WHERE path=?', [$path]);
        if ($was && (int) $was['job_id'] === $jobId) { return; }
        $hits = $was && $was['sig'] === $sig ? (int) $was['hits'] + 1 : 1;
        Database::query('INSERT OR REPLACE INTO scan_slow(path,sig,hits,job_id,last_at) VALUES(?,?,?,?,?)',
                        [$path, $sig, $hits, $jobId, $now]);
        Database::query('DELETE FROM scan_slow WHERE last_at < ? OR path IN
                         (SELECT path FROM scan_slow ORDER BY last_at DESC LIMIT -1 OFFSET ' . self::KEPT . ')',
                        [$now - self::DAYS * 86400]);
    }

    /** @return array<string,string> path => what it was then, of those that slowed more than one scan */
    public static function known(): array
    {
        $rows = Database::fetchAll('SELECT path, sig FROM scan_slow WHERE hits > 1 AND last_at > ?',
                                   [time() - self::DAYS * 86400]);
        return array_column($rows, 'sig', 'path');
    }

    public static function unchanged(string $path, string $sig): bool { return self::sig($path) === $sig; }

    /** Not scanned by this job, for good. */
    public static function missed(int $jobId, string $path, string $why, float $seconds): void
    {
        $n = (int) (Database::fetchOne('SELECT COUNT(*) AS n FROM scan_unscanned WHERE job_id=?', [$jobId])['n'] ?? 0);
        if ($n >= self::NAMED) { return; }
        Database::query('INSERT OR REPLACE INTO scan_unscanned(job_id,path,size,why,seconds) VALUES(?,?,?,?,?)',
                        [$jobId, $path, (int) @filesize($path), mb_substr($why, 0, 200), (int) round($seconds)]);
        // The lists of the last 50 jobs are enough.
        if ($n === 0) { Database::query('DELETE FROM scan_unscanned WHERE job_id < ?', [$jobId - 50]); }
    }

    /** @return array<int,array{path:string,size:int,why:string,seconds:int}> */
    public static function of(int $jobId): array
    {
        return Database::fetchAll('SELECT path, size, why, seconds FROM scan_unscanned WHERE job_id=? ORDER BY size DESC, path', [$jobId]);
    }
}
