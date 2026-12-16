<?php

/**
 * Automatic policy does not remove a site's .htaccess.
 *
 * That file holds the rewrites, the PHP handler and the access rules for its
 * directory. Moving it or making it unreadable takes the site down; deleting
 * it can open the site up. A signature that matched one line is not reason
 * enough to do either unattended, so the finding is recorded, raised as a
 * high-severity event, left active, and decided by a person.
 *
 * The exception is a whole-file hash signature ({MD5}...) on a file that still
 * has the bytes it was detected with: all of it is known bad, so it may be
 * quarantined -- never deleted, never disabled in place.
 *
 * NOTHING IS EXCLUDED FROM SCANNING. This decides what happens after a
 * detection, and nothing else.
 */

declare(strict_types=1);

require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/SignatureFeeds.php';

class HtaccessGuard
{
    /** How action_taken begins on a finding this class left in place. */
    const FLAG = 'flagged: .htaccess';

    /**
     * True only when the whole last path component is .htaccess, in any case.
     *
     * Not basename(): it depends on the locale, and can drop leading bytes
     * that are invalid in it, so a different filename could compare equal.
     */
    public static function covers(string $path): bool
    {
        $slash = strrpos($path, '/');
        $name  = $slash === false ? $path : substr($path, $slash + 1);
        return strcasecmp((string) $name, '.htaccess') === 0;
    }

    /**
     * Null when the policy may quarantine the file; otherwise the finding has
     * been flagged and this is the policy's result.
     *
     * Call once the mass bound, report-only and auto_quarantine have all
     * allowed action, so that their own outcomes and reasons stand.
     */
    public static function decide(string $path, int $threatId, string $signature): ?array
    {
        $row      = Database::fetchOne('SELECT hash FROM threats WHERE id=?', [$threatId]);
        $recorded = strtolower(trim((string) ($row['hash'] ?? '')));

        $why = self::whyNot($path, $signature, $recorded);
        if ($why === null) { return null; }

        // Said once per path, signature and content. With no hash there is no
        // telling whether the content is the same, so it is said again.
        $known = $recorded !== '' && Database::fetchOne(
            'SELECT id FROM threats
              WHERE file_path=? AND threat_name=? AND LOWER(hash)=? AND action_taken LIKE ?
              LIMIT 1',
            [$path, $signature, $recorded, self::FLAG . '%']
        );
        // Before the row is marked: if this cannot be written, the next scan
        // must not take the alert as already given.
        if (!$known) {
            Logger::event('malware_detected', 'high', '', $path,
                'Malware detected: ' . $signature . ' - .htaccess left in place ('
                . $why . '); review it and act on it individually');
        }

        Database::query('UPDATE threats SET action_taken=? WHERE id=?',
                        [self::FLAG . ' left in place (' . $why . ')', $threatId]);

        return ['action' => 'flagged', 'alerted' => true,
                'reason' => '.htaccess left in place: ' . $why];
    }

    /** Why the file must stay where it is, or null when it may be quarantined. */
    private static function whyNot(string $path, string $signature, string $recorded): ?string
    {
        if (is_link($path))  { return 'it is a symbolic link'; }
        if (!is_file($path)) { return 'it is not a regular file'; }
        if (strncmp($signature, '{MD5}', 5) !== 0) {
            return 'the signature does not identify the whole file';
        }
        $feed = SignatureFeeds::feedFor($signature);
        if ($feed !== null && SignatureFeeds::action($feed) === 'disable') {
            return 'the feed is set to disable, which is not done to .htaccess';
        }
        if ($recorded === '') { return 'no hash was recorded at detection'; }

        $size = @filesize($path);
        if ($size === false || $size > SCAN_MAX_SIZE) { return 'it is too large to verify'; }
        $now = AccountRead::sha256($path);
        if ($now === false)                { return 'it could not be read to verify it'; }
        if (!hash_equals($recorded, $now)) { return 'it has changed since detection'; }
        return null;
    }
}
