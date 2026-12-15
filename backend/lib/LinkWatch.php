<?php

/**
 * Links that lead out of a customer's account (SERV-88).
 *
 * An attacker's panel put a link named "root" in a web folder, pointing to /.
 * The web server follows such a link: one hacked site can then read the
 * settings files of every other customer. Both scan walks skip links, and the
 * monitor never looked at one, so nothing reported it for days.
 *
 * A link is judged by reading the link, never by following it: its target is
 * not opened, listed, changed or removed. It is only reported. The
 * administrator can remove the link itself with one click, and undo that.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/PathGuard.php';

class LinkWatch
{
    public const RULE = 'link_out_of_account';
    public const UNCLEAR = 'link_unclear_review';

    /** Links read for one account in one scan. */
    public const MAX_LINKS = 10000;
    /** A link to a link to a link... */
    private const MAX_HOPS = 10;

    /** Where accounts live: the folder of homes, the account, the rest. Tests set it. */
    public static string $home = '#^(/(?:usr/)?home\d*)/([^/]+)/(.+)$#Ds';

    /** In a home, not served: cPanel keeps its own links there. */
    private const NOT_WEB = '#^(?:\.[^/]*|mail|etc|ssl|tmp|logs|perl5|lscache|www|access-logs|nodevenv|virtualenv)(?:/|$)#D';

    private const SYSTEM = '#^/(?:etc|root|proc|var/lib/mysql)(?:/|$)#D';

    public static function isFinding(string $threatName): bool
    {
        return in_array($threatName, ['SG.WP.' . self::RULE, 'SG.WP.' . self::UNCLEAR], true);
    }

    /**
     * Null when this is no link, or one that stays where it may. Otherwise
     * ['rule', 'severity', 'why', 'text' => what the link says].
     */
    public static function judge(string $path): ?array
    {
        $p = str_replace('\\', '/', $path);
        if (!preg_match(self::$home, $p, $m) || preg_match(self::NOT_WEB, $m[3]) || !is_link($path)) { return null; }
        $text = @readlink($path);
        if ($text === false) {
            return ['rule' => self::UNCLEAR, 'severity' => 'low', 'text' => '', 'why' => 'A link that could not be read, so where it leads could not be checked'];
        }
        $end = self::resolve($p);
        if ($end === null) {
            return ['rule' => self::UNCLEAR, 'severity' => 'low', 'text' => $text,
                    'why' => 'A link (to ' . $text . ') that leads in a circle or through more than ' . self::MAX_HOPS . ' others, so where it ends could not be checked'];
        }
        $to = self::outside($end, $m[1], $m[2]);
        if ($to === null) { return null; }
        $st = @lstat($path);
        $who = $st === false ? 'unknown' : (string) $st['uid'];
        if ($st !== false && function_exists('posix_getpwuid')) { $who = (string) (@posix_getpwuid((int) $st['uid'])['name'] ?? $who); }
        return ['rule' => self::RULE, 'severity' => 'critical', 'text' => $text,
                'why' => 'A link in a web folder that leads to ' . $to . ' (' . $end . '), made by ' . $who . '. Through it a hacked site may read files '
                       . 'that are not its own. The link was not followed and is left in place. Remove it if you did not make it, look for what made '
                       . 'it, and change this site\'s passwords; if it led to / or to other customers, check their settings files too'];
    }

    /** Where a link ends, worked out from what each link on the way says. Null: a circle, or too long. */
    private static function resolve(string $path): ?string
    {
        $todo = array_reverse(explode('/', trim($path, '/')));
        $at = '';
        $hops = -1;                                        // the first is the link itself
        while ($todo) {
            $s = (string) array_pop($todo);
            if ($s === '' || $s === '.') { continue; }
            if ($s === '..') { $at = (string) substr($at, 0, (int) strrpos($at, '/')); continue; }
            $next = $at . '/' . $s;
            $t = is_link($next) ? @readlink($next) : false;
            if ($t === false) { $at = $next; continue; }
            if (++$hops >= self::MAX_HOPS) { return null; }
            $t = str_replace('\\', '/', $t);
            if ($t !== '' && $t[0] === '/') { $at = ''; }
            foreach (array_reverse(explode('/', $t)) as $x) { $todo[] = $x; }
        }
        return $at === '' ? '/' : $at;
    }

    /** What a place outside this account is, in words, or null when a link may lead there. */
    private static function outside(string $end, string $homes, string $account): ?string
    {
        if ($end === '/') { return 'the whole server'; }
        if ($end === $homes || preg_match(self::$home, $end . '/a/b', $m) && $m[3] === 'b') { return 'the folder of all customers'; }
        if (preg_match(self::$home, $end . '/x', $m)) {
            if ($m[2] === $account) { return null; }
            $users = Scanner::cpanelUsersDir();
            return is_dir($users) && !is_file($users . '/' . $m[2]) ? null : 'another customer\'s home';
        }
        return preg_match(self::SYSTEM, $end) ? 'a system folder' : null;
    }

    /** What stands in for a file's hash: a verdict or a removal counts for this target only. */
    public static function hash(string $text): string { return hash('sha256', 'link to ' . $text); }

    /**
     * Remove the link, if it is still the one that was reported.
     *
     * @return array{success:bool,error?:string,note?:string}
     */
    public static function remove(int $id): array
    {
        $row = Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]);
        if (!$row || !self::isFinding((string) $row['threat_name'])) { return ['success' => false, 'error' => 'This finding is not about a link.']; }
        $p = (string) $row['file_path'];
        if (self::elsewhere($p)) { return ['success' => false, 'error' => 'Nothing was changed: the folder of ' . $p . ' is not in that account any more.']; }
        $text = is_link($p) ? @readlink($p) : false;
        if ($text === false) { return ['success' => false, 'error' => 'Nothing was removed: there is no link at ' . $p . ' any more.']; }
        if (!hash_equals((string) $row['hash'], self::hash($text))) {
            return ['success' => false, 'error' => 'Nothing was removed: the link at ' . $p . ' leads somewhere else now (' . $text . '). Scan again.'];
        }
        $st = @lstat($p);
        // unlink() removes the link; what it points to is not touched.
        // The helper removes the link it opened through no other link.
        $u = PathGuard::unlink($p, true);
        if (empty($u['ok']) || empty($u['link'])) { return ['success' => false, 'error' => 'The link ' . $p . ' could not be removed: ' . ($u['error'] ?? 'it is no longer a link') . '.']; }
        Database::query("UPDATE threats SET status='resolved', action_taken=?, resolved_at=?, orig_uid=?, orig_gid=? WHERE id=?",
                        ['link removed: ' . $text, time(), $st['uid'] ?? null, $st['gid'] ?? null, $id]);
        Logger::event('link_removed', 'high', '', $p, 'Removed a link to ' . $text . '. What it led to was not touched');
        return ['success' => true, 'note' => 'The link was removed. What it led to was not touched.'];
    }

    /**
     * Has the link's folder been swapped for one outside the account? The text
     * of a link is the attacker's, and root would write it there: with the
     * folder turned into a link to /etc/cron.d, Restore would make the job.
     */
    private static function elsewhere(string $p): bool
    {
        if (!preg_match(self::$home, $p, $m)) { return true; }
        $h = realpath($m[1] . '/' . $m[2]);
        $d = realpath(dirname($p));
        return $h === false || $d === false || strpos($d . '/', $h . '/') !== 0;
    }

    /** Put a removed link back. Null when this finding is not a removed link. */
    public static function restore(int $id): ?array
    {
        $row = Database::fetchOne('SELECT * FROM threats WHERE id=?', [$id]);
        if (!$row || !self::isFinding((string) $row['threat_name']) || strpos((string) $row['action_taken'], 'link removed: ') !== 0) { return null; }
        $p = (string) $row['file_path'];
        $text = substr((string) $row['action_taken'], 14);
        if (self::elsewhere($p)) { return ['success' => false, 'error' => 'Nothing was changed: the folder of ' . $p . ' is not in that account any more.']; }
        if (is_link($p) || file_exists($p)) { return ['success' => false, 'error' => 'Not restored: there is something at ' . $p . ' now.']; }
        $m = PathGuard::symlink($p, $text, $row['orig_uid'] !== null ? (int) $row['orig_uid'] : null, $row['orig_gid'] !== null ? (int) $row['orig_gid'] : null);
        if (empty($m['ok'])) { return ['success' => false, 'error' => 'The link ' . $p . ' could not be made again: ' . $m['error']]; }
        Database::query("UPDATE threats SET status='restored', action_taken='link restored', resolved_at=? WHERE id=?", [time(), $id]);
        return ['success' => true];
    }
}
