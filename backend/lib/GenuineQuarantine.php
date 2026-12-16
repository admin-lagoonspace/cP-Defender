<?php

/**
 * Genuine wordpress.org files that an earlier version moved to quarantine
 * (SERV-77). 4.40.2 took one of WooCommerce's own files in the middle of its
 * installation, and nobody could tell it from the malware beside it. Each is
 * marked on its row, and can be put back there with one click, but only where
 * that is right: the file is missing and the plugin is still that version.
 * One old file inside a newer plugin would break the site a second time.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/OfficialChecksums.php';
require_once __DIR__ . '/CoreReleaseData.php';
require_once __DIR__ . '/CoreIntegrity.php';
require_once __DIR__ . '/Quarantine.php';
require_once __DIR__ . '/QuarantineRestore.php';

class GenuineQuarantine
{
    /** Rows looked at, newest first, and plugins wordpress.org is asked about. */
    public const ROWS = 2000;
    public const ASK  = 60;

    /** How the note on a row begins. */
    public const MARK = 'Genuine file: ';

    /**
     * What this quarantined row is, or null when it is not a file wordpress.org
     * publishes: ['id', 'path', 'what', 'dest', 'can', 'why'].
     */
    public static function judge(array $row, bool $ask = true, ?string $copy = null): ?array
    {
        $copy = $copy ?? (Quarantine::copiesOf($row)['files'][0] ?? null);
        if ($copy === null || !is_file($copy) || (int) @filesize($copy) > SCAN_MAX_SIZE) { return null; }
        $bytes = (string) @file_get_contents($copy);
        $path = str_replace('\\', '/', (string) $row['file_path']);
        $out = ['id' => (int) $row['id'], 'path' => $path, 'dest' => $path, 'can' => false];
        if (preg_match('#^(.*/wp-content)/(?:plugins|upgrade-temp-backup/plugins|upgrade/[^/]+)/([A-Za-z0-9._-]+)/(.+)$#s', $path, $m) && $m[2] !== 'wordpress') {
            $dir = $m[1] . '/plugins/' . $m[2];
            $has = OfficialChecksums::pluginVersion($dir, $m[2]);
            $of = OfficialChecksums::versionsOf($m[2], $m[3], $bytes, $has, $ask);
            if (!$of) { return null; }
            $out['dest'] = $dir . '/' . $m[3];
            $out['what'] = $m[2] . ' ' . $of[0];
            if (is_file($out['dest'])) {
                $out['why'] = 'The plugin has this file. There is nothing to restore';
            } elseif ($has === null) {
                $out['why'] = 'The plugin is not installed. If the site needs it, reinstall the plugin';
            } elseif (!in_array($has, $of, true)) {
                $out['why'] = 'The plugin here is version ' . $has . ', not ' . $of[0] . ', and the file is missing. Reinstall the plugin';
            } elseif (!is_dir(dirname($out['dest']))) {
                $out['why'] = 'Its folder is missing as well. Reinstall the plugin';
            } else {
                $out['can'] = true;
                $out['what'] = $m[2] . ' ' . $has;
                $out['why'] = 'It is missing from the plugin. Restore puts it back';
            }
            return $out;
        }
        for ($rel = $path, $at = 0; ($i = strpos($path, '/', $at)) !== false; $at = $i + 1) {
            $rel = substr($path, $i + 1);
            $of = CoreReleaseData::ships($rel) ? CoreReleaseData::ofContent($rel, $bytes) : [];
            if (!$of) { continue; }
            $v = CoreIntegrity::versionOf(substr($path, 0, $i))['version'] ?? null;
            $out['what'] = 'WordPress ' . end($of);
            $out['can'] = !file_exists($path) && in_array($v, $of, true);
            $out['why'] = $out['can'] ? 'It is missing from WordPress. Restore puts it back'
                : (file_exists($path) ? 'WordPress has this file. There is nothing to restore' : 'WordPress here is another version. Reinstall WordPress from its Updates page');
            return $out;
        }
        if ($ask ? OfficialChecksums::anywhere($path, $bytes) === null : !OfficialChecksums::known($bytes)) { return null; }
        return ['what' => 'published on wordpress.org', 'why' => 'It was not part of an installed plugin. Check why it was there before you restore it'] + $out;
    }

    /** Every quarantined file that is genuine, each marked on its row. @return array<int,array> */
    public static function mark(): array
    {
        $out = $new = $slugs = [];
        foreach (Database::fetchAll("SELECT * FROM threats WHERE status='quarantined' ORDER BY id DESC LIMIT " . self::ROWS) as $row) {
            $slug = preg_match('#/wp-content/(?:plugins|upgrade-temp-backup/plugins|upgrade/[^/]+)/([^/]+)/#', (string) $row['file_path'], $m) ? $m[1] : '';
            if ($slug !== '') { $slugs[$slug] = true; }
            $g = self::judge($row, count($slugs) <= self::ASK);
            if ($g === null) { continue; }
            $out[] = $g;
            $say = self::MARK . $g['what'] . ', taken by mistake. ' . $g['why'];
            // No deadline: it is not ours to delete.
            Database::query('UPDATE threats SET quarantine_expires_at=NULL, detail=? WHERE id=?', [$say, $g['id']]);
            if ((string) ($row['detail'] ?? '') !== $say) { $new[] = $g['path']; }
        }
        self::alert($new);
        return $out;
    }

    /** @param string[] $paths files that were not known to be genuine, or needed, before */
    public static function alert(array $paths): void
    {
        if (!$paths) { return; }
        Logger::event('genuine_quarantined', 'high', '', '', count($paths) . ' file(s) in quarantine belong to WordPress or a plugin. They are kept. Open each one in '
            . 'the threat list to see whether it can be restored: ' . implode(', ', array_slice($paths, 0, 20)));
    }

    // ── Never deleted at a deadline, and what is missing ────────────────────

    /**
     * May this copy be deleted because its time is up? Null: yes. '': not now,
     * wordpress.org has not answered. Otherwise no, and what to say on its row.
     */
    public static function keep(array $row, string $copy): ?string
    {
        $g = self::judge($row, true, $copy);
        if ($g !== null) { return self::MARK . $g['what'] . ', taken by mistake. ' . $g['why']; }
        $o = self::place((string) $row['file_path']);
        if ($o === null || $o['here']) { return null; }
        if ($o['official'] === null) { return $o['asked'] ? null : ''; }
        return 'Needed file: ' . $o['official'] . ' has a file here and the site lacks it. This copy is not the original: '
             . 'do not restore it, reinstall ' . ($o['plugin'] ? 'the plugin' : 'WordPress from its Updates page');
    }

    /**
     * The place a path has in a WordPress or plugin installed there now, or
     * null: ['official' => 'WordPress 7.2' or null when its version ships no
     * such file or that is not known, 'asked' => is it known, 'here' => is
     * there a file, 'plugin' => bool, 'sha256' => string[], 'get' => url].
     */
    private static function place(string $path): ?array
    {
        $p = str_replace('\\', '/', $path);
        $o = ['official' => null, 'asked' => true, 'here' => file_exists($p) || is_link($p), 'plugin' => false, 'sha256' => [], 'get' => ''];
        if (preg_match('#^(.*/wp-content/plugins/([A-Za-z0-9._-]+))/(.+)$#Ds', $p, $m)) {
            $v = is_dir($m[1]) ? OfficialChecksums::pluginVersion($m[1], $m[2]) : null;
            if ($v === null) { return null; }
            $list = OfficialChecksums::pluginList($m[2], $v);
            $has = isset($list[$m[3]]);
            return ['official' => $has ? $m[2] . ' ' . $v : null, 'asked' => $list !== null || !OfficialChecksums::unasked($m[2], $v), 'plugin' => true,
                    'sha256' => $list[$m[3]] ?? [], 'get' => 'https://downloads.wordpress.org/plugin/' . $m[2] . '.' . $v . '.zip'] + $o;
        }
        if (strpos($p, '/wp-content/') !== false) { return null; }
        for ($at = 0; ($i = strpos($p, '/', $at)) !== false; $at = $i + 1) {
            $rel = substr($p, $i + 1);
            if (!CoreReleaseData::ships($rel)) { continue; }
            $root = substr($p, 0, $i);
            if (!is_dir($root . '/wp-includes') || (!is_file($root . '/wp-load.php') && !is_file($root . '/wp-config.php') && !is_file($root . '/wp-includes/version.php'))) { continue; }
            $v = CoreIntegrity::versionOf($root);
            $sums = self::sums($v);
            if (isset($v['error'])) { $v['version'] = 'of an unknown version'; }
            return ['official' => $sums === null || isset($sums[$rel]) ? 'WordPress ' . $v['version'] : null, 'get' => self::zip($v)] + $o;
        }
        return null;
    }

    private static function zip(array $v): string
    {
        $l = $v['locale'] ?? 'en_US';
        return isset($v['error']) ? 'https://wordpress.org/download/releases/'
             : ($l === 'en_US' ? 'https://wordpress.org/wordpress-' . $v['version'] . '.zip'
                               : 'https://downloads.wordpress.org/release/' . $l . '/wordpress-' . $v['version'] . '.zip');
    }

    /** rel => md5 of an installed version. @return array<string,string>|null */
    private static function sums(array $v): ?array
    {
        static $have = [];
        if (isset($v['error'])) { return null; }
        $k = $v['version'] . ' ' . $v['locale'];
        if (!array_key_exists($k, $have)) { $have[$k] = CoreReleaseData::sums($v['version']) ?? CoreIntegrity::checksums($v['version'], $v['locale'])['sums']; }
        return $have[$k];
    }

    /** Paths looked at, and bytes of our own logs read, in one listing. */
    public const MISSING_MAX = 50000;
    public const LOG_BYTES   = 268435456;
    /** An install that lacks more than this is not one we took files from: it is incomplete. */
    public const INCOMPLETE  = 50;

    /**
     * Official files that are missing from the sites: those this product took,
     * by its findings, its events and its logs (a finding is gone a week after
     * it is closed), and PHP of WordPress itself that nothing here says who
     * removed. Reads only; it puts nothing back and changes no finding.
     *
     * @return array{files:array<int,array>,ids:array<string,int>,incomplete:array<string,int>,unchecked:int,sites:int}
     */
    public static function missing(): array
    {
        $paths = $ids = $files = $incomplete = $hash = [];
        $add = function (string $p) use (&$paths) {
            $p = str_replace('\\', '/', $p);
            if (count($paths) < self::MISSING_MAX && strpos($p, '/') !== false) { $paths[$p] = true; }
        };
        foreach (Database::fetchAll("SELECT id, file_path, status, hash FROM threats WHERE status IN ('quarantined','deleted') ORDER BY id DESC LIMIT " . self::MISSING_MAX) as $t) {
            $add((string) $t['file_path']);
            $p = str_replace('\\', '/', (string) $t['file_path']);
            if ($t['status'] === 'quarantined' && !isset($ids[$p])) { $ids[$p] = (int) $t['id']; }
            $hash[$p] = $hash[$p] ?? (string) $t['hash'];
        }
        foreach (Database::fetchAll("SELECT DISTINCT target FROM security_events WHERE type='malware_deleted' LIMIT " . self::MISSING_MAX) as $e) { $add((string) $e['target']); }
        foreach (Database::fetchAll("SELECT DISTINCT path FROM prevent_actions WHERE kind='quarantine' AND action<>'left in place' LIMIT " . self::MISSING_MAX) as $e) { $add((string) $e['path']); }
        foreach (self::logged() as $p) { $add($p); }

        $unchecked = 0;
        foreach (array_keys($paths) as $p) {
            $p = (string) $p;
            if (file_exists($p) || is_link($p) || ($o = self::place($p)) === null) { continue; }
            if (!$o['asked']) { $unchecked++; continue; }
            if ($o['official'] === null) { continue; }
            $files[$p] = ['path' => $p, 'official' => $o['official'], 'get' => $o['get'], 'id' => $ids[$p] ?? 0, 'removed' => true,
                          'genuine' => $o['sha256'] && ($hash[$p] ?? '') !== '' ? in_array($hash[$p], $o['sha256'], true) : null];
        }
        try { $sites = Database::fetchAll("SELECT install_path FROM cms_installs WHERE cms_type='wordpress' ORDER BY install_path LIMIT 5000"); }
        catch (\Throwable $e) { $sites = []; }       // no discovery has run yet
        foreach ($sites as $s) {
            $root = rtrim(str_replace('\\', '/', (string) $s['install_path']), '/');
            $v = is_dir($root . '/wp-includes') ? CoreIntegrity::versionOf($root) : ['error' => 'gone'];
            $gone = [];
            foreach (self::sums($v) ?? [] as $rel => $md5) {
                if (preg_match('#^wp-(?:admin|includes)/.*\.php$#D', (string) $rel) && !isset($files[$root . '/' . $rel]) && !file_exists($root . '/' . $rel)) { $gone[] = $root . '/' . $rel; }
            }
            if (count($gone) > self::INCOMPLETE) { $incomplete[$root] = count($gone); continue; }
            foreach ($gone as $p) { $files[$p] = ['path' => $p, 'official' => 'WordPress ' . $v['version'], 'get' => self::zip($v), 'id' => 0, 'removed' => false, 'genuine' => null]; }
        }
        ksort($files);
        return ['files' => array_values($files), 'ids' => $ids, 'incomplete' => $incomplete, 'unchecked' => $unchecked, 'sites' => count($sites)];
    }

    /** Paths our own logs say were moved or deleted, newest logs first. @return string[] */
    private static function logged(): array
    {
        $out = []; $left = self::LOG_BYTES;
        $logs = (array) glob(SG_LOGS . '/*.log');
        usort($logs, function ($a, $b) { return (int) @filemtime((string) $b) <=> (int) @filemtime((string) $a); });
        foreach ($logs as $f) {
            $h = @fopen((string) $f, 'rb');
            if ($h === false) { continue; }
            while ($left > 0 && count($out) < self::MISSING_MAX && ($l = fgets($h, 65536)) !== false) {
                $left -= strlen($l);
                if (strpos($l, 'uarantined') === false && strpos($l, 'Deleting infected') === false) { continue; }
                if (preg_match('/Quarantined threat \d+: (\S.*) -> \S/', $l, $m) || preg_match('/Deleting infected file \(threat [^)]*\): (\S.*) \[\d+ bytes/', $l, $m)
                    || preg_match('/ Quarantined (\S.*) \(id=\S+\) to /', $l, $m)) { $out[$m[1]] = true; }
            }
            fclose($h);
            if ($left <= 0) { break; }
        }
        return array_map('strval', array_keys($out));
    }

    /**
     * Put one back where its plugin misses it. Null when the row is not a
     * genuine file: the ordinary restore decides.
     *
     * @return array{success:bool,error?:string}|null
     */
    public static function restore(int $id, string $by = 'operator'): ?array
    {
        $row = Database::fetchOne("SELECT * FROM threats WHERE id=? AND status='quarantined'", [$id]);
        $g = $row ? self::judge($row) : null;
        if ($g === null || $g['what'] === 'published on wordpress.org') { return null; }
        if (!$g['can']) {
            QuarantineRestore::noteRefusal($id, $g['why']);
            return ['success' => false, 'error' => 'Not restored. ' . $g['why']];
        }
        // Taken from an update's folder: it goes into the plugin itself.
        if ($g['dest'] !== $g['path']) {
            Database::query('UPDATE threats SET file_path=?, detail=?, orig_real=NULL WHERE id=?',
                            [$g['dest'], self::MARK . $g['what'] . '. It was taken from ' . $g['path'], $id]);
        }
        $r = QuarantineRestore::run(['id' => (string) $id], ['apply' => true, 'by' => $by, 'keep_flagged' => true]);
        if (!empty($r['success']) && (int) $r['restored'] === 1) { return ['success' => true]; }
        Database::query('UPDATE threats SET file_path=?, orig_real=? WHERE id=?', [$g['path'], $row['orig_real'] ?? null, $id]);
        $why = array_keys((array) ($r['failed'] ?? []) + (array) ($r['skipped'] ?? []));
        return ['success' => false, 'error' => 'Not restored: ' . ($why[0] ?? (string) ($r['error'] ?? 'unknown reason'))];
    }
}
