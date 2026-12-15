<?php

/**
 * Files of WordPress itself that a site cannot do without, for the panel.
 *
 * Two faults, both seen on a live test site. wp-login.php was quarantined and
 * no official copy put back: the sign-in page answered 404 and the panel said
 * "Quarantined", nothing more. And one click on Quarantine took
 * wp-includes/user.php away, with no question, and the whole site with it.
 *
 * So: what the file is, whether it is there, what does not work without it,
 * and a refusal to take it away until somebody has confirmed exactly that.
 *
 * What it says about a file is read from the disk now, never from the finding:
 * the official file may have been put back since, or taken away by hand. It
 * makes no request; only putBack() may ask wordpress.org, through the download
 * CoreIntegrity already has.
 */

declare(strict_types=1);

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/CoreIntegrity.php';
require_once __DIR__ . '/CoreReleaseData.php';

class CoreFiles
{
    /** Bigger files are not read; their state is "unknown". */
    private const READ_MAX = 5242880;
    /** Folders looked into for a site whose wp-config.php is one level up. */
    private const DIR_MAX = 500;
    /** WordPress runs without these. Their text differs between languages. */
    private const SPARE = ['readme.html', 'license.txt', 'wp-config-sample.php'];

    /** @var array<string,array> checksum lists read by this process */
    private static $lists = [];

    /** The WordPress site a path is in, or ''. It also finds one that has lost a file or two. */
    private static function root(string $path): string
    {
        $d = dirname($path);
        for ($i = 0; $i < 12 && $d !== '' && $d !== '/' && $d !== '.' && $d !== dirname($d); $i++, $d = dirname($d)) {
            if (self::isRoot($d)) { return $d; }
        }
        return '';
    }

    private static function isRoot(string $d): bool
    {
        return is_dir($d . '/wp-includes')
            && (is_dir($d . '/wp-admin') || is_file($d . '/wp-load.php') || is_file($d . '/wp-settings.php'));
    }

    /** Does WordPress read this wp-config.php: its own folder, or the one above the site? */
    private static function isConfig(string $path): bool
    {
        $d = dirname($path);
        if (self::isRoot($d)) { return true; }
        $h = @opendir($d);
        $yes = false;
        for ($n = 0; $h && !$yes && $n < self::DIR_MAX && ($e = readdir($h)) !== false; $n++) {
            $yes = $e[0] !== '.' && self::isRoot($d . '/' . $e) && !is_file($d . '/' . $e . '/wp-config.php');
        }
        if ($h) { closedir($h); }
        return $yes;
    }

    /**
     * What this file is to its site, or null when it is not part of WordPress.
     *
     *   state  official | missing | changed | unknown
     *   what   what the file is
     *   effect what does not work without it
     *   fix    true: putBack() can try
     *   how    how to do it by hand
     *
     * @return array{root:string,rel:string,state:string,what:string,effect:string,fix:bool,how:string,version:string}|null
     */
    public static function describe(string $path): ?array
    {
        $path = str_replace('\\', '/', $path);
        // An unpacked update is not the site.
        if (strpos($path, '/wp-content/upgrade/') !== false) { return null; }
        clearstatcache(true, $path);
        $there = is_link($path) || file_exists($path);
        if (basename($path) === 'wp-config.php') {
            if (!self::isConfig($path)) { return null; }
            return ['root' => dirname($path), 'rel' => 'wp-config.php', 'state' => $there ? 'unknown' : 'missing',
                    'what' => 'the settings file of this site, with its database name and password',
                    'effect' => 'This site stops working until wp-config.php is put back.', 'fix' => false, 'version' => '',
                    'how' => 'WordPress has no official copy of this file. Put back your own copy from before the infection, or remove only the bad code from it.'];
        }
        $root = self::root($path);
        if ($root === '') { return null; }
        $rel = substr($path, strlen($root) + 1);
        if (!CoreIntegrity::inScope($rel)) { return null; }
        $v = CoreIntegrity::versionOf($root);
        $ver = isset($v['error']) ? '' : (string) $v['version'];
        $sums = $ver !== '' && CoreIntegrity::haveChecksums($ver, $v['locale'])
              ? (self::$lists[$ver . '-' . $v['locale']] = self::$lists[$ver . '-' . $v['locale']] ?? CoreIntegrity::checksums($ver, $v['locale'])['sums']) : null;
        // A file an older WordPress had, or malware under an invented name, is
        // not one this site needs.
        if (!($sums !== null ? isset($sums[$rel])
              : (CoreReleaseData::bundled($ver) ? CoreReleaseData::inRelease($rel, $ver) : CoreReleaseData::ships($rel)))) {
            return null;
        }
        $state = $there ? self::state($path, $rel, $ver, (string) ($v['locale'] ?? ''), $sums) : 'missing';
        return ['root' => $root, 'rel' => $rel, 'state' => $state,
                'what' => $rel === 'wp-login.php' ? 'the sign-in page of WordPress' : 'a file of WordPress itself',
                'effect' => self::effect($root, $rel), 'fix' => $state !== 'official' && $ver !== '', 'version' => $ver,
                'how' => 'By hand: take ' . $rel . ' from the official download of WordPress '
                       . ($ver !== '' ? $ver : '(the version of this site)') . ' on wordpress.org and copy it to ' . $path . '.'];
    }

    private static function state(string $path, string $rel, string $ver, string $locale, ?array $sums): string
    {
        if (is_link($path) || !is_file($path) || (int) @filesize($path) > self::READ_MAX) { return 'unknown'; }
        $c = @file_get_contents($path);
        if ($c === false) { return 'unknown'; }
        if ($sums !== null) { return $sums[$rel] === md5($c) ? 'official' : 'changed'; }
        if ($ver === '' || !CoreReleaseData::bundled($ver)) { return 'unknown'; }
        if (in_array($ver, CoreReleaseData::ofContent($rel, $c), true)) { return 'official'; }
        return $locale !== 'en_US' && in_array($rel, self::SPARE, true) ? 'unknown' : 'changed';
    }

    /** What does not work while this file is away. */
    private static function effect(string $root, string $rel): string
    {
        $until = ' until the official file is put back.';
        if ($rel === 'wp-login.php') { return 'Nobody can sign in to this site' . $until; }
        if (in_array($rel, self::SPARE, true)) { return 'This site keeps working.'; }
        if (in_array($rel, ['index.php', 'wp-blog-header.php'], true)) { return 'Visitors cannot open this site' . $until; }
        if (in_array($rel, ['wp-load.php', 'wp-settings.php', 'wp-includes/version.php'], true) || self::loaded($root, $rel)) {
            return 'No page of this site opens' . $until;
        }
        if ($rel === 'wp-cron.php') { return 'Scheduled tasks of this site do not run' . $until; }
        if ($rel === 'wp-comments-post.php') { return 'Nobody can leave a comment on this site' . $until; }
        if (strtolower(substr($rel, -4)) !== '.php') { return 'Pages of this site can look wrong or stop working' . $until; }
        return (strpos($rel, 'wp-admin/') === 0 ? 'Parts of the admin area' : 'Parts of this site') . ' can stop working' . $until;
    }

    /** Does wp-settings.php, and with it every page, load this file of wp-includes? */
    private static function loaded(string $root, string $rel): bool
    {
        if (strpos($rel, 'wp-includes/') !== 0) { return false; }
        $c = (string) @file_get_contents($root . '/wp-settings.php', false, null, 0, 262144);
        return preg_match('#^\s*require(?:_once)?\b[^;\n]*' . preg_quote("'" . substr($rel, 11) . "'", '#') . '#m', $c) === 1;
    }

    /**
     * The note for a finding in the list, or null. The sentence on passwords
     * stays after the file is back: whoever signed in before gave his away.
     */
    public static function note(array $threat): ?array
    {
        try {
            $c = self::describe((string) ($threat['file_path'] ?? ''));
        } catch (\Throwable $e) {
            Logger::error('What a WordPress file is could not be established: ' . $e->getMessage());
            return null;
        }
        if ($c === null) { return null; }
        $c['passwords'] = strpos((string) ($threat['threat_name'] ?? ''), 'SG.WP.login_password_stealer') === 0
                       && strpos((string) $threat['threat_name'], '_review') === false;
        return $c;
    }

    /**
     * What would be lost by doing this to these findings, one entry each; []
     * when nothing a site needs is touched.
     *
     * @param int[] $ids
     * @return array<int,array{id:int,file:string,what:string,effect:string,fix:bool}>
     */
    public static function atStake(array $ids, string $action): array
    {
        $out = [];
        foreach (array_unique(array_map('intval', $ids)) as $id) {
            $t = $id > 0 ? Database::fetchOne('SELECT id, file_path, status FROM threats WHERE id=?', [$id]) : null;
            $c = $t ? self::describe((string) $t['file_path']) : null;
            if ($c === null) { continue; }
            $effect = $c['effect'];
            if ($action === 'delete' && in_array($t['status'], ['quarantined', 'quarantine'], true)) {
                // Only the kept copy goes. That matters where nobody else has one.
                if ($c['rel'] !== 'wp-config.php' || $c['state'] !== 'missing') { continue; }
                $effect = 'The settings may be lost for good. This may be the only copy left.';
            } elseif ($c['state'] === 'missing') {
                continue;
            }
            $out[] = ['id' => $id, 'file' => (string) $t['file_path'], 'what' => $c['what'], 'effect' => $effect, 'fix' => $c['fix']];
        }
        return $out;
    }

    /**
     * Refuse until every one of these files was confirmed by its finding
     * number, or null to go on. All or nothing: a batch that is half done
     * before it is refused cannot be answered with a question.
     *
     * @param int[] $ids
     * @param mixed $confirmed the numbers the operator was shown and accepted
     */
    public static function refuse(array $ids, string $action, $confirmed): ?array
    {
        $yes  = is_array($confirmed) ? array_map('intval', array_filter($confirmed, function ($v) { return is_int($v) || (is_string($v) && ctype_digit($v)); })) : [];
        $left = array_values(array_filter(self::atStake($ids, $action), function ($f) use ($yes) {
            return !in_array($f['id'], $yes, true);
        }));
        if (!$left) { return null; }
        $n = count($left);
        return ['success' => false, 'needs_confirm' => true, 'core' => $left,
                'confirm_with' => ['confirm_core' => array_column($left, 'id')],
                'error' => 'Nothing was done. ' . ($n === 1 ? $left[0]['file'] . ' is ' . $left[0]['what'] . '. ' . $left[0]['effect']
                         : $n . ' of these files belong to WordPress itself, or hold the settings of a site. Sites can stop working without them.')];
    }

    /** Put the official file back where this finding is. */
    public static function putBack(int $threatId): array
    {
        $t = Database::fetchOne('SELECT * FROM threats WHERE id=?', [$threatId]);
        if (!$t) { return ['success' => false, 'error' => 'Finding ' . $threatId . ' not found.']; }
        $path = str_replace('\\', '/', (string) $t['file_path']);
        $c = self::describe($path);
        if ($c === null) { return ['success' => false, 'error' => 'This is not a file of WordPress.']; }
        if ($c['rel'] === 'wp-config.php') { return ['success' => false, 'error' => $c['how']]; }
        if ($c['state'] === 'unknown' && $c['fix']) {
            // Ask wordpress.org for its list, and look again.
            CoreIntegrity::checksums($c['version'], (string) CoreIntegrity::versionOf($c['root'])['locale']);
            $c = self::describe($path);
            if ($c === null) { return ['success' => false, 'error' => 'This version of WordPress has no such file.']; }
        }
        if ($c['state'] === 'official') { return ['success' => true, 'note' => 'The official file is already in place.']; }
        $r = CoreIntegrity::putBack($c['root'], $c['rel'], $c['state'] === 'missing' ? '' : (string) @hash_file('sha256', $path));
        if ($r['error'] !== '') {
            return ['success' => false, 'error' => 'The official file was not put back: ' . rtrim($r['error'], '. ') . '. ' . $c['how']];
        }
        $said = 'restored: the official file of WordPress ' . $r['release'] . ' was put back'
              . ($r['backup'] !== null ? '; what was there is kept as finding #' . $r['backup'] : '');
        // A quarantined finding still has its copy in quarantine and stays one.
        Database::query("UPDATE threats SET status='resolved', resolved_at=?, action_taken=? WHERE id=? AND status='active'",
                        [time(), $said, $threatId]);
        Logger::info('Finding ' . $threatId . ', ' . $path . ': ' . $said . ', from the panel');
        return ['success' => true, 'note' => 'The official file of WordPress ' . $r['release'] . ' is back in place.'];
    }
}
