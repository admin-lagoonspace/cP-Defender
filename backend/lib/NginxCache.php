<?php
/**
 * NginxCache: after a file is quarantined or deleted, the account's web cache
 * is emptied (SERV-193).
 *
 * cPanel's own nginx (ea-nginx) keeps copies of the pages of a site. A site
 * whose index.php served spam went on serving it from that cache after the file
 * was gone. cPanel's tool empties one account's cache:
 *
 *     /usr/local/cpanel/scripts/ea-nginx clear_cache <user>
 *
 * note() is called for every file taken away and must cost nothing: it starts
 * one worker per account and returns. The worker waits a few seconds for the
 * rest of a burst, takes its marker away and only then clears, so a file taken
 * after that starts a worker of its own. A server without ea-nginx has nothing
 * to clear.
 */
require_once __DIR__ . '/BoundedRun.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/Prevent.php';
require_once __DIR__ . '/SiteInventory.php';

class NginxCache
{
    private const TOOL  = '/usr/local/cpanel/scripts/ea-nginx';
    private const CONF  = '/etc/nginx/ea-nginx';
    private const WAIT  = 5;           // seconds a worker waits for the rest of a burst
    private const STALE = 60;          // a marker older than this has no worker any more

    /** @var ?array{root:string,start:callable} the test suite's server */
    public static $test = null;

    /** A file of this path is gone: have its account's cache emptied. True when a worker was started. */
    public static function note(string $path): bool
    {
        try {
            $user = Prevent::account($path);
            if ($user === '' || !self::has($user)) { return false; }
            $mark = self::marker($user);
            clearstatcache(true, $mark);
            $at = @filemtime($mark);
            if ($at !== false && abs(time() - $at) < self::STALE) { return false; }      // one is waiting already
            if (@file_put_contents($mark, '') === false) { Logger::warn('The marker for clearing a web cache could not be written: ' . $mark); }
            if (self::$test) { (self::$test['start'])($user); return true; }
            exec(BoundedRun::shLine('nohup ' . escapeshellarg(self::php()) . ' ' . escapeshellarg(dirname(__DIR__) . '/cli/serverscrub.php')
               . ' nginx-cache --clear ' . escapeshellarg($user) . ' > /dev/null 2>&1 < /dev/null' . BoundedRun::closeFdSuffix() . ' &'));
            return true;
        } catch (Throwable $e) {
            // The file is gone all the same: that must not be reported as a failure.
            Logger::warn('The web cache could not be asked to clear after ' . $path . ': ' . $e->getMessage());
            return false;
        }
    }

    /**
     * The worker. @return array{cleared:bool,detail:string}
     */
    public static function clear(string $user, int $wait = self::WAIT): array
    {
        if (!self::has($user)) { return ['cleared' => false, 'detail' => 'no ea-nginx here, or no such cPanel account']; }
        if ($wait > 0) { sleep($wait); }
        @unlink(self::marker($user));                      // before the clearing, see above
        $r   = BoundedRun::argv([self::root() . self::TOOL, 'clear_cache', $user], 120);   // SERV-231
        $rc  = $r['rc'];
        $out = BoundedRun::lines($r['out'] . $r['err']);
        if ($rc !== 0) {
            $why = 'exit ' . $rc . ': ' . substr(trim(implode(' ', $out)), 0, 300);
            Logger::warn('The web cache of ' . $user . ' was NOT cleared after a file was taken away (' . $why
                       . '). Visitors may still get the old page. By hand: ' . self::TOOL . ' clear_cache ' . $user);
            return ['cleared' => false, 'detail' => $why];
        }
        Logger::info('Web cache of ' . $user . ' cleared after a file was taken away');
        return ['cleared' => true, 'detail' => ''];
    }

    /** Is there an ea-nginx, and is this one of cPanel's accounts? */
    private static function has(string $user): bool
    {
        $r = self::root();
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/D', $user) === 1 && @is_dir($r . self::CONF)
            && @is_file($r . self::TOOL) && @is_file(SiteInventory::cpanelUserFile($r, $user));
    }

    private static function php(): string { return class_exists('Scanner', false) ? Scanner::phpBinary() : PHP_BINARY; }

    private static function root(): string { return self::$test ? self::$test['root'] : ''; }

    private static function marker(string $user): string { return Database::storagePath('logs') . '/nginx-cache-' . $user . '.wait'; }
}
