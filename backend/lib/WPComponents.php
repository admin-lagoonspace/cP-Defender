<?php
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/CMSGuard.php';
require_once __DIR__ . '/CoreIntegrity.php';

/**
 * ServerScrub — outdated WordPress plugins and themes (SERV-123)
 *
 * WHY. "Outdated applications" compared WordPress core with a minimum and
 * nothing else, so the panel could say 0 while every plugin on a site was
 * years old. Old plugins are how attackers get in -- on 13 December it was
 * wp2shell on an old WordPress. This lists, per site, every plugin and theme
 * with a newer wordpress.org release, and the ones wordpress.org has closed.
 *
 * REPORT ONLY. Nothing is updated, disabled or deleted. Versions come from
 * file headers; the WordPress database is not read.
 *
 * HONEST STATES. Every component is one of: current, outdated, closed on
 * wordpress.org, not on wordpress.org (premium/custom: "cannot be checked",
 * never "current"), unknown (no header, unreadable, or no answer), or not
 * checked (must-use plugins and drop-ins have no version source).
 *
 * BOUNDS. Installs come from CMSGuard: no new walk of /home, /home/virtfs
 * never entered. Per install only wp-content/plugins/* (first 8 KB of up to
 * five *.php files each) and wp-content/themes/* /style.css (8 KB), no
 * recursion. wordpress.org: at most 10 batched update-check requests (100
 * slugs each) and 20 single lookups a run, counted against the existing
 * 200-a-day budget (CoreIntegrity), one a second, 20 s timeout. Slugs past
 * 1,000 wait for the next run, oldest-checked first.
 */
class WPComponents
{
    public const BATCH          = 100;
    public const MAX_BATCHES    = 10;
    public const MAX_SINGLE     = 20;
    public const LATEST_TTL     = 86400;
    public const INFO_TTL       = 604800;
    public const HEADER_BYTES   = 8192;
    public const HEADER_FILES   = 5;
    /** Folders per install's plugins/ or themes/ read; more is said, not walked. */
    public const MAX_PER_DIR    = 500;
    public const BUDGET         = 'core_http';

    /** WordPress's drop-ins: files in wp-content that replace parts of core. */
    public const DROPINS = ['advanced-cache.php', 'db.php', 'db-error.php', 'install.php', 'maintenance.php',
                            'object-cache.php', 'php-error.php', 'fatal-error-handler.php', 'sunrise.php',
                            'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php'];

    /** @var callable(string $url, ?array $post): array{body:?string,code:int,error:string} */
    private static $transport = null;
    private static int $requests = 0;
    /** Set on the first unreachable or budget-spent answer: the rest of the run asks nothing (60 s cap, not 10 x 20 s timeouts). */
    private static string $stopped = '';

    /** Tests: replace the HTTP call. The budget and the 1/s pacing still apply. */
    public static function setTransport(?callable $t): void { self::$transport = $t; }

    // ── Reading the install ─────────────────────────────────────────────────

    /**
     * A plugin's main file and its Version: header, read as WordPress reads it.
     * @return array{file:?string,name:?string,version:?string,error:?string}
     */
    public static function pluginHeader(string $dir, string $slug): array
    {
        // A folder needs read AND search (x) to list; Windows has no x on folders.
        if (!is_readable($dir) || (DIRECTORY_SEPARATOR === '/' && !is_executable($dir))) {
            return ['file' => null, 'name' => null, 'version' => null, 'error' => 'folder not readable'];
        }
        $files = [];
        if (is_file("$dir/$slug.php")) { $files[] = "$dir/$slug.php"; }
        foreach ((array) @glob($dir . '/*.php') as $f) {
            if (count($files) >= self::HEADER_FILES) { break; }
            if (is_string($f) && !in_array($f, $files, true)) { $files[] = $f; }
        }
        foreach ($files as $f) {
            if (is_link($f)) { continue; }
            $h = AccountRead::contents($f, self::HEADER_BYTES);
            if ($h === false || !preg_match('/^[ \t\/*#@]*Plugin Name:\s*(.{1,120})$/mi', (string) $h, $n)) { continue; }
            $v = preg_match('/^[ \t\/*#@]*Version:\s*([0-9A-Za-z._-]{1,32})\s*$/mi', (string) $h, $m) ? $m[1] : null;
            return ['file' => basename($f), 'name' => trim($n[1]), 'version' => $v, 'error' => null];
        }
        return ['file' => null, 'name' => null, 'version' => null, 'error' => 'no plugin header found'];
    }

    /** @return array{name:?string,version:?string,error:?string} */
    public static function themeHeader(string $dir): array
    {
        $css = "$dir/style.css";
        if (!is_file($css) || is_link($css)) return ['name' => null, 'version' => null, 'error' => 'no style.css'];
        $h = AccountRead::contents($css, self::HEADER_BYTES);
        if ($h === false) return ['name' => null, 'version' => null, 'error' => 'style.css not readable'];
        if (!preg_match('/^[ \t\/*#@]*Theme Name:\s*(.{1,120})$/mi', (string) $h, $n)) {
            return ['name' => null, 'version' => null, 'error' => 'no theme header found'];
        }
        $v = preg_match('/^[ \t\/*#@]*Version:\s*([0-9A-Za-z._-]{1,32})\s*$/mi', (string) $h, $m) ? $m[1] : null;
        return ['name' => trim($n[1]), 'version' => $v, 'error' => null];
    }

    /**
     * Every plugin, theme, must-use plugin and drop-in of one install.
     * @return array{ok:bool,error:?string,items:array<int,array>}
     */
    public static function inventory(string $root): array
    {
        $root = rtrim($root, '/');
        if (strpos($root . '/', '/home/virtfs/') === 0) return ['ok' => false, 'error' => 'under /home/virtfs', 'items' => []];
        $wc = "$root/wp-content";
        if (!is_dir($wc) || !is_readable($wc)) return ['ok' => false, 'error' => 'wp-content not readable', 'items' => []];
        $items = [];
        $add = function (string $kind, string $slug, ?string $file, ?string $name, ?string $version, ?string $error,
                         bool $single = false) use (&$items) {
            $items[] = compact('kind', 'slug', 'file', 'name', 'version', 'error', 'single');
        };

        $pd = "$wc/plugins";
        $ents = is_dir($pd) ? @scandir($pd) : [];
        if ($ents === false) $add('plugin', '*', null, null, null, 'plugins folder not readable');
        $n = 0;
        foreach ($ents ?: [] as $e) {
            if ($e === '.' || $e === '..' || $e[0] === '.') continue;
            $p = "$pd/$e";
            if (is_link($p)) continue;
            if (++$n > self::MAX_PER_DIR) { $add('plugin', '*', null, null, null, 'more than ' . self::MAX_PER_DIR . ' entries; the rest not read'); break; }
            if (is_dir($p)) {
                $h = self::pluginHeader($p, $e);
                $add('plugin', $e, $h['file'], $h['name'], $h['version'], $h['error']);
            } elseif (substr($e, -4) === '.php' && $e !== 'index.php') {
                // A single-file plugin (hello.php). No header: not a plugin.
                $h = AccountRead::contents($p, self::HEADER_BYTES);
                if ($h !== false && preg_match('/^[ \t\/*#@]*Plugin Name:\s*(.{1,120})$/mi', (string) $h, $nm)) {
                    $v = preg_match('/^[ \t\/*#@]*Version:\s*([0-9A-Za-z._-]{1,32})\s*$/mi', (string) $h, $m) ? $m[1] : null;
                    $add('plugin', substr($e, 0, -4), $e, trim($nm[1]), $v, null, true);
                }
            }
        }

        $td = "$wc/themes";
        $ents = is_dir($td) ? @scandir($td) : [];
        if ($ents === false) $add('theme', '*', null, null, null, 'themes folder not readable');
        $n = 0;
        foreach ($ents ?: [] as $e) {
            if ($e === '.' || $e === '..' || $e[0] === '.' || !is_dir("$td/$e") || is_link("$td/$e")) continue;
            if (++$n > self::MAX_PER_DIR) { $add('theme', '*', null, null, null, 'more than ' . self::MAX_PER_DIR . ' entries; the rest not read'); break; }
            $h = self::themeHeader("$td/$e");
            $add('theme', $e, 'style.css', $h['name'], $h['version'], $h['error']);
        }

        foreach ((array) @glob("$wc/mu-plugins/*.php") as $f) {
            if (is_string($f) && !is_link($f)) $add('mu-plugin', basename($f), basename($f), null, null, null);
        }
        foreach (self::DROPINS as $d) {
            if (is_file("$wc/$d")) $add('dropin', $d, $d, null, null, null);
        }
        return ['ok' => true, 'error' => null, 'items' => $items];
    }

    // ── wordpress.org ───────────────────────────────────────────────────────

    /**
     * One request inside the shared daily budget and the 1/s pace.
     * @return array{body:?string,code:int,error:string}
     */
    private static function request(string $url, ?array $post = null): array
    {
        if (self::$stopped !== '') return ['body' => null, 'code' => 0, 'error' => self::$stopped];
        $spent = CoreIntegrity::spend(self::BUDGET, CoreIntegrity::REQ_PER_DAY);
        if ($spent !== '') { self::$stopped = $spent; return ['body' => null, 'code' => 0, 'error' => $spent]; }
        self::$requests++;
        $r = self::$transport ? (self::$transport)($url, $post) : self::http($url, $post);
        if ($r['body'] === null && (int) $r['code'] === 0) self::$stopped = $r['error'] ?: 'wordpress.org not reachable';
        return $r;
    }

    /** @return array{body:?string,code:int,error:string} */
    private static function http(string $url, ?array $post): array
    {
        if (strpos($url, 'https://') !== 0) return ['body' => null, 'code' => 0, 'error' => 'only https is used'];
        if (!function_exists('curl_init')) return ['body' => null, 'code' => 0, 'error' => 'PHP has no curl'];
        $ch = curl_init($url);
        $o = [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => true, CURLOPT_MAXREDIRS => 3,
              CURLOPT_PROTOCOLS => CURLPROTO_HTTPS, CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTPS,
              CURLOPT_CONNECTTIMEOUT => CoreIntegrity::TIMEOUT, CURLOPT_TIMEOUT => CoreIntegrity::TIMEOUT,
              CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_USERAGENT => 'ServerScrub outdated-check'];
        if ($post !== null) { $o[CURLOPT_POST] = true; $o[CURLOPT_POSTFIELDS] = http_build_query($post); }
        curl_setopt_array($ch, $o);
        $body = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err  = curl_error($ch);
        curl_close($ch);
        if ($body === false) return ['body' => null, 'code' => 0, 'error' => 'request failed: ' . $err];
        return ['body' => (string) $body, 'code' => $code, 'error' => $code === 200 ? '' : 'HTTP ' . $code];
    }

    /**
     * One update-check call for up to 100 slugs of one kind.
     * @param array<string,array{file:?string,version:?string}> $slugs
     * @return array<string,?string>|null slug => latest (null: absent from the answer); null when the answer is unusable
     */
    private static function batch(string $kind, array $slugs): ?array
    {
        $base = CoreIntegrity::apiBase();
        if ($kind === 'plugin') {
            $pl = [];
            // Keyed as WordPress keys them: "folder/main.php", or "hello.php" for a single file.
            foreach ($slugs as $s => $x) $pl[$x['single'] ? (string) $x['file'] : $s . '/' . ($x['file'] ?: $s . '.php')] = ['Version' => $x['version'] ?: '0'];
            $r = self::request($base . '/plugins/update-check/1.1/', [
                'plugins' => json_encode(['plugins' => $pl, 'active' => []]),
                'translations' => '[]', 'locale' => '[]', 'all' => 'true']);
        } else {
            $th = [];
            foreach ($slugs as $s => $x) $th[$s] = ['Version' => $x['version'] ?: '0'];
            $r = self::request($base . '/themes/update-check/1.1/', [
                'themes' => json_encode(['active' => '', 'themes' => $th]),
                'translations' => '[]', 'locale' => '[]']);
        }
        if ($r['body'] === null || $r['code'] !== 200) return null;
        $j = json_decode($r['body'], true);
        $key = $kind === 'plugin' ? 'plugins' : 'themes';
        if (!is_array($j) || !array_key_exists($key, $j)) return null;
        $out = array_fill_keys(array_keys($slugs), null);
        foreach ([$key, 'no_update'] as $section) {
            foreach ((array) ($j[$section] ?? []) as $k => $v) {
                if (!is_array($v)) continue;
                $slug = (string) ($v['slug'] ?? ($v['theme'] ?? ''));
                if ($slug === '') $slug = $kind === 'plugin' ? preg_replace('/\.php$/', '', explode('/', (string) $k)[0]) : (string) $k;
                $ver = $v['new_version'] ?? ($v['version'] ?? null);
                if (array_key_exists($slug, $out) && is_string($ver) && preg_match('/^[0-9A-Za-z._-]{1,32}$/D', $ver)) $out[$slug] = $ver;
            }
        }
        return $out;
    }

    /**
     * plugins/info or themes/info for one slug the batch did not know.
     * @return array{state:string,latest:?string}|null null: no usable answer
     */
    private static function info(string $kind, string $slug): ?array
    {
        $base = CoreIntegrity::apiBase();
        $url = $kind === 'plugin'
            ? $base . '/plugins/info/1.2/?action=plugin_information&request%5Bslug%5D=' . rawurlencode($slug)
            : $base . '/themes/info/1.2/?action=theme_information&request%5Bslug%5D=' . rawurlencode($slug);
        $r = self::request($url);
        if ($r['body'] === null) return null;
        $j = json_decode($r['body'], true);
        if (!is_array($j)) return $r['code'] === 404 ? ['state' => 'not_listed', 'latest' => null] : null;
        if (!empty($j['closed']) || ($j['error'] ?? '') === 'closed') return ['state' => 'closed', 'latest' => null];
        if (isset($j['error'])) return $r['code'] === 404 || stripos((string) $j['error'], 'not found') !== false
            ? ['state' => 'not_listed', 'latest' => null] : null;
        if (($j['slug'] ?? '') === $slug && is_string($j['version'] ?? null)) return ['state' => 'listed', 'latest' => $j['version']];
        return null;
    }

    // ── A run ───────────────────────────────────────────────────────────────

    /**
     * @param array<int,array{install_path:string,cpanel_user?:string}>|null $installs for tests; null reads CMSGuard
     * @return array{found:int,read:int,components:int,requests:int,waiting:int,seconds:float,error:?string}
     */
    public static function run(?array $installs = null, ?int $now = null): array
    {
        $t0 = microtime(true);
        $now = $now ?? time();
        self::$requests = 0;
        self::$stopped = '';
        if ($installs === null) {
            $installs = [];
            foreach ((new CMSGuard())->getInstalls() as $i) {
                if (strtolower((string) ($i['cms_type'] ?? '')) === 'wordpress') $installs[] = $i;
            }
        }
        $found = count($installs); $read = 0;
        $inv = [];
        foreach ($installs as $i) {
            $root = (string) $i['install_path'];
            $r = self::inventory($root);
            $inv[$root] = ['user' => (string) ($i['cpanel_user'] ?? ''), 'r' => $r];
            if ($r['ok']) $read++;
        }

        // Unique slugs across the server, per kind, oldest-checked first.
        $want = ['plugin' => [], 'theme' => []];
        foreach ($inv as $x) {
            foreach ($x['r']['items'] as $it) {
                if (!isset($want[$it['kind']]) || $it['slug'] === '*' || $it['error'] !== null) continue;
                $want[$it['kind']][$it['slug']] = $want[$it['kind']][$it['slug']] ?? ['file' => $it['file'], 'version' => $it['version'], 'single' => $it['single']];
            }
        }
        $cache = [];
        foreach (Database::fetchAll('SELECT * FROM wp_component_latest') as $c) $cache[$c['kind'] . '|' . $c['slug']] = $c;
        $due = [];
        foreach ($want as $kind => $slugs) {
            foreach ($slugs as $s => $x) {
                $c = $cache["$kind|$s"] ?? null;
                if ($c && in_array($c['state'], ['listed'], true) && $now - (int) $c['checked_at'] < self::LATEST_TTL) continue;
                if ($c && in_array($c['state'], ['closed', 'not_listed'], true) && $now - (int) $c['checked_at'] < self::INFO_TTL) continue;
                $due[] = [$kind, $s, $c ? (int) $c['checked_at'] : 0];
            }
        }
        usort($due, function ($a, $b) { return $a[2] <=> $b[2] ?: strcmp($a[0] . $a[1], $b[0] . $b[1]); });
        $take = array_slice($due, 0, self::BATCH * self::MAX_BATCHES);
        $waiting = count($due) - count($take);

        $put = function (string $kind, string $slug, string $state, ?string $latest, ?string $reason) use ($now) {
            Database::query('INSERT INTO wp_component_latest (kind, slug, state, latest, checked_at, reason) VALUES (?, ?, ?, ?, ?, ?)
                             ON CONFLICT(kind, slug) DO UPDATE SET state = excluded.state, latest = excluded.latest,
                               checked_at = excluded.checked_at, reason = excluded.reason',
                            [$kind, $slug, $state, $latest, $now, $reason]);
        };
        $absent = [];
        $netError = '';
        foreach (['plugin', 'theme'] as $kind) {
            $mine = array_values(array_filter($take, function ($d) use ($kind) { return $d[0] === $kind; }));
            foreach (array_chunk($mine, self::BATCH) as $chunk) {
                $slugs = [];
                foreach ($chunk as $d) $slugs[$d[1]] = $want[$kind][$d[1]];
                $ans = self::batch($kind, $slugs);
                if ($ans === null) {
                    // Unreachable keeps the last result; a garbled answer makes only
                    // these slugs unknown. Neither touches any other slug.
                    $netError = 'wordpress.org gave no usable answer for ' . count($slugs) . ' ' . $kind . '(s)';
                    foreach ($slugs as $s => $x) {
                        $c = $cache["$kind|$s"] ?? null;
                        if (!$c) Database::query('INSERT OR IGNORE INTO wp_component_latest (kind, slug, state, checked_at, reason) VALUES (?, ?, \'unknown\', 0, ?)',
                                                 [$kind, $s, 'no usable answer from wordpress.org']);
                    }
                    continue;
                }
                foreach ($ans as $s => $latest) {
                    if ($latest !== null) $put($kind, $s, 'listed', $latest, null);
                    else $absent[] = [$kind, $s];
                }
            }
        }
        // Absent from the batch: premium, custom, removed or closed. Asked once.
        foreach (array_slice($absent, 0, self::MAX_SINGLE) as [$kind, $s]) {
            $i = self::info($kind, $s);
            if ($i === null) {
                if (!isset($cache["$kind|$s"])) $put($kind, $s, 'unknown', null, 'lookup failed');
                continue;
            }
            $put($kind, $s, $i['state'], $i['latest'], null);
        }
        $waiting += max(0, count($absent) - self::MAX_SINGLE);

        // Per install x component.
        $cache = [];
        foreach (Database::fetchAll('SELECT * FROM wp_component_latest') as $c) $cache[$c['kind'] . '|' . $c['slug']] = $c;
        $n = 0;
        Database::get()->exec('BEGIN IMMEDIATE');
        try {
            foreach ($inv as $root => $x) {
                Database::query('DELETE FROM wp_components WHERE install_path = ?', [$root]);
                if (!$x['r']['ok']) {
                    Database::insert('wp_components', ['install_path' => $root, 'cpanel_user' => $x['user'], 'kind' => 'site',
                        'slug' => '*', 'state' => 'unknown', 'reason' => $x['r']['error'], 'checked_at' => $now]);
                    continue;
                }
                foreach ($x['r']['items'] as $it) {
                    [$state, $latest, $reason, $at] = self::judge($it, $cache[$it['kind'] . '|' . $it['slug']] ?? null);
                    Database::insert('wp_components', ['install_path' => $root, 'cpanel_user' => $x['user'], 'kind' => $it['kind'],
                        'slug' => $it['slug'], 'name' => $it['name'], 'version' => $it['version'], 'latest' => $latest,
                        'state' => $state, 'reason' => $reason, 'checked_at' => $at]);
                    $n++;
                }
            }
            // Installs no longer on record.
            $live = array_keys($inv);
            if ($live) {
                Database::query('DELETE FROM wp_components WHERE install_path NOT IN (' . implode(',', array_fill(0, count($live), '?')) . ')', $live);
            } else {
                Database::query('DELETE FROM wp_components');
            }
            Database::get()->exec('COMMIT');
        } catch (Throwable $e) {
            try { Database::get()->exec('ROLLBACK'); } catch (Throwable $x) {}
            throw $e;
        }

        $error = null;
        if ($found > 0 && $read === 0) $error = "CMSGuard found $found WordPress install(s) and none could be read";
        $res = ['found' => $found, 'read' => $read, 'components' => $n, 'requests' => self::$requests,
                'waiting' => $waiting, 'seconds' => round(microtime(true) - $t0, 2), 'error' => $error,
                'net_error' => $netError];
        Database::setSetting('components_last_run', (string) $now);
        Database::setSetting('components_last_result', (string) json_encode($res));
        Logger::info(sprintf('Outdated plugins/themes: %d of %d installs read, %d components, %d wordpress.org requests, %d slugs waiting, %.1fs%s',
                             $read, $found, $n, self::$requests, $waiting, $res['seconds'], $error ? ' -- ' . $error : ''));
        return $res;
    }

    /** @return array{0:string,1:?string,2:?string,3:int} state, latest, reason, checked_at */
    public static function judge(array $it, ?array $c): array
    {
        if ($it['kind'] === 'mu-plugin' || $it['kind'] === 'dropin') return ['not_checked', null, 'no version source', 0];
        if ($it['slug'] === '*' || $it['error'] !== null) return ['unknown', null, $it['error'], 0];
        if (!$c || $c['state'] === 'unknown') return ['unknown', null, $c['reason'] ?? 'not looked up yet', (int) ($c['checked_at'] ?? 0)];
        $at = (int) $c['checked_at'];
        if ($c['state'] === 'closed') return ['closed', null, 'closed on wordpress.org: no updates will come', $at];
        if ($c['state'] === 'not_listed') return ['not_listed', null, 'not on wordpress.org: cannot be checked', $at];
        if ($it['version'] === null || $it['version'] === '') return ['unknown', $c['latest'], 'no Version header', $at];
        return [version_compare((string) $it['version'], (string) $c['latest'], '<') ? 'outdated' : 'current', $c['latest'], null, $at];
    }

    // ── For the panel, the dashboard and the morning report ─────────────────

    /** Sites with any outdated or closed component, or outdated core. */
    public static function sitesOutdated(): int
    {
        $r = Database::fetchOne("SELECT COUNT(*) AS c FROM cms_installs i WHERE i.outdated = 1 OR EXISTS (
                                   SELECT 1 FROM wp_components w WHERE w.install_path = i.install_path
                                      AND w.state IN ('outdated', 'closed'))");
        return (int) ($r['c'] ?? 0);
    }

    public static function summary(): array
    {
        $last = json_decode((string) Database::setting('components_last_result', ''), true) ?: [];
        $by = Database::fetchAll("SELECT state, COUNT(*) AS n FROM wp_components GROUP BY state");
        $counts = [];
        foreach ($by as $b) $counts[$b['state']] = (int) $b['n'];
        $sites = Database::fetchAll("SELECT install_path, cpanel_user,
                                            SUM(state = 'outdated') AS outdated, SUM(state = 'closed') AS closed,
                                            SUM(state IN ('unknown', 'not_listed', 'not_checked')) AS unchecked,
                                            MAX(checked_at) AS checked_at
                                       FROM wp_components GROUP BY install_path, cpanel_user
                                     HAVING outdated > 0 OR closed > 0
                                     ORDER BY closed DESC, outdated DESC, install_path LIMIT 1000");
        return ['last_run' => (int) Database::setting('components_last_run', '0'), 'last' => $last,
                'counts' => $counts, 'sites' => $sites];
    }

    public static function forSite(string $root): array
    {
        return Database::fetchAll("SELECT kind, slug, name, version, latest, state, reason, checked_at FROM wp_components
                                    WHERE install_path = ? ORDER BY CASE state WHEN 'closed' THEN 0 WHEN 'outdated' THEN 1
                                    WHEN 'unknown' THEN 2 WHEN 'not_listed' THEN 3 WHEN 'not_checked' THEN 4 ELSE 5 END, kind, slug",
                                 [$root]);
    }

    /** Lines for the morning report. */
    public static function reportLines(int $top = 10): array
    {
        $s = self::summary();
        $L = ['OUTDATED PLUGINS AND THEMES'];
        if (!$s['last_run']) { $L[] = '  Not checked yet.'; return $L; }
        if (!empty($s['last']['error'])) $L[] = '  [!] ' . $s['last']['error'];
        $L[] = sprintf('  %d site(s) with outdated or closed plugins or themes (checked %s).',
                       count($s['sites']), date('Y-m-d H:i', $s['last_run']));
        foreach (array_slice($s['sites'], 0, $top) as $r) {
            $L[] = sprintf('  %s: %d outdated%s', $r['install_path'], $r['outdated'], $r['closed'] ? ', ' . $r['closed'] . ' closed on wordpress.org' : '');
        }
        $nc = ($s['counts']['unknown'] ?? 0) + ($s['counts']['not_listed'] ?? 0) + ($s['counts']['not_checked'] ?? 0);
        $L[] = '  ' . $nc . ' component(s) could not be checked.';
        return $L;
    }
}
