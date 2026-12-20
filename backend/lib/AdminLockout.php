<?php
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/AccountRead.php';
require_once __DIR__ . '/Scanner.php';
require_once __DIR__ . '/WPDatabaseScanner.php';
require_once __DIR__ . '/AdminWatch.php';

/**
 * ServerScrub — lock a WordPress administrator out (SERV-89, SERV-66)
 *
 * The ONLY place this product writes to a customer's WordPress database, and
 * only from the operator's button after one confirmation that shows exactly
 * what will change. Never automatic: on the server this was written for, an
 * account matching three rogue-admin signals was the client's real
 * administrator behind a VPN.
 *
 * ORDER, and why:
 *   1. A backup of every row it will change, root-only, read back and
 *      compared. No complete backup, no change.
 *   2. One transaction per site: random password, sessions ended,
 *      application passwords revoked, pending reset cancelled, the last
 *      known email restored (a changed email lets the attacker reset the
 *      password again), rights removed, the file manager deactivated.
 *      Every part can be unticked. Nothing is deleted: rows are UPDATEd.
 *   3. If any part fails the site is rolled back -- by the transaction, and
 *      then by writing the backup rows back, because a MyISAM table ignores
 *      the transaction and would keep half a lock-out.
 *   4. Checked again after 1 and 10 minutes. Reversed means the attacker
 *      still has the database password or a hidden file: one critical
 *      alert, no second lock-out, no loop.
 */
class AdminLockout
{
    public const PARTS = ['password', 'sessions', 'app_passwords', 'reset', 'email', 'rights', 'plugin'];
    public const BACKUP_DAYS = 30;
    public const RECHECKS = [60, 600];
    /** Alerts whose subject is the password itself: undo leaves it invalid unless ticked. */
    public const ATTACKER_PASSWORD_KINDS = ['password_md5', 'password_changed', 'email_and_password', 'shared_hash'];
    private const EMPTY_ARRAY = 'a:0:{}';

    /** @var callable(array):PDO */
    private $connect;
    /** @var callable():int */
    private $clock;

    public function __construct(?callable $connect = null, ?callable $clock = null)
    {
        $this->connect = $connect ?? [AdminWatch::class, 'connectSite'];
        $this->clock   = $clock ?? 'time';
    }

    private function now(): int { return (int) ($this->clock)(); }

    public static function backupDir(): string { return dirname(SG_DB) . '/admin-watch/backups'; }

    // ── What would change ───────────────────────────────────────────────────

    /**
     * Targets of one alert, or of every alert in its group ("lock out all
     * accounts of this alert").
     * @return array<int,array{install_path:string,user_id:int,login:string}>
     */
    public static function targetsFor(int $alertId, bool $wholeGroup): array
    {
        $a = Database::fetchOne('SELECT * FROM wp_admin_alerts WHERE id = ?', [$alertId]);
        if (!$a) return [];
        $rows = $wholeGroup
            ? Database::fetchAll("SELECT targets FROM wp_admin_alerts WHERE group_key = ? AND status = 'open'", [$a['group_key']])
            : [$a];
        $out = [];
        foreach ($rows as $r) {
            foreach (json_decode((string) $r['targets'], true) ?: [] as $t) {
                $k = $t['install_path'] . '#' . (int) $t['user_id'];
                $out[$k] = ['install_path' => (string) $t['install_path'], 'user_id' => (int) $t['user_id'],
                            'login' => (string) ($t['login'] ?? '')];
            }
        }
        return array_values(array_slice($out, 0, 1000));
    }

    /**
     * Exactly what a lock-out would change, per account, plus a token binding
     * the confirmation to this plan: if a row changes between showing and
     * confirming, the token no longer matches and nothing is done.
     */
    public function preview(array $targets, ?array $parts = null): array
    {
        $parts = $this->parts($parts);
        $plan = []; $seal = [];
        $bySite = [];
        foreach ($targets as $t) $bySite[$t['install_path']][] = (int) $t['user_id'];
        foreach ($bySite as $root => $ids) {
            foreach ($ids as $id) {
                $p = $this->planOne($root, $id, $parts, $ids);
                $seal[] = $p['_seal'] ?? '';
                unset($p['_seal'], $p['_rows'], $p['_cfg']);
                $plan[] = $p;
            }
        }
        return ['parts' => $parts, 'accounts' => $plan,
                'token' => hash_hmac('sha256', json_encode([$parts, $plan, $seal]), AdminWatch::key())];
    }

    private function parts(?array $parts): array
    {
        if ($parts === null) return self::PARTS;
        return array_values(array_intersect(self::PARTS, array_map('strval', $parts)));
    }

    /** Read one account and describe the change. Internal keys (_rows, _cfg, _seal) never leave this class. */
    private function planOne(string $root, int $id, array $parts, array $sameSite): array
    {
        $out = ['install_path' => $root, 'user_id' => $id, 'login' => '', 'changes' => [], 'warnings' => [], 'error' => null];
        $cfg = AdminWatch::siteConfig($root);
        if ($cfg === null) { $out['error'] = 'database settings unreadable or unsafe; nothing will be changed on this site'; return $out; }
        try {
            $pdo = ($this->connect)($cfg);
            $rows = $this->snapshot($pdo, $cfg, $id);
        } catch (Throwable $e) {
            $out['error'] = 'database not readable; nothing will be changed on this site';
            return $out;
        }
        $pdo = null;
        if (!$rows['user']) { $out['error'] = 'no such user any more'; return $out; }
        $u = $rows['user'];
        $out['login'] = (string) $u['user_login'];
        $st = Database::fetchOne('SELECT * FROM wp_admin_state WHERE install_path = ? AND user_id = ?', [$root, $id]);
        $restoreEmail = ($st && (string) $st['prev_email'] !== '' && strcasecmp((string) $st['prev_email'], (string) $u['user_email']) !== 0)
            ? (string) $st['prev_email'] : null;
        $fm = $this->fileManagersToStop($root, $rows);

        $c = [];
        if (in_array('password', $parts, true)) $c[] = ['part' => 'password', 'text' => 'Set a random password nobody knows'];
        if (in_array('sessions', $parts, true)) $c[] = ['part' => 'sessions', 'text' => $this->meta($rows, 'session_tokens') !== null
            ? 'End all open sessions' : 'End all open sessions (none open now)'];
        if (in_array('app_passwords', $parts, true)) $c[] = ['part' => 'app_passwords', 'text' => $this->meta($rows, '_application_passwords') !== null
            ? 'Revoke all application passwords' : 'Revoke application passwords (none set)'];
        if (in_array('reset', $parts, true)) $c[] = ['part' => 'reset', 'text' => (string) $u['user_activation_key'] !== ''
            ? 'Cancel the pending password reset' : 'Cancel pending password resets (none pending)'];
        if (in_array('email', $parts, true) && $restoreEmail !== null) {
            $c[] = ['part' => 'email', 'text' => sprintf('Change the email from %s back to %s, the last known one', $u['user_email'], $restoreEmail)];
        }
        if (in_array('rights', $parts, true)) $c[] = ['part' => 'rights', 'text' => 'Remove administrator rights (' . count($rows['caps']) . ' capability row(s)'
            . ($rows['site_admins'] ? ', and network administrator' : '') . ')'];
        if (in_array('plugin', $parts, true)) {
            foreach ($fm as $f) $c[] = ['part' => 'plugin', 'text' => 'Deactivate the file manager plugin "' . $f . '"'];
        }
        $out['changes'] = $c;

        $others = (int) (Database::fetchOne('SELECT COUNT(*) AS n FROM wp_admin_state WHERE install_path = ? AND user_id NOT IN ('
                       . implode(',', array_map('intval', $sameSite)) . ')', [$root])['n'] ?? 0);
        if ($others === 0 && in_array('rights', $parts, true)) {
            $out['warnings'][] = 'This is the only administrator on the site. After this nobody can administer it until "Give access back".';
        }
        if (is_file(rtrim($root, '/') . '/wp-content/object-cache.php')) {
            $out['warnings'][] = 'This site keeps data in an object cache (Redis or similar). It is not cleared from here: '
                               . 'sessions may stay active until the cache is cleared.';
        }
        $out['_seal'] = hash('sha256', json_encode($rows));
        return $out;
    }

    /** Folders of file manager plugins that an open alert names and that are active now. */
    private function fileManagersToStop(string $root, array $rows): array
    {
        $alerted = array_column(Database::fetchAll("SELECT DISTINCT plugin FROM wp_admin_alerts WHERE install_path = ?
                                                     AND kind = 'file_manager' AND status = 'open' AND plugin IS NOT NULL", [$root]), 'plugin');
        $out = [];
        foreach ($rows['plugin_rows'] as $r) {
            foreach (AdminWatch::pluginFolders($r['value']) as $folder) {
                if (in_array($folder, $alerted, true)) $out[] = $folder;
            }
        }
        return array_values(array_unique($out));
    }

    /**
     * Every row a lock-out may change, as it is now.
     * @return array{user:?array,meta:array,caps:array,levels:array,site_admins:array,plugin_rows:array}
     */
    private function snapshot(PDO $pdo, array $cfg, int $id): array
    {
        $p = $cfg['prefix'];
        $q = function (string $sql, array $a = []) use ($pdo) { $s = $pdo->prepare($sql); $s->execute($a); return $s->fetchAll(PDO::FETCH_ASSOC); };
        $user = $q("SELECT ID, user_login, user_pass, user_email, user_activation_key FROM `{$cfg['users']}` WHERE ID = ?", [$id])[0] ?? null;
        $meta = $q("SELECT umeta_id, user_id, meta_key, meta_value FROM `{$cfg['usermeta']}` WHERE user_id = ?
                     AND (meta_key IN ('session_tokens', '_application_passwords') OR meta_key LIKE ? OR meta_key LIKE ?)
                     ORDER BY umeta_id", [$id, $p . '%capabilities', $p . '%user_level']);
        $re = '/^' . preg_quote($p, '/') . '(?:\d+_)?(capabilities|user_level)$/';
        $caps = []; $levels = []; $other = [];
        foreach ($meta as $m) {
            if (preg_match($re, $m['meta_key'], $mm)) { if ($mm[1] === 'capabilities') $caps[] = $m; else $levels[] = $m; }
            elseif (in_array($m['meta_key'], ['session_tokens', '_application_passwords'], true)) $other[] = $m;
        }
        $sa = [];
        if ($cfg['multisite'] && $user) {
            foreach ($q("SELECT meta_id, meta_key, meta_value FROM `{$p}sitemeta` WHERE meta_key = 'site_admins'") as $r) {
                if (in_array($user['user_login'], self::stringList((string) $r['meta_value']) ?? [], true)) $sa[] = $r;
            }
        }
        // Main site, network-wide and every sub-site: a file manager can be
        // active in any of them (AdminWatch::pluginRows).
        $pr = AdminWatch::pluginRows($pdo, $cfg)['rows'];
        return ['user' => $user, 'meta' => $other, 'caps' => $caps, 'levels' => $levels, 'site_admins' => $sa, 'plugin_rows' => $pr];
    }

    private function meta(array $rows, string $key): ?array
    {
        foreach ($rows['meta'] as $m) if ($m['meta_key'] === $key) return $m;
        return null;
    }

    /**
     * A serialized list of strings, read and checked as text: the whole value
     * must be exactly a:N:{i:k;s:L:"...";...} with the declared lengths, or
     * null. Never unserialize(): the value is attacker-writable.
     */
    public static function stringList(string $v): ?array
    {
        if (!preg_match('/^a:(\d+):\{(.*)\}$/s', $v, $m)) return null;
        $body = $m[2]; $out = []; $pos = 0;
        while ($pos < strlen($body)) {
            if (!preg_match('/\Gi:\d+;s:(\d+):"/', $body, $h, 0, $pos)) return null;
            $pos += strlen($h[0]);
            $s = substr($body, $pos, (int) $h[1]);
            if (strlen($s) !== (int) $h[1] || substr($body, $pos + (int) $h[1], 2) !== '";') return null;
            $out[] = $s; $pos += (int) $h[1] + 2;
        }
        return count($out) === (int) $m[1] ? $out : null;
    }

    /**
     * active_sitewide_plugins: a:N:{s:L:"folder/file.php";i:TIME;...}, read
     * and checked as text like stringList(). Returns key => int, or null.
     */
    public static function assocList(string $v): ?array
    {
        if (!preg_match('/^a:(\d+):\{(.*)\}$/s', $v, $m)) return null;
        $body = $m[2]; $out = []; $pos = 0;
        while ($pos < strlen($body)) {
            if (!preg_match('/\Gs:(\d+):"/', $body, $h, 0, $pos)) return null;
            $pos += strlen($h[0]);
            $k = substr($body, $pos, (int) $h[1]);
            if (strlen($k) !== (int) $h[1] || substr($body, $pos + (int) $h[1], 2) !== '";') return null;
            $pos += (int) $h[1] + 2;
            if (!preg_match('/\Gi:(-?\d+);/', $body, $iv, 0, $pos)) return null;
            $pos += strlen($iv[0]);
            $out[$k] = (int) $iv[1];
        }
        return count($out) === (int) $m[1] ? $out : null;
    }

    public static function serializeAssoc(array $l): string
    {
        $s = 'a:' . count($l) . ':{';
        foreach ($l as $k => $v) $s .= 's:' . strlen((string) $k) . ':"' . $k . '";i:' . (int) $v . ';';
        return $s . '}';
    }

    public static function serializeList(array $l): string
    {
        $s = 'a:' . count($l) . ':{';
        foreach (array_values($l) as $i => $v) $s .= 'i:' . $i . ';s:' . strlen($v) . ':"' . $v . '";';
        return $s . '}';
    }

    // ── Doing it ────────────────────────────────────────────────────────────

    /**
     * Lock out, after the operator confirmed $token from preview().
     * @return array{ok:bool,error?:string,sites:array}
     */
    public function apply(array $targets, ?array $parts, string $token, ?int $alertId = null): array
    {
        $parts = $this->parts($parts);
        $again = $this->preview($targets, $parts);
        if (!hash_equals($again['token'], $token)) {
            return ['ok' => false, 'error' => 'Something changed since the confirmation was shown. Nothing was changed; review it again.', 'sites' => []];
        }
        $results = [];
        foreach ($targets as $t) {
            $results[] = $this->lockOne((string) $t['install_path'], (int) $t['user_id'], $parts, $alertId);
        }
        $ok = count(array_filter($results, function ($r) { return $r['ok']; }));
        return ['ok' => $ok === count($results), 'done' => $ok, 'failed' => count($results) - $ok, 'sites' => $results];
    }

    private function lockOne(string $root, int $id, array $parts, ?int $alertId): array
    {
        $now = $this->now();
        $res = ['install_path' => $root, 'user_id' => $id, 'ok' => false, 'message' => ''];
        $cfg = AdminWatch::siteConfig($root);
        if ($cfg === null) { $res['message'] = 'Not changed: database settings unreadable.'; return $res; }
        try { $pdo = ($this->connect)($cfg); $rows = $this->snapshot($pdo, $cfg, $id); }
        catch (Throwable $e) { $res['message'] = 'Not changed: database not readable.'; return $res; }
        if (!$rows['user']) { $res['message'] = 'Not changed: no such user.'; return $res; }

        // 1. Backup, read back, compared. No complete backup, no change.
        $file = $this->writeBackup($root, $id, $cfg, $rows);
        if ($file === null) {
            $this->record($now, $alertId, $root, $id, (string) $rows['user']['user_login'], $parts, null, 'failed',
                          'backup could not be written and verified; nothing changed', null);
            $res['message'] = 'Not changed: the backup could not be written and read back, so nothing was touched.';
            return $res;
        }

        $st = Database::fetchOne('SELECT * FROM wp_admin_state WHERE install_path = ? AND user_id = ?', [$root, $id]);
        $email = ($st && (string) $st['prev_email'] !== '' && strcasecmp((string) $st['prev_email'], (string) $rows['user']['user_email']) !== 0)
            ? (string) $st['prev_email'] : null;
        $newHash = password_hash(bin2hex(random_bytes(32)), PASSWORD_BCRYPT);
        $notes = [];
        $fmStopped = [];
        try {
            $pdo->beginTransaction();
            $u = function (string $sql, array $a) use ($pdo) { $s = $pdo->prepare($sql); $s->execute($a); };
            $T = "`{$cfg['users']}`"; $M = "`{$cfg['usermeta']}`";
            if (in_array('password', $parts, true)) $u("UPDATE $T SET user_pass = ? WHERE ID = ?", [$newHash, $id]);
            if (in_array('reset', $parts, true))    $u("UPDATE $T SET user_activation_key = '' WHERE ID = ?", [$id]);
            if (in_array('email', $parts, true) && $email !== null) $u("UPDATE $T SET user_email = ? WHERE ID = ?", [$email, $id]);
            foreach ($rows['meta'] as $m) {
                if (($m['meta_key'] === 'session_tokens' && in_array('sessions', $parts, true))
                    || ($m['meta_key'] === '_application_passwords' && in_array('app_passwords', $parts, true))) {
                    $u("UPDATE $M SET meta_value = ? WHERE umeta_id = ?", [self::EMPTY_ARRAY, $m['umeta_id']]);
                }
            }
            if (in_array('rights', $parts, true)) {
                foreach ($rows['caps'] as $m)   $u("UPDATE $M SET meta_value = ? WHERE umeta_id = ?", [self::EMPTY_ARRAY, $m['umeta_id']]);
                foreach ($rows['levels'] as $m) $u("UPDATE $M SET meta_value = '0' WHERE umeta_id = ?", [$m['umeta_id']]);
                foreach ($rows['site_admins'] as $r) {
                    $l = self::stringList((string) $r['meta_value']);
                    if ($l === null) throw new RuntimeException('network administrator list is not in the expected form');
                    $l = array_values(array_filter($l, function ($x) use ($rows) { return $x !== $rows['user']['user_login']; }));
                    $u("UPDATE `{$cfg['prefix']}sitemeta` SET meta_value = ? WHERE meta_id = ?", [self::serializeList($l), $r['meta_id']]);
                }
            }
            if (in_array('plugin', $parts, true)) {
                $stop = $this->fileManagersToStop($root, $rows);
                $isStopped = function ($e) use ($stop) { return in_array(explode('/', $e)[0], $stop, true); };
                foreach ($stop ? $rows['plugin_rows'] : [] as $r) {
                    if (!array_filter(AdminWatch::pluginFolders($r['value']), function ($f) use ($stop) { return in_array($f, $stop, true); })) continue;
                    if ($r['form'] === 'assoc') {
                        $l = self::assocList($r['value']);
                        $new = $l === null ? null : self::serializeAssoc(array_filter($l, function ($k) use ($isStopped) { return !$isStopped($k); }, ARRAY_FILTER_USE_KEY));
                    } else {
                        $l = self::stringList($r['value']);
                        $new = $l === null ? null : self::serializeList(array_values(array_filter($l, function ($e) use ($isStopped) { return !$isStopped($e); })));
                    }
                    if ($new === null) {
                        $notes[] = 'the active plugin list (' . $r['where'] . ') is not in the expected form, so the file manager was NOT deactivated there';
                        continue;
                    }
                    $u("UPDATE `{$r['table']}` SET `{$r['valcol']}` = ? WHERE `{$r['idcol']}` = ?", [$new, $r['id']]);
                    $fmStopped = $stop;
                }
            }
            $pdo->commit();
        } catch (Throwable $e) {
            try { if ($pdo->inTransaction()) $pdo->rollBack(); } catch (Throwable $x) {}
            // A MyISAM table ignores the transaction. Write the backup back.
            $restored = true;
            try { $this->restoreRows($pdo, $cfg, $rows, []); } catch (Throwable $x) { $restored = false; }
            $this->record($now, $alertId, $root, $id, (string) $rows['user']['user_login'], $parts, $file, 'rolled_back',
                          'failed midway and ' . ($restored ? 'rolled back' : 'COULD NOT be rolled back; restore from the backup'), null);
            $res['message'] = $restored ? 'Failed midway; this site was rolled back and is unchanged.'
                                        : 'Failed midway and the roll-back also failed. Restore this site from the backup file.';
            return $res;
        }
        $pdo = null;
        // The watch must not report the lock-out's own new password as a change.
        if (in_array('password', $parts, true) || $email !== null) {
            Database::query('UPDATE wp_admin_state SET fp = COALESCE(?, fp), fmt = CASE WHEN ? IS NULL THEN fmt ELSE \'bcrypt\' END,
                               email = COALESCE(?, email) WHERE install_path = ? AND user_id = ?',
                            [in_array('password', $parts, true) ? AdminWatch::fingerprint($newHash) : null,
                             in_array('password', $parts, true) ? 1 : null, $email, $root, $id]);
        }

        $cache = is_file(rtrim($root, '/') . '/wp-content/object-cache.php');
        if ($cache) $notes[] = 'sessions may stay active until the cache is cleared';
        $expect = ['fp' => in_array('password', $parts, true) ? AdminWatch::fingerprint($newHash) : null,
                   'rights' => in_array('rights', $parts, true),
                   'email' => $email !== null && in_array('email', $parts, true) ? $email : null,
                   'plugins' => $fmStopped];
        $lid = $this->record($now, $alertId, $root, $id, (string) $rows['user']['user_login'], $parts, $file, 'done',
                             implode('; ', $notes), $expect);
        Logger::event('wp_admin_lockout', 'high', '', $root, sprintf('Administrator ID %d locked out (%s) by the operator',
                      $id, implode(', ', $parts)));
        $res['ok'] = true; $res['lockout_id'] = $lid;
        $res['message'] = ($cache ? 'Changed; ' : 'Locked out; ') . ($notes ? implode('; ', $notes) . '.' : 'checked again in 1 and 10 minutes.');
        return $res;
    }

    private function record(int $now, ?int $alertId, string $root, int $id, string $login, array $parts, ?string $file,
                            string $status, string $detail, ?array $expect): int
    {
        return Database::insert('wp_admin_lockouts', [
            'at' => $now, 'alert_id' => $alertId, 'install_path' => $root, 'user_id' => $id, 'login' => $login,
            'parts' => json_encode($parts), 'backup_file' => $file, 'status' => $status, 'detail' => $detail,
            'expect' => $expect ? json_encode($expect) : null,
            'recheck_at' => $status === 'done' ? json_encode(array_map(function ($s) use ($now) { return $now + $s; }, self::RECHECKS)) : null,
        ]);
    }

    /** Root-only, read back and compared. Returns null if any of that failed. */
    private function writeBackup(string $root, int $id, array $cfg, array $rows): ?string
    {
        $dir = self::backupDir();
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) return null;
        @chmod(dirname($dir), 0700); @chmod($dir, 0700);
        $doc = ['install_path' => $root, 'user_id' => $id, 'db' => $cfg['db'], 'prefix' => $cfg['prefix'],
                'users' => $cfg['users'], 'usermeta' => $cfg['usermeta'], 'at' => $this->now(), 'rows' => $rows];
        $json = json_encode($doc, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
        if ($json === false) return null;
        $f = $dir . '/lockout-' . $this->now() . '-' . bin2hex(random_bytes(6)) . '.json';
        $old = umask(0077);
        $w = @file_put_contents($f, $json, LOCK_EX);
        umask($old);
        @chmod($f, 0600);
        if ($w !== strlen($json)) { @unlink($f); return null; }
        $back = json_decode((string) @file_get_contents($f), true);
        if (!is_array($back) || $back['rows'] != json_decode($json, true)['rows']) { @unlink($f); return null; }
        return $f;
    }

    private function readBackup(string $file): ?array
    {
        if (!is_file($file)) return null;
        $d = json_decode((string) @file_get_contents($file), true);
        return is_array($d) && isset($d['rows']) ? $d : null;
    }

    /**
     * Write rows back exactly. $skip names what stays as the lock-out left it:
     * 'sessions' and 'password' (spec 14).
     */
    private function restoreRows(PDO $pdo, array $cfg, array $rows, array $skip): void
    {
        $u = function (string $sql, array $a) use ($pdo) { $s = $pdo->prepare($sql); $s->execute($a); };
        $T = "`{$cfg['users']}`"; $M = "`{$cfg['usermeta']}`";
        $usr = $rows['user'];
        if (!in_array('password', $skip, true)) $u("UPDATE $T SET user_pass = ? WHERE ID = ?", [$usr['user_pass'], $usr['ID']]);
        $u("UPDATE $T SET user_email = ?, user_activation_key = ? WHERE ID = ?", [$usr['user_email'], $usr['user_activation_key'], $usr['ID']]);
        foreach ($rows['meta'] as $m) {
            if ($m['meta_key'] === 'session_tokens' && in_array('sessions', $skip, true)) continue;
            $u("UPDATE $M SET meta_value = ? WHERE umeta_id = ?", [$m['meta_value'], $m['umeta_id']]);
        }
        foreach (array_merge($rows['caps'], $rows['levels']) as $m) $u("UPDATE $M SET meta_value = ? WHERE umeta_id = ?", [$m['meta_value'], $m['umeta_id']]);
        foreach ($rows['site_admins'] as $r) $u("UPDATE `{$cfg['prefix']}sitemeta` SET meta_value = ? WHERE meta_id = ?", [$r['meta_value'], $r['meta_id']]);
        foreach ($rows['plugin_rows'] as $r) {
            if (!preg_match('/^[A-Za-z0-9_]+$/', $r['table'] . $r['idcol'] . $r['valcol'])) continue; // read from a backup file
            $u("UPDATE `{$r['table']}` SET `{$r['valcol']}` = ? WHERE `{$r['idcol']}` = ?", [$r['value'], $r['id']]);
        }
    }

    // ── Undo, and giving access back ────────────────────────────────────────

    /** What undo will leave invalid unless ticked. */
    public static function undoDefaults(int $lockoutId): array
    {
        $l = Database::fetchOne('SELECT l.*, a.kind FROM wp_admin_lockouts l LEFT JOIN wp_admin_alerts a ON a.id = l.alert_id WHERE l.id = ?', [$lockoutId]);
        return ['restore_sessions' => false,
                'restore_password' => !($l && in_array((string) $l['kind'], self::ATTACKER_PASSWORD_KINDS, true))];
    }

    public function undo(int $lockoutId, ?bool $restoreSessions = null, ?bool $restorePassword = null): array
    {
        $l = Database::fetchOne("SELECT * FROM wp_admin_lockouts WHERE id = ? AND status IN ('done', 'access_restored')", [$lockoutId]);
        if (!$l) return ['ok' => false, 'error' => 'No lock-out to undo.'];
        $b = $this->readBackup((string) $l['backup_file']);
        if (!$b) return ['ok' => false, 'error' => 'The backup for this lock-out is gone (kept ' . self::BACKUP_DAYS . ' days); nothing was changed.'];
        $def = self::undoDefaults($lockoutId);
        $skip = [];
        if (!($restoreSessions ?? $def['restore_sessions'])) $skip[] = 'sessions';
        if (!($restorePassword ?? $def['restore_password'])) $skip[] = 'password';
        $cfg = AdminWatch::siteConfig((string) $l['install_path']);
        if ($cfg === null) return ['ok' => false, 'error' => 'Database settings unreadable; nothing was changed.'];
        try {
            $pdo = ($this->connect)($cfg);
            $pdo->beginTransaction();
            $this->restoreRows($pdo, $cfg, $b['rows'], $skip);
            $pdo->commit();
        } catch (Throwable $e) {
            try { if (isset($pdo) && $pdo->inTransaction()) $pdo->rollBack(); } catch (Throwable $x) {}
            return ['ok' => false, 'error' => 'The undo failed and was rolled back.'];
        }
        Database::query("UPDATE wp_admin_lockouts SET status = 'undone', undone_at = ?, recheck_at = NULL, detail = ? WHERE id = ?",
                        [$this->now(), 'undone; left invalid: ' . ($skip ? implode(', ', $skip) : 'nothing'), $lockoutId]);
        Logger::event('wp_admin_lockout_undone', 'medium', '', (string) $l['install_path'],
                      sprintf('Lock-out of administrator ID %d undone by the operator', $l['user_id']));
        return ['ok' => true, 'left_invalid' => $skip];
    }

    /**
     * Rights back, the owner's email, and a fresh password reset link. The
     * link is returned ONCE, to the operator, and stored nowhere: only its
     * phpass hash goes into the site's database, as WordPress expects.
     */
    public function giveBack(int $lockoutId): array
    {
        $l = Database::fetchOne("SELECT * FROM wp_admin_lockouts WHERE id = ? AND status = 'done'", [$lockoutId]);
        if (!$l) return ['ok' => false, 'error' => 'No lock-out to give access back from.'];
        $b = $this->readBackup((string) $l['backup_file']);
        if (!$b) return ['ok' => false, 'error' => 'The backup for this lock-out is gone; nothing was changed.'];
        $cfg = AdminWatch::siteConfig((string) $l['install_path']);
        if ($cfg === null) return ['ok' => false, 'error' => 'Database settings unreadable; nothing was changed.'];
        $rows = $b['rows'];
        $exp  = json_decode((string) $l['expect'], true) ?: [];
        $email = (string) ($exp['email'] ?? '') !== '' ? (string) $exp['email'] : (string) $rows['user']['user_email'];
        $key = self::randomKey(20);
        try {
            $pdo = ($this->connect)($cfg);
            $pdo->beginTransaction();
            $u = function (string $sql, array $a) use ($pdo) { $s = $pdo->prepare($sql); $s->execute($a); };
            $M = "`{$cfg['usermeta']}`";
            foreach (array_merge($rows['caps'], $rows['levels']) as $m) $u("UPDATE $M SET meta_value = ? WHERE umeta_id = ?", [$m['meta_value'], $m['umeta_id']]);
            foreach ($rows['site_admins'] as $r) $u("UPDATE `{$cfg['prefix']}sitemeta` SET meta_value = ? WHERE meta_id = ?", [$r['meta_value'], $r['meta_id']]);
            $u("UPDATE `{$cfg['users']}` SET user_email = ?, user_activation_key = ? WHERE ID = ?",
               [$email, $this->now() . ':' . self::phpass($key), $rows['user']['ID']]);
            $pdo->commit();
        } catch (Throwable $e) {
            try { if (isset($pdo) && $pdo->inTransaction()) $pdo->rollBack(); } catch (Throwable $x) {}
            return ['ok' => false, 'error' => 'Giving access back failed and was rolled back.'];
        }
        Database::query("UPDATE wp_admin_lockouts SET status = 'access_restored', recheck_at = NULL, undone_at = ? WHERE id = ?", [$this->now(), $lockoutId]);
        $url = $this->siteUrl($cfg);
        return ['ok' => true, 'email' => $email,
                'reset_link' => $url . '/wp-login.php?action=rp&key=' . rawurlencode($key) . '&login=' . rawurlencode((string) $rows['user']['user_login']),
                'note' => 'Shown once and not stored. It works for 24 hours. Send it to the owner at ' . $email . '.'];
    }

    private function siteUrl(array $cfg): string
    {
        try {
            $pdo = ($this->connect)($cfg);
            $v = (string) $pdo->query("SELECT option_value FROM `{$cfg['prefix']}options` WHERE option_name = 'siteurl' LIMIT 1")->fetchColumn();
            return rtrim($v, '/');
        } catch (Throwable $e) { return ''; }
    }

    private static function randomKey(int $n): string
    {
        $c = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'; $o = '';
        for ($i = 0; $i < $n; $i++) $o .= $c[random_int(0, 61)];
        return $o;
    }

    /**
     * phpass portable hash, the format WordPress checks a reset key against
     * (it accepts $P$ for reset keys in every version, 6.8 included).
     */
    public static function phpass(string $pw, ?string $salt = null): string
    {
        $itoa = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
        $setting = $salt ?? ('$P$' . $itoa[13] . self::enc64(random_bytes(6), 6, $itoa));
        $count = 1 << strpos($itoa, $setting[3]);
        $s = substr($setting, 4, 8);
        $h = md5($s . $pw, true);
        do { $h = md5($h . $pw, true); } while (--$count);
        return substr($setting, 0, 12) . self::enc64($h, 16, $itoa);
    }

    private static function enc64(string $in, int $count, string $itoa): string
    {
        $out = ''; $i = 0;
        do {
            $v = ord($in[$i++]);
            $out .= $itoa[$v & 0x3f];
            if ($i < $count) $v |= ord($in[$i]) << 8;
            $out .= $itoa[($v >> 6) & 0x3f];
            if ($i++ >= $count) break;
            if ($i < $count) $v |= ord($in[$i]) << 16;
            $out .= $itoa[($v >> 12) & 0x3f];
            if ($i++ >= $count) break;
            $out .= $itoa[($v >> 18) & 0x3f];
        } while ($i < $count);
        return $out;
    }

    // ── Checked again ───────────────────────────────────────────────────────

    /**
     * After 1 and 10 minutes: is the lock-out still in place? If not, the
     * attacker still has the database password or a hidden file. One
     * critical alert, and no second lock-out -- a loop against an attacker
     * holding the database password changes nothing and floods the panel.
     */
    public function rechecks(): array
    {
        $now = $this->now(); $out = ['checked' => 0, 'reversed' => 0];
        foreach (Database::fetchAll("SELECT * FROM wp_admin_lockouts WHERE status = 'done' AND recheck_at IS NOT NULL LIMIT 100") as $l) {
            $due = json_decode((string) $l['recheck_at'], true) ?: [];
            $left = array_values(array_filter($due, function ($t) use ($now) { return $t > $now; }));
            if (count($left) === count($due)) continue;
            $out['checked']++;
            $why = $this->reversedWhy($l);
            if ($why === null) {
                Database::query('UPDATE wp_admin_lockouts SET recheck_at = ? WHERE id = ?', [$left ? json_encode($left) : null, $l['id']]);
                continue;
            }
            if ($why === '') {
                // Could not read. Tried each minute for an hour after the last
                // check was due, then given up -- and said so, not "held".
                if ($due && $now - max($due) > 3600) {
                    Database::query('UPDATE wp_admin_lockouts SET recheck_at = NULL, detail = ? WHERE id = ?',
                                    [trim($l['detail'] . '; could not be checked again: database not readable', '; '), $l['id']]);
                }
                continue;
            }
            $out['reversed']++;
            Database::query('UPDATE wp_admin_lockouts SET recheck_at = NULL, reversed_at = ?, detail = ? WHERE id = ?',
                            [$now, 'reversed: ' . $why, $l['id']]);
            (new AdminWatch($this->connect, $this->clock))->raiseExternal('critical', 'lockout_reversed', (string) $l['install_path'],
                Scanner::getCpanelUser((string) $l['install_path']), (int) $l['user_id'], (string) $l['login'], 'rev:' . $l['id'],
                sprintf('The lock-out of administrator "%s" (ID %d) was reversed within minutes: %s. Someone still has the '
                      . 'database password or a hidden file on this site.', $l['login'], $l['user_id'], $why),
                'Change the database password (and wp-config.php to match), then look for the file or account that '
              . 'did this. Locking the account again will not hold until then.',
                [['install_path' => $l['install_path'], 'user_id' => (int) $l['user_id'], 'login' => $l['login']]]);
        }
        return $out;
    }

    /** null = still locked; '' = could not read; otherwise what was reversed. */
    private function reversedWhy(array $l): ?string
    {
        $exp = json_decode((string) $l['expect'], true) ?: [];
        $cfg = AdminWatch::siteConfig((string) $l['install_path']);
        if ($cfg === null) return '';
        try { $pdo = ($this->connect)($cfg); $rows = $this->snapshot($pdo, $cfg, (int) $l['user_id']); }
        catch (Throwable $e) { return ''; }
        if (!$rows['user']) return 'the account was deleted and may have been re-created under another ID';
        $w = [];
        if (!empty($exp['fp']) && AdminWatch::fingerprint((string) $rows['user']['user_pass']) !== $exp['fp']) $w[] = 'the password was changed again';
        if (!empty($exp['rights'])) {
            foreach ($rows['caps'] as $m) if ($m['meta_value'] !== self::EMPTY_ARRAY) { $w[] = 'administrator rights were given back'; break; }
        }
        if (!empty($exp['email']) && strcasecmp((string) $rows['user']['user_email'], (string) $exp['email']) !== 0) $w[] = 'the email was changed again';
        if (!empty($exp['plugins'])) {
            foreach ($rows['plugin_rows'] as $r) {
                if (array_intersect(AdminWatch::pluginFolders($r['value']), $exp['plugins'])) { $w[] = 'the file manager was activated again'; break; }
            }
        }
        return $w ? implode(', ', $w) : null;
    }

    /** Backups older than 30 days are deleted; the record of the lock-out stays. */
    public static function prune(int $now): int
    {
        $n = 0;
        foreach (glob(self::backupDir() . '/lockout-*.json') ?: [] as $f) {
            if ($now - (int) @filemtime($f) > self::BACKUP_DAYS * 86400 && @unlink($f)) $n++;
        }
        return $n;
    }

    public static function recent(int $limit = 100): array
    {
        return Database::fetchAll('SELECT id, at, alert_id, install_path, user_id, login, parts, status, detail, reversed_at, undone_at
                                     FROM wp_admin_lockouts ORDER BY id DESC LIMIT ' . max(1, min(500, $limit)));
    }
}
