<?php

require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/MailboxNames.php';
require_once __DIR__ . '/MailboxInventory.php';
require_once __DIR__ . '/MailboxSignins.php';
require_once __DIR__ . '/MailboxLock.php';

/**
 * ServerScrub — planted mailboxes (SERV-194).
 *
 * WHAT HAPPENED. On 2 Dec 2026, in about 8 minutes, 160 mailboxes appeared on
 * 105 accounts of one production server, every name a word, a dash and four
 * random letters. Nobody ever used them as people do. 27 of them later signed
 * in through webmail and SMTP and sent 167 messages until 19 Dec. MailGuard
 * watches sending and BruteForce watches failed sign-ins; nothing looked at
 * which mailboxes exist, so ServerScrub said nothing for 17 days.
 *
 * WHAT THIS REPORTS. Two things, and only these:
 *   1. Many mailboxes created: >= MASS_COUNT mailboxes on >= MASS_ACCOUNTS
 *      accounts within MASS_WINDOW seconds. Critical. One report per burst;
 *      a burst that grows over several runs is the same burst.
 *   2. A suspicious new mailbox: under NEW_DAYS old, a random-looking name
 *      (or the shared name of a burst), AND a sign-in from an address no
 *      other user of the account has used in ADDR_DAYS. High. A name alone or
 *      an address alone is never reported.
 *
 * WHAT IT NEVER DOES. Lock, delete, or change a password by itself. Locking is
 * MailboxLock, reached only from lock() below, which only the operator's
 * confirmed click (CLI or API) calls.
 *
 * FIRST RUN IS THE BASELINE. Every mailbox present when an account is first
 * looked at raises nothing. reviewPast() offers a one-time look back over
 * folder dates, labelled as such; a mailbox with no folder has an unknown
 * creation time and is shown as unknown.
 *
 * Independent of Mail Shield: it reads lists and logs, and Mail Shield can
 * stay off.
 */
class MailboxWatch
{
    // Analyst defaults (SERV-194). Each is a setting of the same name.
    public const DEFAULTS = [
        'mbw_mass_count'    => 10,
        'mbw_mass_accounts' => 5,
        'mbw_mass_window'   => 600,
        'mbw_new_days'      => 30,
        'mbw_addr_days'     => 30,
        'mbw_run_secs'      => 30,
        'mbw_log_lines'     => MailboxSignins::LINES,
        'mbw_max_accounts'  => MailboxInventory::MAX_ACCOUNTS,
        'mbw_max_mailboxes' => MailboxInventory::MAX_MAILBOXES,
    ];

    public static function cfg(string $k): int
    {
        $v = Database::setting($k, null);
        return ($v !== null && is_numeric($v) && (int) $v > 0) ? (int) $v : (int) self::DEFAULTS[$k];
    }

    public static function ensureSchema(): void
    {
        $db = Database::get();
        $db->exec("CREATE TABLE IF NOT EXISTS mbw_mailbox (
            mailbox TEXT PRIMARY KEY, account TEXT NOT NULL, domain TEXT NOT NULL,
            first_seen INTEGER NOT NULL, created INTEGER, created_src TEXT NOT NULL DEFAULT 'unknown',
            folder_mtime INTEGER, folder_ctime INTEGER, baseline INTEGER NOT NULL DEFAULT 0,
            restored INTEGER NOT NULL DEFAULT 0, random_reason TEXT NOT NULL DEFAULT '',
            burst_id INTEGER, why TEXT NOT NULL DEFAULT '[]', listed_at INTEGER, alerted INTEGER NOT NULL DEFAULT 0,
            verdict TEXT NOT NULL DEFAULT '', verdict_by TEXT NOT NULL DEFAULT '', verdict_at INTEGER,
            last_login_ts INTEGER, last_login_ip TEXT NOT NULL DEFAULT '', last_login_via TEXT NOT NULL DEFAULT '',
            sent INTEGER NOT NULL DEFAULT 0, locked INTEGER NOT NULL DEFAULT 0, lock_before TEXT NOT NULL DEFAULT '',
            locked_at INTEGER, locked_by TEXT NOT NULL DEFAULT '', gone_at INTEGER)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_mbw_acct ON mbw_mailbox(account)");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_mbw_created ON mbw_mailbox(baseline, created)");
        $db->exec("CREATE TABLE IF NOT EXISTS mbw_account (
            account TEXT PRIMARY KEY, first_checked INTEGER, last_checked INTEGER,
            baseline_due INTEGER NOT NULL DEFAULT 0)");
        $db->exec("CREATE TABLE IF NOT EXISTS mbw_addr (
            account TEXT NOT NULL, mailbox TEXT NOT NULL, ip TEXT NOT NULL,
            first_ts INTEGER NOT NULL, last_ts INTEGER NOT NULL, via TEXT NOT NULL DEFAULT '', n INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (account, mailbox, ip))");
        $db->exec("CREATE INDEX IF NOT EXISTS idx_mbw_addr_ip ON mbw_addr(account, ip, last_ts)");
        $db->exec("CREATE TABLE IF NOT EXISTS mbw_burst (
            id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL DEFAULT 'live',
            start_ts INTEGER NOT NULL, end_ts INTEGER NOT NULL, n INTEGER NOT NULL, accounts INTEGER NOT NULL,
            pattern TEXT NOT NULL DEFAULT '', pattern_n INTEGER NOT NULL DEFAULT 0, restored INTEGER NOT NULL DEFAULT 0,
            time_src TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT 'critical',
            state TEXT NOT NULL DEFAULT 'open', reported_at INTEGER, accepted_by TEXT NOT NULL DEFAULT '', accepted_at INTEGER)");
        $db->exec("CREATE TABLE IF NOT EXISTS mbw_action (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, by_who TEXT NOT NULL, action TEXT NOT NULL,
            mailbox TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '')");
    }

    // ── One pass ─────────────────────────────────────────────────────────────

    /**
     * One run: inventory, sign-ins, judgments. Bounded by mbw_run_secs.
     * @param array{now?:int} $o
     * @return array status, also kept in setting mbw_status
     */
    public static function run(array $o = []): array
    {
        $now = (int) ($o['now'] ?? time());
        $t0 = microtime(true);
        $deadline = $t0 + self::cfg('mbw_run_secs');
        self::ensureSchema();
        $lock = self::processLock();
        if ($lock === null) {
            return ['ok' => false, 'reason' => 'another run is in progress'];
        }
        $cpanel = MailboxInventory::isCpanel();
        $status = ['ts' => $now, 'platform' => $cpanel ? 'cpanel' : 'linux', 'sources' => [], 'unchecked' => [],
                   'accounts_checked' => 0, 'mailboxes' => 0, 'new' => 0, 'bursts' => 0, 'listed' => 0, 'learning' => ''];
        try {
            self::inventory($cpanel, $now, $deadline, $status);
            self::signins($cpanel, $now, $status);
            $status['bursts'] = self::judgeMass($now);
            $status['listed'] = self::judgeNew($now, $status);
        } finally {
            $status['secs'] = round(microtime(true) - $t0, 2);
            Database::setSetting('mbw_status', (string) json_encode($status, JSON_UNESCAPED_SLASHES));
            flock($lock, LOCK_UN);
            fclose($lock);
        }
        return $status;
    }

    /** @return resource|null */
    private static function processLock()
    {
        $f = dirname(SG_DB) . '/mailbox-watch.lock';
        $h = @fopen($f, 'c');
        if (!$h) { return null; }
        if (!flock($h, LOCK_EX | LOCK_NB)) { fclose($h); return null; }
        return $h;
    }

    private static function inventory(bool $cpanel, int $now, float $deadline, array &$status): void
    {
        $maxA = self::cfg('mbw_max_accounts');
        $maxM = self::cfg('mbw_max_mailboxes');
        $byAccount = [];
        if ($cpanel) {
            $a = MailboxInventory::accounts();
            $status['sources'][] = $a['source'];
            $accounts = $a['accounts'];
        } else {
            $l = MailboxInventory::linuxMailboxes(self::linuxLists(), (string) Database::setting('mbw_linux_mail_base', '/var/vmail'));
            foreach ($l['sources'] as $s) { $status['sources'][] = $s; }
            foreach ($l['mailboxes'] as $mb => $row) { $byAccount[$row['account']][$mb] = $row; }
            $accounts = array_fill_keys(array_keys($byAccount), '');
            ksort($accounts);
        }
        if (count($accounts) > $maxA) {
            $status['unchecked'][] = sprintf('not checked: %d accounts past the limit of %d', count($accounts) - $maxA, $maxA);
            $accounts = array_slice($accounts, 0, $maxA, true);
        }
        // Accounts present on the very first run are the baseline. Once, inside
        // the lock (Database::runOnce): the scheduler and a CLI run arriving
        // together must not each decide they were first.
        Database::runOnce('mbw_baseline_v1', function (PDO $db) use ($accounts, $now) {
            $st = $db->prepare("INSERT OR IGNORE INTO mbw_account (account, baseline_due) VALUES (?, 1)");
            foreach (array_keys($accounts) as $acct) { $st->execute([(string) $acct]); }
            $db->prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('mbw_installed_at', ?)")->execute([(string) $now]);
        });
        $known = [];
        foreach (Database::fetchAll("SELECT account, last_checked, first_checked, baseline_due FROM mbw_account") as $r) {
            $known[$r['account']] = $r;
        }

        // Rotate where a run starts so a time limit never starves the same accounts.
        $names = array_keys($accounts);
        $cursor = (int) Database::setting('mbw_cursor', '0');
        if ($cursor >= count($names)) { $cursor = 0; }
        $order = array_merge(array_slice($names, $cursor), array_slice($names, 0, $cursor));
        $seen = 0;
        $done = 0;
        $db = Database::get();
        foreach ($order as $i => $acct) {
            $acct = (string) $acct;
            if (microtime(true) > $deadline) {
                $status['unchecked'][] = sprintf('not checked: %d accounts, time limit of %d s reached', count($order) - $i, self::cfg('mbw_run_secs'));
                break;
            }
            if ($seen >= $maxM) {
                $status['unchecked'][] = sprintf('not checked: %d accounts, past the limit of %d mailboxes', count($order) - $i, $maxM);
                break;
            }
            if ($cpanel) {
                $r = MailboxInventory::cpanelMailboxes($acct, (string) $accounts[$acct]);
                if (!$r['ok']) { $status['unchecked'][] = "account $acct " . $r['reason']; continue; }
                $boxes = $r['mailboxes'];
            } else {
                $boxes = $byAccount[$acct] ?? [];
            }
            $seen += count($boxes);
            $k = $known[$acct] ?? null;
            $db->beginTransaction();
            try {
                $status['new'] += self::applyAccount($acct, $boxes, $k, $now);
                $db->commit();
            } catch (Throwable $e) {
                $db->rollBack();
                $status['unchecked'][] = "account $acct not checked: " . $e->getMessage();
                continue;
            }
            $done++;
        }
        Database::setSetting('mbw_cursor', (string) (count($names) ? ($cursor + $done) % count($names) : 0));
        $status['accounts_checked'] = $done;
        $status['mailboxes'] = $seen;
    }

    /** @return string[] */
    private static function linuxLists(): array
    {
        $v = trim((string) Database::setting('mbw_linux_lists', ''));
        return $v === '' ? [] : array_values(array_filter(array_map('trim', explode(',', $v)), 'strlen'));
    }

    /** Write one account's mailboxes. Returns how many are new. */
    private static function applyAccount(string $acct, array $boxes, ?array $k, int $now): int
    {
        $baseline = $k !== null && (int) $k['baseline_due'] === 1;
        $prev = $k !== null ? (int) ($k['last_checked'] ?: $k['first_checked'] ?: 0) : 0;
        $have = [];
        foreach (Database::fetchAll("SELECT mailbox, gone_at FROM mbw_mailbox WHERE account = ?", [$acct]) as $r) {
            $have[$r['mailbox']] = $r['gone_at'];
        }
        $new = 0;
        foreach ($boxes as $mb => $b) {
            if (array_key_exists($mb, $have) && $have[$mb] === null) {
                Database::query("UPDATE mbw_mailbox SET folder_mtime = ?, folder_ctime = ? WHERE mailbox = ?",
                                [$b['mtime'], $b['ctime'], $mb]);
                continue;
            }
            $local = (string) strstr($mb, '@', true);
            if ($baseline) {
                $created = null; $src = 'before watch';
            } elseif ($b['ctime'] !== null && $b['ctime'] >= $prev - 300 && $b['ctime'] <= $now + 60) {
                // The folder was made since the last look: its date is the creation.
                $created = (int) $b['ctime']; $src = 'folder';
            } else {
                $created = $now; $src = $prev ? 'seen' : 'seen (first look at this account)';
            }
            $restored = !$baseline && $b['mtime'] !== null && $created !== null && $b['mtime'] < $created - 86400 ? 1 : 0;
            Database::query("INSERT OR REPLACE INTO mbw_mailbox (mailbox, account, domain, first_seen, created, created_src,
                    folder_mtime, folder_ctime, baseline, restored, random_reason, gone_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,NULL)",
                [$mb, $acct, $b['domain'], $now, $created, $src, $b['mtime'], $b['ctime'], $baseline ? 1 : 0, $restored,
                 MailboxNames::randomReason($local)]);
            if (!$baseline) { $new++; }
        }
        foreach ($have as $mb => $gone) {
            if ($gone === null && !isset($boxes[$mb])) {
                Database::query("UPDATE mbw_mailbox SET gone_at = ? WHERE mailbox = ?", [$now, $mb]);
            }
        }
        if ($k === null) {
            Database::query("INSERT INTO mbw_account (account, first_checked, last_checked, baseline_due) VALUES (?,?,?,0)",
                            [$acct, $now, $now]);
        } else {
            Database::query("UPDATE mbw_account SET last_checked = ?, first_checked = COALESCE(first_checked, ?), baseline_due = 0
                             WHERE account = ?", [$now, $now, $acct]);
        }
        return $new;
    }

    private static function signins(bool $cpanel, int $now, array &$status): void
    {
        $r = MailboxSignins::read($cpanel, self::cfg('mbw_log_lines'), $now);
        foreach ($r['sources'] as $s) { $status['sources'][] = $s; }
        $since = (int) Database::setting('mbw_history_since', '0');
        $first = $r['oldest'] !== null ? (int) $r['oldest'] : $now;
        if ($since === 0 || $first < $since) { Database::setSetting('mbw_history_since', (string) $first); }

        $acctOf = [];
        $agg = [];
        $unknown = 0;
        foreach ($r['events'] as $e) {
            [$ts, $who, $ip, $via, $sent] = $e;
            if ($who[0] === '@') {
                $acct = substr($who, 1); $mb = '';
            } else {
                if (!array_key_exists($who, $acctOf)) {
                    $row = Database::fetchOne("SELECT account FROM mbw_mailbox WHERE mailbox = ?", [$who]);
                    $acctOf[$who] = $row ? (string) $row['account'] : null;
                }
                $acct = $acctOf[$who];
                if ($acct === null && !$cpanel && strpos($who, '@') !== false) { $acct = substr($who, strpos($who, '@') + 1); }
                if ($acct === null && $cpanel && strpos($who, '@') === false && preg_match('/^[a-z0-9_-]{1,32}$/', $who)) {
                    $acct = $who; $who = '';     // the account owner signing in to mail with the login name
                }
                if ($acct === null) { $unknown++; continue; }
                $mb = $who;
            }
            $key = "$acct\0$mb\0$ip";
            if (!isset($agg[$key])) { $agg[$key] = [$acct, $mb, $ip, $ts, $ts, $via, 0, 0]; }
            $a = &$agg[$key];
            $a[3] = min($a[3], $ts);
            if ($ts >= $a[4]) { $a[4] = $ts; $a[5] = $via; }
            $a[6]++;
            $a[7] += $sent;
            unset($a);
        }
        if ($unknown) { $status['unchecked'][] = "$unknown sign-in(s) to mailboxes not in the list were not attributed"; }
        $db = Database::get();
        $db->beginTransaction();
        try {
            $up = $db->prepare("INSERT INTO mbw_addr (account, mailbox, ip, first_ts, last_ts, via, n) VALUES (?,?,?,?,?,?,?)
                ON CONFLICT(account, mailbox, ip) DO UPDATE SET first_ts = MIN(first_ts, excluded.first_ts),
                last_ts = MAX(last_ts, excluded.last_ts), via = CASE WHEN excluded.last_ts >= last_ts THEN excluded.via ELSE via END,
                n = n + excluded.n");
            $mbu = $db->prepare("UPDATE mbw_mailbox SET sent = sent + ?,
                last_login_ip = CASE WHEN COALESCE(last_login_ts, 0) <= ? THEN ? ELSE last_login_ip END,
                last_login_via = CASE WHEN COALESCE(last_login_ts, 0) <= ? THEN ? ELSE last_login_via END,
                last_login_ts = MAX(COALESCE(last_login_ts, 0), ?) WHERE mailbox = ?");
            foreach ($agg as $a) {
                $up->execute([$a[0], $a[1], $a[2], $a[3], $a[4], $a[5], $a[6]]);
                if ($a[1] !== '') { $mbu->execute([$a[7], $a[4], $a[2], $a[4], $a[5], $a[4], $a[1]]); }
            }
            // Addresses older than the look-back are not evidence of anything.
            $db->prepare("DELETE FROM mbw_addr WHERE last_ts < ?")->execute([$now - 2 * 86400 * self::cfg('mbw_addr_days')]);
            $db->commit();
        } catch (Throwable $e) {
            $db->rollBack();
            $status['unchecked'][] = 'sign-ins not recorded: ' . $e->getMessage();
        }
    }

    // ── Judgments ────────────────────────────────────────────────────────────

    /**
     * Find bursts in a time-ordered list of [mailbox, account, ts]: chains with
     * gaps no wider than the window, kept only when some window of that width
     * holds >= count mailboxes on >= accounts accounts.
     * @return array<int,array> each a list of the rows in one burst
     */
    public static function bursts(array $rows, int $count, int $accounts, int $window): array
    {
        $out = [];
        $chain = [];
        $flush = function () use (&$chain, &$out, $count, $accounts, $window) {
            if (count($chain) >= $count && self::windowHolds($chain, $count, $accounts, $window)) { $out[] = $chain; }
            $chain = [];
        };
        foreach ($rows as $r) {
            if ($chain && $r[2] - $chain[count($chain) - 1][2] > $window) { $flush(); }
            $chain[] = $r;
        }
        $flush();
        return $out;
    }

    private static function windowHolds(array $rows, int $count, int $accounts, int $window): bool
    {
        $i = 0; $acc = [];
        foreach ($rows as $j => $r) {
            $acc[$r[1]] = ($acc[$r[1]] ?? 0) + 1;
            while ($r[2] - $rows[$i][2] > $window) {
                if (--$acc[$rows[$i][1]] === 0) { unset($acc[$rows[$i][1]]); }
                $i++;
            }
            if ($j - $i + 1 >= $count && count($acc) >= $accounts) { return true; }
        }
        return false;
    }

    /** Requirement 1. Returns the number of open live bursts. */
    private static function judgeMass(int $now): int
    {
        $rows = [];
        foreach (Database::fetchAll("SELECT mailbox, account, created, burst_id, restored, created_src FROM mbw_mailbox
                 WHERE baseline = 0 AND verdict <> 'accepted' AND created IS NOT NULL AND created >= ?
                 ORDER BY created, mailbox", [$now - 86400]) as $r) {
            $rows[] = [$r['mailbox'], $r['account'], (int) $r['created'], $r['burst_id'], (int) $r['restored'], $r['created_src']];
        }
        foreach (self::bursts($rows, self::cfg('mbw_mass_count'), self::cfg('mbw_mass_accounts'), self::cfg('mbw_mass_window')) as $b) {
            self::recordBurst($b, 'live', $now);
        }
        return (int) (Database::fetchOne("SELECT COUNT(*) c FROM mbw_burst WHERE kind = 'live' AND state = 'open'")['c'] ?? 0);
    }

    /** Store a burst (or grow the one it continues) and report it once. */
    private static function recordBurst(array $b, string $kind, int $now): int
    {
        $ids = array_values(array_unique(array_filter(array_column($b, 3), function ($x) { return $x !== null; })));
        $id = $ids ? (int) min($ids) : 0;
        if ($id) {
            $row = Database::fetchOne("SELECT state FROM mbw_burst WHERE id = ?", [$id]);
            if ($row && $row['state'] === 'accepted') { $id = 0; }   // after an accepted batch: a new burst
        }
        $mbs = array_column($b, 0);
        $accts = count(array_unique(array_column($b, 1)));
        $start = (int) $b[0][2];
        $end = (int) $b[count($b) - 1][2];
        $locals = array_map(function ($m) { return (string) strstr($m, '@', true); }, $mbs);
        $pat = MailboxNames::sharedPattern($locals);
        $restored = array_sum(array_column($b, 4));
        $srcs = array_count_values(array_column($b, 5));
        arsort($srcs);
        $timeSrc = implode(', ', array_map(function ($k, $v) { return "$v by " . self::srcLabel($k); }, array_keys($srcs), $srcs));
        // Mostly folders older than the mailboxes: a restore or migration
        // brought old mail with it. Still listed (req 6), not critical.
        $severity = $kind === 'past' ? 'info' : ($restored * 5 >= count($b) * 4 ? 'medium' : 'critical');
        $fields = [$start, $end, count($b), $accts, $pat['pattern'] ?? '', $pat['count'] ?? 0, $restored, $timeSrc, $severity];
        $isNew = !$id;
        if ($isNew) {
            Database::query("INSERT INTO mbw_burst (kind, start_ts, end_ts, n, accounts, pattern, pattern_n, restored, time_src, severity)
                             VALUES (?,?,?,?,?,?,?,?,?,?)", array_merge([$kind], $fields));
            $id = (int) Database::get()->lastInsertId();
        } else {
            Database::query("UPDATE mbw_burst SET start_ts = MIN(start_ts, ?), end_ts = MAX(end_ts, ?), n = ?, accounts = ?,
                             pattern = ?, pattern_n = ?, restored = ?, time_src = ?, severity = ? WHERE id = ?",
                            array_merge($fields, [$id]));
        }
        $db = Database::get();
        $st = $db->prepare("UPDATE mbw_mailbox SET burst_id = ? WHERE mailbox = ?");
        foreach ($mbs as $m) { $st->execute([$id, $m]); }
        if ($isNew && $kind === 'live') {
            Logger::event('mailbox_mass_created', $severity, '', 'mailboxes', self::burstText(self::burst($id)));
            Database::query("UPDATE mbw_burst SET reported_at = ? WHERE id = ?", [$now, $id]);
        }
        return $id;
    }

    public static function srcLabel(string $src): string
    {
        $m = ['folder' => 'folder date', 'seen' => 'first seen by ServerScrub (within one run)',
              'seen (first look at this account)' => 'first seen by ServerScrub (first look at the account)',
              'folder (no later than)' => 'folder date (no later than)', 'before watch' => 'unknown (before ServerScrub watched)',
              'unknown' => 'unknown'];
        return $m[$src] ?? $src;
    }

    public static function burst(int $id): ?array
    {
        return Database::fetchOne("SELECT * FROM mbw_burst WHERE id = ?", [$id]);
    }

    public static function burstText(?array $b): string
    {
        if (!$b) { return ''; }
        $mins = max(1, (int) round(((int) $b['end_ts'] - (int) $b['start_ts']) / 60));
        $t = sprintf('Many mailboxes created: %d on %d accounts in %d min (%s to %s; creation time: %s).',
                     $b['n'], $b['accounts'], $mins, date('Y-m-d H:i', (int) $b['start_ts']), date('H:i', (int) $b['end_ts']), $b['time_src']);
        if ($b['pattern'] !== '') { $t .= sprintf(' %d share the name pattern %s.', $b['pattern_n'], $b['pattern']); }
        if ((int) $b['restored'] * 5 >= (int) $b['n'] * 4) {
            $t .= ' Most of their folders are older than the mailboxes, which a restore or migration does.';
        }
        return $t . ' Nothing was locked. Review them in the mailbox list; accept the batch if this was you.';
    }

    /** Requirement 2. Returns how many mailboxes are listed and open. */
    private static function judgeNew(int $now, array &$status): int
    {
        $newSecs = 86400 * self::cfg('mbw_new_days');
        $addrSecs = 86400 * self::cfg('mbw_addr_days');
        $since = (int) Database::setting('mbw_history_since', (string) $now);
        $histDays = (int) floor(max(0, $now - $since) / 86400);
        $learning = $now - $since < $addrSecs;
        $status['learning'] = $learning ? sprintf('still learning: %d of %d days of sign-in addresses', $histDays, self::cfg('mbw_addr_days')) : '';
        $patterns = [];
        foreach (Database::fetchAll("SELECT id, pattern FROM mbw_burst WHERE pattern <> ''") as $b) { $patterns[(int) $b['id']] = $b['pattern']; }

        foreach (Database::fetchAll("SELECT * FROM mbw_mailbox WHERE baseline = 0 AND gone_at IS NULL AND verdict = ''
                 AND restored = 0 AND created IS NOT NULL AND created >= ?", [$now - $newSecs]) as $m) {
            $why = [];
            if ($m['burst_id'] !== null) {
                $b = self::burst((int) $m['burst_id']);
                if ($b && $b['state'] === 'open') { $why[] = sprintf('one of %d mailboxes created together (burst #%d)', $b['n'], $b['id']); }
            }
            $local = (string) strstr($m['mailbox'], '@', true);
            $nameWhy = (string) $m['random_reason'];
            if ($nameWhy === '' && $m['burst_id'] !== null && isset($patterns[(int) $m['burst_id']])
                && MailboxNames::shape($local) === $patterns[(int) $m['burst_id']]) {
                $nameWhy = 'name follows the pattern ' . $patterns[(int) $m['burst_id']] . ' of a burst';
            }
            $newAddr = null;
            if ($nameWhy !== '') {
                foreach (Database::fetchAll("SELECT ip, via, last_ts FROM mbw_addr WHERE account = ? AND mailbox = ? AND last_ts >= ?
                         ORDER BY last_ts DESC", [$m['account'], $m['mailbox'], (int) $m['created']]) as $a) {
                    $shared = Database::fetchOne("SELECT 1 x FROM mbw_addr WHERE account = ? AND ip = ? AND mailbox <> ? AND last_ts >= ? LIMIT 1",
                                                 [$m['account'], $a['ip'], $m['mailbox'], $now - $addrSecs]);
                    if (!$shared) { $newAddr = $a; break; }
                }
            }
            if ($newAddr !== null) {
                $why[] = sprintf('new mailbox with a random-looking name (%s) signed in by %s from %s, which no other user of the account has used in %d days%s',
                                 $nameWhy, $newAddr['via'], $newAddr['ip'], self::cfg('mbw_addr_days'),
                                 $learning ? ' (' . $status['learning'] . ')' : '');
            }
            $old = json_decode((string) $m['why'], true) ?: [];
            if ($why !== $old) {
                Database::query("UPDATE mbw_mailbox SET why = ?, listed_at = COALESCE(listed_at, ?) WHERE mailbox = ?",
                                [json_encode($why, JSON_UNESCAPED_SLASHES), $why ? $now : null, $m['mailbox']]);
            }
            if ($newAddr !== null && !(int) $m['alerted']) {
                Logger::event('mailbox_suspicious', $learning ? 'medium' : 'high', (string) $newAddr['ip'], (string) $m['mailbox'],
                              'Suspicious new mailbox: ' . end($why) . '. Sent ' . (int) $m['sent'] . ' message(s). Not locked.');
                Database::query("UPDATE mbw_mailbox SET alerted = 1 WHERE mailbox = ?", [$m['mailbox']]);
            }
        }
        return (int) (Database::fetchOne("SELECT COUNT(*) c FROM mbw_mailbox WHERE why <> '[]' AND verdict = ''")['c'] ?? 0);
    }

    // ── One-time look back (req 5) ────────────────────────────────────────────

    /**
     * Bursts among the mailboxes that were there before ServerScrub watched,
     * by folder date. Asked for by the operator, once; later calls return the
     * same answer. Raises no alert: the baseline raises nothing.
     */
    public static function reviewPast(?int $now = null): array
    {
        $now = $now ?? time();
        self::ensureSchema();
        Database::runOnce('mbw_past_review_v1', function (PDO $db) use ($now) {
            $rows = []; $unknown = 0;
            foreach ($db->query("SELECT mailbox, account, folder_mtime, folder_ctime FROM mbw_mailbox WHERE baseline = 1 AND gone_at IS NULL")
                     ->fetchAll(PDO::FETCH_ASSOC) as $r) {
                $d = array_filter([$r['folder_mtime'], $r['folder_ctime']], function ($x) { return $x !== null; });
                if (!$d) { $unknown++; continue; }
                $t = (int) min($d);
                $db->prepare("UPDATE mbw_mailbox SET created = ?, created_src = 'folder (no later than)' WHERE mailbox = ?")
                   ->execute([$t, $r['mailbox']]);
                $rows[] = [$r['mailbox'], $r['account'], $t, null, 0, 'folder (no later than)'];
            }
            usort($rows, function ($a, $b) { return $a[2] <=> $b[2] ?: strcmp($a[0], $b[0]); });
            $ids = [];
            foreach (self::bursts($rows, self::cfg('mbw_mass_count'), self::cfg('mbw_mass_accounts'), self::cfg('mbw_mass_window')) as $b) {
                $ids[] = self::recordBurst($b, 'past', $now);
            }
            $db->prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('mbw_past_review', ?)")
               ->execute([json_encode(['ts' => $now, 'bursts' => $ids, 'unknown' => $unknown,
                                       'note' => 'creation time is the earliest folder date: the mailbox existed no later than this'])]);
        });
        $r = json_decode((string) Database::setting('mbw_past_review', ''), true);
        if (!is_array($r)) { return ['done' => false, 'reason' => 'the review could not run; see the PHP error log']; }
        $r['done'] = true;
        $r['text'] = array_map(function ($id) { return self::burstText(self::burst((int) $id)); }, $r['bursts']);
        return $r;
    }

    // ── The list and the operator's actions (req 3, 4, 6) ────────────────────

    /**
     * Rows for the panel. filter: open (default) | all | locked; q: text.
     * @return array{rows:array,total:int,status:array}
     */
    public static function listRows(string $filter = 'open', string $q = '', int $page = 1): array
    {
        self::ensureSchema();
        $w = ["(m.why <> '[]' OR m.burst_id IS NOT NULL OR m.locked = 1)"];
        $p = [];
        if ($filter === 'open') { $w[] = "m.verdict = '' AND (b.state IS NULL OR b.state = 'open')"; }
        if ($filter === 'locked') { $w[] = 'm.locked = 1'; }
        if ($q !== '') { $w[] = '(m.mailbox LIKE ? OR m.account LIKE ?)'; $p[] = "%$q%"; $p[] = "%$q%"; }
        $where = implode(' AND ', $w);
        $total = (int) (Database::fetchOne("SELECT COUNT(*) c FROM mbw_mailbox m LEFT JOIN mbw_burst b ON b.id = m.burst_id WHERE $where", $p)['c'] ?? 0);
        $page = max(1, $page);
        $rows = [];
        foreach (Database::fetchAll("SELECT m.*, b.kind burst_kind, b.state burst_state FROM mbw_mailbox m
                 LEFT JOIN mbw_burst b ON b.id = m.burst_id WHERE $where ORDER BY m.created DESC, m.mailbox LIMIT 200 OFFSET " . (($page - 1) * 200), $p) as $r) {
            $why = json_decode((string) $r['why'], true) ?: [];
            if ($r['burst_id'] !== null && !$why) {
                $why[] = ($r['burst_kind'] === 'past' ? 'past burst #' : 'burst #') . $r['burst_id'] . ': many mailboxes created together';
            }
            $rows[] = [
                'mailbox' => $r['mailbox'], 'account' => $r['account'],
                'created' => $r['created'] !== null ? (int) $r['created'] : null,
                'created_how' => $r['created'] !== null ? self::srcLabel((string) $r['created_src']) : 'unknown',
                'last_signin' => $r['last_login_ts'] !== null ? (int) $r['last_login_ts'] : null,
                'address' => $r['last_login_ip'], 'via' => $r['last_login_via'], 'sent' => (int) $r['sent'],
                'why' => $why, 'burst' => $r['burst_id'] !== null ? (int) $r['burst_id'] : null,
                'locked' => (bool) $r['locked'], 'verdict' => $r['verdict'], 'gone' => $r['gone_at'] !== null,
            ];
        }
        return ['rows' => $rows, 'total' => $total, 'status' => self::status()];
    }

    public static function status(): array
    {
        $s = json_decode((string) Database::setting('mbw_status', ''), true);
        return is_array($s) ? $s : ['ts' => null, 'sources' => [], 'unchecked' => ['not checked: the mailbox watch has not run yet']];
    }

    private static function act(string $by, string $action, string $mb, string $result, string $detail = ''): void
    {
        Database::query("INSERT INTO mbw_action (ts, by_who, action, mailbox, result, detail) VALUES (?,?,?,?,?,?)",
                        [time(), $by, $action, $mb, $result, $detail]);
    }

    private static function row(string $mb): ?array
    {
        return Database::fetchOne("SELECT * FROM mbw_mailbox WHERE mailbox = ?", [strtolower($mb)]);
    }

    /** Lock, the operator's click. $confirmed is the UI's confirmation. */
    public static function lock(string $mb, string $by, bool $confirmed): array
    {
        self::ensureSchema();
        if (!$confirmed) { return ['ok' => false, 'reason' => 'not locked: confirmation required']; }
        $m = self::row($mb);
        if (!$m) { return ['ok' => false, 'reason' => 'not locked: not a mailbox ServerScrub knows']; }
        if ((int) $m['locked']) { return ['ok' => true, 'reason' => 'already locked']; }
        $r = MailboxLock::lock($m['mailbox'], $m['account'], MailboxInventory::isCpanel());
        if ($r['locked']) {
            Database::query("UPDATE mbw_mailbox SET locked = 1, lock_before = ?, locked_at = ?, locked_by = ? WHERE mailbox = ?",
                            [json_encode($r['before']), time(), $by, $m['mailbox']]);
        }
        self::act($by, 'lock', $m['mailbox'], $r['locked'] ? 'locked' : 'failed', $r['reason']);
        Logger::event('mailbox_lock', $r['locked'] ? 'medium' : 'high', '', $m['mailbox'], ucfirst($r['reason']) . ' by ' . $by);
        return ['ok' => $r['locked'], 'reason' => $r['reason']];
    }

    public static function unlock(string $mb, string $by, bool $confirmed): array
    {
        self::ensureSchema();
        if (!$confirmed) { return ['ok' => false, 'reason' => 'not unlocked: confirmation required']; }
        $m = self::row($mb);
        if (!$m) { return ['ok' => false, 'reason' => 'not unlocked: not a mailbox ServerScrub knows'];}
        if (!(int) $m['locked']) { return ['ok' => false, 'reason' => 'not unlocked: ServerScrub did not lock it']; }
        $before = json_decode((string) $m['lock_before'], true);
        $r = MailboxLock::unlock($m['mailbox'], $m['account'], MailboxInventory::isCpanel(), is_array($before) ? $before : null);
        if ($r['unlocked']) {
            Database::query("UPDATE mbw_mailbox SET locked = 0, lock_before = '', locked_at = NULL, locked_by = '' WHERE mailbox = ?", [$m['mailbox']]);
        }
        self::act($by, 'unlock', $m['mailbox'], $r['unlocked'] ? 'unlocked' : 'failed', $r['reason']);
        Logger::event('mailbox_unlock', 'medium', '', $m['mailbox'], ucfirst($r['reason']) . ' by ' . $by);
        return ['ok' => $r['unlocked'], 'reason' => $r['reason']];
    }

    /** "Not suspicious": off the open list, and no further alert for it. */
    public static function clear(string $mb, string $by): array
    {
        self::ensureSchema();
        $m = self::row($mb);
        if (!$m) { return ['ok' => false, 'reason' => 'not a mailbox ServerScrub knows']; }
        Database::query("UPDATE mbw_mailbox SET verdict = 'cleared', verdict_by = ?, verdict_at = ? WHERE mailbox = ?", [$by, time(), $m['mailbox']]);
        self::act($by, 'not_suspicious', $m['mailbox'], 'cleared');
        return ['ok' => true, 'reason' => 'marked not suspicious'];
    }

    /** Accept a whole batch (req 6): "this was me". */
    public static function acceptBurst(int $id, string $by): array
    {
        self::ensureSchema();
        $b = self::burst($id);
        if (!$b) { return ['ok' => false, 'reason' => 'no such batch']; }
        Database::query("UPDATE mbw_burst SET state = 'accepted', accepted_by = ?, accepted_at = ? WHERE id = ?", [$by, time(), $id]);
        Database::query("UPDATE mbw_mailbox SET verdict = 'accepted', verdict_by = ?, verdict_at = ? WHERE burst_id = ? AND verdict = ''",
                        [$by, time(), $id]);
        self::act($by, 'accept_batch', '', 'accepted', "batch #$id, {$b['n']} mailboxes");
        Logger::event('mailbox_batch_accepted', 'low', '', 'mailboxes', "Batch #$id of {$b['n']} mailboxes accepted by $by");
        return ['ok' => true, 'reason' => "batch of {$b['n']} accepted"];
    }

    /**
     * The API's single entry point, called by routeMailboxes() in
     * backend/api/index.php. Several mailboxes
     * per call for "select several". $by is the signed-in operator.
     */
    public static function api(string $action, array $q, array $body, string $by): array
    {
        $many = array_slice(array_values(array_filter(array_map('strval', (array) ($body['mailboxes'] ?? [])), 'strlen')), 0, 500);
        $confirm = !empty($body['confirm']);
        switch ($action) {
            case 'mailboxes':
                return self::listRows((string) ($q['filter'] ?? 'open'), (string) ($q['q'] ?? ''), (int) ($q['page'] ?? 1));
            case 'mailbox-lock':
            case 'mailbox-unlock':
            case 'mailbox-clear':
                $out = [];
                foreach ($many as $mb) {
                    $out[$mb] = $action === 'mailbox-lock' ? self::lock($mb, $by, $confirm)
                              : ($action === 'mailbox-unlock' ? self::unlock($mb, $by, $confirm) : self::clear($mb, $by));
                }
                return ['results' => $out];
            case 'mailbox-accept-batch':
                return self::acceptBurst((int) ($body['batch'] ?? 0), $by);
            case 'mailbox-review-past':
                return self::reviewPast();
        }
        return ['ok' => false, 'reason' => 'unknown action'];
    }
}
