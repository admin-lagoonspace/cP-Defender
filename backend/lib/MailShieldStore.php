<?php

require_once __DIR__ . '/BoundedRun.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/MailShield.php';
require_once __DIR__ . '/Postfix.php';

/**
 * ServerScrub — Mail Shield quarantine store (SERV-115, spec E).
 *
 * HOW A MESSAGE GETS HERE. The Exim ACL freezes a message the inspector
 * said to quarantine, and the inspector leaves a small JSON note in a spool
 * folder the Exim user owns. This class (root, from the scheduler) copies the
 * message's spool files into /home/serverscrub-mailquarantine/<id>/ and only
 * then removes it from Exim's queue with `exim -Mrm`. Copy first, remove
 * second: a failure between the two leaves the message in BOTH places, never
 * in neither.
 *
 * WHY OUT OF THE QUEUE. A frozen message left in Exim's queue is counted by
 * MailGuard's frozen alert, is deleted by MailQueue::pruneStale() after its
 * age floor, and is removed by Exim's own timeout_frozen_after -- all three
 * before a 30-day retention could end (req 22). Out of the queue, none of them
 * can see it.
 *
 * RELEASE puts the spool files back and asks Exim to deliver them, which
 * delivers to the original envelope recipients once, without the message
 * passing the DATA ACL again.
 *
 * ON POSTFIX (SERV-144) the milter puts the message on Postfix's hold
 * queue and leaves the same note. The message stays there: Postfix never
 * expires held mail, and release (`postsuper -H`) delivers it once without
 * passing the milter again -- re-injecting it would be scanned and held
 * again. The store keeps its headers for the panel. MailGuard's held count
 * and MailQueue::pruneStale() skip these ids (parkedIds()).
 *
 * Under /home, never / (the root volume filled up once). Bounded: 2 GB or
 * 5,000 messages, whichever first; when full, new quarantine hits are refused
 * at SMTP by the inspector rather than delivered, and nothing already held is
 * deleted early.
 */
class MailShieldStore
{
    public const PAGE = 50;
    public const BULK_CAP = 200;
    public const MOVE_PER_RUN = 500;

    public static function ensureSchema(): void
    {
        Database::get()->exec("CREATE TABLE IF NOT EXISTS mail_quarantine (
            id TEXT PRIMARY KEY, ts INTEGER NOT NULL, direction TEXT NOT NULL DEFAULT 'in',
            sender TEXT NOT NULL DEFAULT '', rcpts TEXT NOT NULL DEFAULT '', auth TEXT NOT NULL DEFAULT '',
            subject TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', rule TEXT NOT NULL DEFAULT '',
            size INTEGER NOT NULL DEFAULT 0, atts TEXT NOT NULL DEFAULT '[]',
            state TEXT NOT NULL DEFAULT 'held', state_at INTEGER, state_by TEXT NOT NULL DEFAULT '')");
        Database::get()->exec("CREATE INDEX IF NOT EXISTS idx_mq_state ON mail_quarantine(state, ts DESC)");
    }

    public static function isId(string $id): bool
    {
        if (MailShield::postfix()) { return Postfix::isQueueId($id); }
        return (bool) preg_match('/^[A-Za-z0-9]{6}-[A-Za-z0-9]{6,20}-[A-Za-z0-9]{2,6}$/', $id);
    }

    /**
     * Ids Mail Shield holds in the MTA's own queue: waiting to move (Exim),
     * or kept there for good (Postfix). Never a failing relay, never pruned.
     */
    public static function parkedIds(): array
    {
        return array_values(array_unique(array_merge(self::pendingIds(), self::keptOnPostfix())));
    }

    /** Postfix: quarantined messages, which stay on the hold queue. Empty on Exim. */
    public static function keptOnPostfix(): array
    {
        if (!MailShield::postfix()) { return []; }
        try {
            self::ensureSchema();
            return array_column(Database::fetchAll("SELECT id FROM mail_quarantine WHERE state = 'held' LIMIT 10000"), 'id');
        } catch (Throwable $e) { return []; }
    }

    /** Postfix: is this id on the hold queue? A file test, as root. */
    public static ?string $postfixHoldDir = null;   // tests
    public static function postfixHeld(string $id): bool
    {
        $d = self::$postfixHoldDir ?? (Postfix::spoolDir() . '/hold');
        if (!Postfix::isQueueId($id)) { return false; }
        // Asked again right after postsuper: PHP's stat cache still said
        // "held" on testlinux and a release was reported as failed.
        clearstatcache(true, $d . '/' . $id);
        return is_file($d . '/' . $id);
    }

    /** Ids the ACL froze that the cron has not moved yet. Bounded. */
    public static function pendingIds(int $limit = 5000): array
    {
        $out = [];
        $d = MailShield::path('pending');
        $h = @opendir($d);
        if (!$h) { return $out; }
        while (($f = readdir($h)) !== false && count($out) < $limit) {
            if (substr($f, -5) === '.json' && self::isId(substr($f, 0, -5))) { $out[] = substr($f, 0, -5); }
        }
        closedir($h);
        return $out;
    }

    private static function spool(): array
    {
        static $s = null;
        if ($s !== null) { return $s; }
        $dir = rtrim(MailShield::eximOption('spool_directory') ?: '/var/spool/exim', '/');
        return $s = ['input' => $dir . '/input', 'split' => MailShield::eximFlag('split_spool_directory')];
    }

    /** Where Exim keeps this message's -H file: split or flat spool. */
    private static function spoolFiles(string $id): ?array
    {
        $sp = self::spool();
        foreach ([$sp['input'] . '/' . $id[5], $sp['input']] as $d) {
            if (is_file("$d/$id-H") && is_file("$d/$id-D")) { return ['dir' => $d, 'H' => "$d/$id-H", 'D' => "$d/$id-D"]; }
        }
        return null;
    }

    private static function subjectFromH(string $h): string
    {
        // Spool -H header lines look like "045  Subject: text".
        if (preg_match('/^\d{3,}[A-Z* ] Subject:\s*(.*(?:\n\s+.*)*)/mi', $h, $m)) {
            return substr(trim((string) preg_replace('/\s+/', ' ', $m[1])), 0, 200);
        }
        return '';
    }

    /**
     * Move frozen messages from Exim's queue into the store. Run every tick.
     * @return array{moved:int,waiting:int,dropped:int,failed:int}
     */
    public static function moveFrozen(): array
    {
        self::ensureSchema();
        if (MailShield::postfix()) { return self::recordPostfixHolds(); }
        $out = ['moved' => 0, 'waiting' => 0, 'dropped' => 0, 'failed' => 0];
        $exim = MailShield::bin('exim');
        $store = MailShield::path('store');
        if (!is_dir($store) && !@mkdir($store, 0700, true)) {
            Logger::event('mailshield', 'critical', '', $store, 'Mail Shield cannot create its quarantine store; frozen messages stay in the Exim queue');
            return $out;
        }
        foreach (array_slice(self::pendingIds(), 0, self::MOVE_PER_RUN) as $id) {
            $noteFile = MailShield::path('pending') . "/$id.json";
            $note = json_decode((string) @file_get_contents($noteFile), true);
            if (!is_array($note)) { $note = []; }
            $sf = self::spoolFiles($id);
            if ($sf === null) {
                // Refused later in the ACL, or removed by hand. Kept an hour in
                // case the spool write is still settling, then forgotten.
                if (time() - (int) ($note['ts'] ?? 0) > 3600) { @unlink($noteFile); $out['dropped']++; }
                else { $out['waiting']++; }
                continue;
            }
            $dest = "$store/$id";
            if (!is_dir($dest) && !@mkdir($dest, 0700, true)) { $out['failed']++; continue; }
            $st = @stat($sf['H']);
            $H = (string) @file_get_contents($sf['H']);
            if (!@copy($sf['H'], "$dest/$id-H") || !@copy($sf['D'], "$dest/$id-D")
                || filesize("$dest/$id-D") !== filesize($sf['D'])) {
                $out['failed']++;
                continue;
            }
            $meta = $note + ['uid' => $st ? $st['uid'] : 0, 'gid' => $st ? $st['gid'] : 0, 'spool_dir' => $sf['dir']];
            @file_put_contents("$dest/meta.json", json_encode($meta));
            [$rc, $o] = $exim !== null ? MailShield::run([$exim, '-Mrm', $id], '', MailShield::limit('mrm')) : [1, 'exim missing'];
            if ($rc !== 0 && self::spoolFiles($id) !== null) {
                // Locked by a delivery process: try again next tick. The copy is kept.
                $out['failed']++;
                continue;
            }
            $reason = (string) ($note['reason'] ?? '');
            if (($note['src'] ?? '') === 'script') {
                // Script mail (SERV-146): who and what sent it, in the panel's reason.
                $reason .= ' -- script mail from ' . MailShield::uidName((string) ($note['uid'] ?? ''))
                         . ', script ' . (($note['script'] ?? '') !== '' ? $note['script'] : 'not named');
            }
            Database::query("INSERT OR REPLACE INTO mail_quarantine (id, ts, direction, sender, rcpts, auth, subject, reason, rule, size, atts, state, state_at)
                             VALUES (?,?,?,?,?,?,?,?,?,?,?, 'held', ?)", [
                $id, (int) ($note['ts'] ?? time()), ($note['dir'] ?? 'in') === 'out' ? 'out' : 'in',
                (string) ($note['sender'] ?? ''), (string) ($note['rcpts'] ?? ''), (string) ($note['auth'] ?? ''),
                self::subjectFromH($H), $reason, (string) ($note['rule'] ?? ''),
                (int) filesize("$dest/$id-D") + strlen($H), json_encode($note['atts'] ?? []), time()]);
            @unlink($noteFile);
            $out['moved']++;
        }
        if ($out['moved'] > 0) {
            Logger::info(sprintf('Mail Shield: %d message(s) moved into the quarantine store', $out['moved']));
            MailShield::writePolicy();   // store_full may have changed
        }
        return $out;
    }

    /**
     * Postfix: record what the milter held. The message stays on the hold
     * queue; its headers are copied for the panel. A held row whose message
     * has left the hold queue (released or removed on the queue page) is
     * marked so, not left "held".
     */
    private static function recordPostfixHolds(): array
    {
        $out = ['moved' => 0, 'waiting' => 0, 'dropped' => 0, 'failed' => 0, 'gone' => 0];
        $store = MailShield::path('store');
        if (!is_dir($store) && !@mkdir($store, 0700, true)) {
            Logger::event('mailshield', 'critical', '', $store, 'Mail Shield cannot create its quarantine store; held messages stay on Postfix\'s hold queue, unlisted');
            return $out;
        }
        foreach (array_slice(self::pendingIds(), 0, self::MOVE_PER_RUN) as $id) {
            $noteFile = MailShield::path('pending') . "/$id.json";
            $note = json_decode((string) @file_get_contents($noteFile), true);
            if (!is_array($note)) { $note = []; }
            if (!self::postfixHeld($id)) {
                if (time() - (int) ($note['ts'] ?? 0) > 3600) { @unlink($noteFile); $out['dropped']++; }
                else { $out['waiting']++; }
                continue;
            }
            $dest = "$store/$id";
            if (!is_dir($dest) && !@mkdir($dest, 0700, true)) { $out['failed']++; continue; }
            $h = Postfix::postcat('h', $id, 262144);
            $H = (string) $h['out'];
            @file_put_contents("$dest/headers.txt", $H);
            @file_put_contents("$dest/meta.json", json_encode($note + ['mta' => 'postfix']));
            $subject = preg_match('/^Subject:\s*(.*(?:\n[ \t].*)*)/mi', $H, $m) ? substr(trim((string) preg_replace('/\s+/', ' ', $m[1])), 0, 200) : '';
            Database::query("INSERT OR REPLACE INTO mail_quarantine (id, ts, direction, sender, rcpts, auth, subject, reason, rule, size, atts, state, state_at)
                             VALUES (?,?,?,?,?,?,?,?,?,?,?, 'held', ?)", [
                $id, (int) ($note['ts'] ?? time()), ($note['dir'] ?? 'in') === 'out' ? 'out' : 'in',
                (string) ($note['sender'] ?? ''), (string) ($note['rcpts'] ?? ''), (string) ($note['auth'] ?? ''),
                $subject, (string) ($note['reason'] ?? ''), (string) ($note['rule'] ?? ''),
                (int) ($note['size'] ?? 0), json_encode($note['atts'] ?? []), time()]);
            @unlink($noteFile);
            $out['moved']++;
        }
        foreach (Database::fetchAll("SELECT id FROM mail_quarantine WHERE state = 'held' LIMIT 5000") as $r) {
            if (!self::postfixHeld((string) $r['id'])) {
                Database::query("UPDATE mail_quarantine SET state = 'gone', state_at = ?, state_by = 'left the hold queue outside Mail Shield' WHERE id = ?", [time(), $r['id']]);
                self::rmStore((string) $r['id']);
                $out['gone']++;
            }
        }
        if ($out['moved'] > 0) {
            Logger::info(sprintf('Mail Shield: %d message(s) held on Postfix recorded in the quarantine', $out['moved']));
            MailShield::writePolicy();
        }
        return $out;
    }

    /** @return array{messages:int,bytes:int,full:bool,max_messages:int,max_bytes:int} */
    public static function usage(): array
    {
        $n = 0; $b = 0;
        try {
            self::ensureSchema();
            $r = Database::fetchOne("SELECT COUNT(*) AS n, IFNULL(SUM(size),0) AS b FROM mail_quarantine WHERE state = 'held'");
            $n = (int) ($r['n'] ?? 0);
            $b = (int) ($r['b'] ?? 0);
        } catch (Throwable $e) { /* reported as empty, never as full */ }
        $mm = MailShield::storeMaxMessages();
        $mb = MailShield::storeMaxMb() * 1048576;
        return ['messages' => $n + count(self::pendingIds()), 'bytes' => $b, 'full' => ($n >= $mm || $b >= $mb),
                'max_messages' => $mm, 'max_bytes' => $mb];
    }

    /** @return array{quarantined:int,released:int} */
    public static function countsSince(int $since): array
    {
        self::ensureSchema();
        $q = Database::fetchOne("SELECT COUNT(*) AS n FROM mail_quarantine WHERE ts >= CAST(? AS INTEGER)", [$since]);
        $r = Database::fetchOne("SELECT COUNT(*) AS n FROM mail_quarantine WHERE state = 'released' AND state_at >= CAST(? AS INTEGER)", [$since]);
        return ['quarantined' => (int) ($q['n'] ?? 0), 'released' => (int) ($r['n'] ?? 0)];
    }

    /** One page of held messages, newest first (req 20). */
    public static function listing(array $f = [], int $page = 1): array
    {
        self::ensureSchema();
        $w = ["state = 'held'"];
        $p = [];
        if (!empty($f['reason'])) { $w[] = 'rule = ?'; $p[] = (string) $f['reason']; }
        if (!empty($f['direction']) && in_array($f['direction'], ['in', 'out'], true)) { $w[] = 'direction = ?'; $p[] = $f['direction']; }
        if (!empty($f['mailbox'])) {
            $w[] = '(lower(auth) = ? OR lower(sender) = ? OR lower(rcpts) LIKE ?)';
            $m = strtolower((string) $f['mailbox']);
            array_push($p, $m, $m, '%' . str_replace(['%', '_'], '', $m) . '%');
        }
        $where = implode(' AND ', $w);
        $total = (int) (Database::fetchOne("SELECT COUNT(*) AS n FROM mail_quarantine WHERE $where", $p)['n'] ?? 0);
        $page = max(1, $page);
        $rows = Database::fetchAll("SELECT id, ts, direction, sender, rcpts, auth, subject, reason, rule, size
                                      FROM mail_quarantine WHERE $where ORDER BY ts DESC
                                     LIMIT " . self::PAGE . ' OFFSET ' . (($page - 1) * self::PAGE), $p);
        return ['messages' => $rows, 'total' => $total, 'page' => $page, 'per_page' => self::PAGE];
    }

    /**
     * Headers and attachment facts for one held message (req 21). No body is
     * rendered: attachment names, types, sizes and sha256 only, as text.
     */
    public static function detail(string $id): array
    {
        self::ensureSchema();
        if (!self::isId($id)) { return ['success' => false, 'error' => 'not a message id']; }
        $row = Database::fetchOne("SELECT * FROM mail_quarantine WHERE id = ?", [$id]);
        if (!$row) { return ['success' => false, 'error' => 'not in the quarantine']; }
        $headers = [];
        if (MailShield::postfix()) {
            $H = (string) @file_get_contents(MailShield::path('store') . "/$id/headers.txt", false, null, 0, 262144);
            foreach (preg_split('/\r?\n(?=[^ \t])/', trim($H)) as $l) { if ($l !== '') { $headers[] = rtrim($l); } }
            $row['headers'] = $headers;
            $row['atts'] = json_decode((string) $row['atts'], true) ?: [];
            return ['success' => true, 'data' => $row];
        }
        $H = (string) @file_get_contents(MailShield::path('store') . "/$id/$id-H", false, null, 0, 262144);
        foreach (preg_split('/\n(?=\d{3,}[A-Z* ] )/', $H) as $blk) {
            if (preg_match('/^\d{3,}([A-Z* ]) ([\s\S]*)$/', $blk, $m) && $m[1] !== '*') { $headers[] = rtrim($m[2]); }
        }
        $row['headers'] = $headers;
        $row['atts'] = json_decode((string) $row['atts'], true) ?: [];
        return ['success' => true, 'data' => $row];
    }

    private static function heldRows(array $ids): array
    {
        $clean = array_values(array_unique(array_filter(array_map('strval', $ids), [self::class, 'isId'])));
        if ($clean === []) { return []; }
        $in = implode(',', array_fill(0, count($clean), '?'));
        return Database::fetchAll("SELECT * FROM mail_quarantine WHERE state = 'held' AND id IN ($in)", $clean);
    }

    /**
     * Put messages back into Exim's queue and deliver them once (req 21).
     * $allowSender also adds each sender to the allow-list.
     */
    public static function release(array $ids, string $by, bool $allowSender = false): array
    {
        self::ensureSchema();
        if (count($ids) > self::BULK_CAP) { return ['success' => false, 'released' => 0, 'error' => 'at most ' . self::BULK_CAP . ' messages per action']; }
        if (MailShield::postfix()) { return self::releasePostfix($ids, $by, $allowSender); }
        $exim = MailShield::bin('exim');
        if ($exim === null) { return ['success' => false, 'released' => 0, 'error' => 'exim not found']; }
        $sp = self::spool();
        $done = [];
        $failed = [];
        $senders = [];
        foreach (self::heldRows($ids) as $r) {
            $id = (string) $r['id'];
            $src = MailShield::path('store') . "/$id";
            $meta = json_decode((string) @file_get_contents("$src/meta.json"), true) ?: [];
            $dir = $sp['split'] ? $sp['input'] . '/' . $id[5] : $sp['input'];
            if (!is_dir($dir)) { @mkdir($dir, 0750, true); }
            $ok = true;
            foreach (['D', 'H'] as $t) {   // -D first: a -H without its -D is an error to Exim
                $tmp = "$dir/.$id-$t.ssms";
                if (!@copy("$src/$id-$t", $tmp)) { $ok = false; break; }
                @chmod($tmp, 0640);
                if (!empty($meta['uid'])) { @chown($tmp, (int) $meta['uid']); @chgrp($tmp, (int) $meta['gid']); }
                if (!@rename($tmp, "$dir/$id-$t")) { $ok = false; break; }
            }
            if (!$ok) { $failed[] = ['id' => $id, 'error' => 'could not restore the spool files']; continue; }
            Database::query("UPDATE mail_quarantine SET state = 'released', state_at = ?, state_by = ? WHERE id = ?", [time(), $by, $id]);
            self::rmStore($id);
            $done[] = $id;
            if ($r['sender'] !== '') { $senders[] = strtolower((string) $r['sender']); }
        }
        if ($done) {
            Logger::warn(sprintf('Mail Shield: %d message(s) released from quarantine by %s: %s', count($done), $by ?: 'an operator', implode(' ', $done)));
            // Thaw and deliver in the background: each one is a live delivery
            // and the panel request must not wait on remote MTAs.
            foreach (array_chunk($done, 50) as $chunk) {
                $cmd = BoundedRun::shLine('nohup ' . BoundedRun::prefix(900) . escapeshellarg($exim) . ' -M '
                     . implode(' ', array_map('escapeshellarg', $chunk)) . ' >/dev/null 2>&1 </dev/null' . BoundedRun::closeFdSuffix() . ' &');
                @exec($cmd);
            }
        }
        if ($allowSender && $senders) {
            $l = MailShield::listSetting('ms_allow_senders');
            Database::setSetting('ms_allow_senders', implode(',', array_unique(array_merge($l, $senders))));
            MailShield::writePolicy();
            Logger::info('Mail Shield: allow-listed sender(s) on release: ' . implode(', ', array_unique($senders)));
        }
        return ['success' => $done !== [], 'released' => count($done), 'failed' => $failed,
                'note' => $done ? 'handed back to Exim for delivery; the Exim log records the outcome' : ''];
    }

    /** Postfix: `postsuper -H` delivers each once; the milter does not see it again. */
    private static function releasePostfix(array $ids, string $by, bool $allowSender): array
    {
        $rows = self::heldRows($ids);
        $done = []; $failed = []; $senders = [];
        $go = [];
        foreach ($rows as $r) {
            if (self::postfixHeld((string) $r['id'])) { $go[] = (string) $r['id']; }
            else { $failed[] = ['id' => $r['id'], 'error' => 'no longer on Postfix\'s hold queue']; }
        }
        if ($go) {
            Postfix::postsuper('-H', $go);
            foreach ($go as $id) {
                if (self::postfixHeld($id)) { $failed[] = ['id' => $id, 'error' => 'postsuper did not release it']; continue; }
                Database::query("UPDATE mail_quarantine SET state = 'released', state_at = ?, state_by = ? WHERE id = ?", [time(), $by, $id]);
                self::rmStore($id);
                $done[] = $id;
            }
        }
        foreach ($rows as $r) { if (in_array((string) $r['id'], $done, true) && $r['sender'] !== '') { $senders[] = strtolower((string) $r['sender']); } }
        if ($done) {
            Logger::warn(sprintf('Mail Shield: %d message(s) released from quarantine by %s: %s', count($done), $by ?: 'an operator', implode(' ', $done)));
            // Released mail waits for Postfix's next queue run (up to 5 minutes
            // on testlinux); Exim's release delivers at once. Ask now, in the
            // background: each is a live delivery.
            foreach ($done as $id) {
                @exec(BoundedRun::shLine('nohup ' . BoundedRun::prefix(300) . 'postqueue -i ' . escapeshellarg($id) . ' >/dev/null 2>&1 </dev/null' . BoundedRun::closeFdSuffix() . ' &'));
            }
        }
        if ($allowSender && $senders) {
            $l = MailShield::listSetting('ms_allow_senders');
            Database::setSetting('ms_allow_senders', implode(',', array_unique(array_merge($l, $senders))));
            MailShield::writePolicy();
            Logger::info('Mail Shield: allow-listed sender(s) on release: ' . implode(', ', array_unique($senders)));
        }
        return ['success' => $done !== [], 'released' => count($done), 'failed' => $failed,
                'note' => $done ? 'released from Postfix\'s hold queue; the mail log records the delivery' : ''];
    }

    /** Delete held messages. Logged by id BEFORE deletion (req 21). */
    public static function delete(array $ids, string $by, string $why = 'deleted by an operator'): array
    {
        self::ensureSchema();
        if (count($ids) > self::BULK_CAP) { return ['success' => false, 'deleted' => 0, 'error' => 'at most ' . self::BULK_CAP . ' messages per action']; }
        $rows = self::heldRows($ids);
        if (!$rows) { return ['success' => false, 'deleted' => 0, 'error' => 'none of those messages are held']; }
        foreach ($rows as $r) {
            Logger::warn(sprintf('Mail Shield: deleting quarantined message %s (%s, from %s, rule %s) -- %s%s',
                $r['id'], $r['direction'], $r['sender'] ?: '<>', $r['rule'], $why, $by !== '' ? ' by ' . $by : ''));
        }
        $n = 0;
        if (MailShield::postfix()) {
            $pf = array_values(array_filter(array_map(function ($r) { return (string) $r['id']; }, $rows), [self::class, 'postfixHeld']));
            if ($pf) { Postfix::postsuper('-d', $pf); }
            foreach ($pf as $id) {
                if (self::postfixHeld($id)) {   // still there: not deleted, not marked
                    $rows = array_values(array_filter($rows, function ($r) use ($id) { return $r['id'] !== $id; }));
                }
            }
        }
        foreach ($rows as $r) {
            self::rmStore((string) $r['id']);
            Database::query("UPDATE mail_quarantine SET state = 'deleted', state_at = ?, state_by = ? WHERE id = ?", [time(), $by, $r['id']]);
            $n++;
        }
        return ['success' => true, 'deleted' => $n];
    }

    /** Delete held messages past retention, a log line each (req 23). */
    public static function expire(): int
    {
        self::ensureSchema();
        $cut = time() - MailShield::retainDays() * 86400;
        $ids = array_column(Database::fetchAll("SELECT id FROM mail_quarantine WHERE state = 'held' AND ts < CAST(? AS INTEGER) LIMIT 1000", [$cut]), 'id');
        $n = 0;
        foreach (array_chunk($ids, self::BULK_CAP) as $chunk) {
            $n += (int) (self::delete($chunk, 'retention', 'past the ' . MailShield::retainDays() . '-day retention')['deleted'] ?? 0);
        }
        return $n;
    }

    private static function rmStore(string $id): void
    {
        if (!self::isId($id)) { return; }
        $d = MailShield::path('store') . "/$id";
        foreach (["$id-H", "$id-D", 'meta.json', 'headers.txt'] as $f) { @unlink("$d/$f"); }
        @rmdir($d);
    }
}
