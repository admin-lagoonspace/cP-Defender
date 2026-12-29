<?php
/**
 * Mail Queue — a working queue manager, as its own section.
 *
 * WHY THIS IS SEPARATE FROM SPAM MONITOR
 * --------------------------------------
 * Spam Monitor answers "who is sending too much, from which script". The queue
 * is a different job: find a specific message among thousands, read it, and
 * decide whether it goes out or gets destroyed. Bolting one onto the other
 * gave a tab where neither question was properly answered.
 *
 * ON PRIOR ART
 * ------------
 * ConfigServer Mail Queue (cmq) did this well and is discontinued. It is
 * GPL-3.0 (Copyright 2006-2025 Jonathan Michaelson), and this product is not
 * GPL, so NOTHING here is copied from it. What is reused is knowledge that is
 * not anyone's to own: which exim command does what, and which questions an
 * operator actually needs to ask of a queue.
 *
 *   exim -bp          list the queue          exim -bpc   count it
 *   exim -Mvh <id>    headers                 exim -Mvb   body
 *   exim -M <id>      force delivery          exim -Mrm   remove
 *   exigrep <id>      that message's story from the main log
 *
 * The useful ideas worth having independently:
 *
 *   - INBOUND vs OUTBOUND, decided by whether the recipient domain is in
 *     /etc/localdomains. On a cPanel box that single split is the difference
 *     between "my customers' mail is stuck" and "we are relaying spam".
 *   - A CACHED SNAPSHOT. `exim -bp` on a large queue is expensive, and a UI
 *     that re-runs it for every search and page is unusable precisely when the
 *     queue is big enough to need searching.
 *   - Searching the SUBJECT or BODY costs a file read per message, so it is an
 *     explicit, bounded choice rather than something that happens by default.
 */

declare(strict_types=1);


/* Pulls in what it calls, rather than trusting the caller to have done it.
 * UserReport did not, and `serverscrub user-reports` died with
 * Class "UserScanRequest" not found on all 132 accounts -- silently,
 * because writeAll() catches Throwable per account. require_once is
 * idempotent and safe across the cycles these classes form. */
require_once __DIR__ . '/BoundedRun.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/MailGuard.php';
require_once __DIR__ . '/MailShieldStore.php';
require_once __DIR__ . '/MailServer.php';
require_once __DIR__ . '/Postfix.php';

class MailQueue
{
    /** How long a snapshot stays usable before it is rebuilt. */
    private const CACHE_TTL = 60;

    /** Never parse more than this many messages into a snapshot. */
    private const MAX_MESSAGES = 20000;

    /** Deep search (subject/header/body) reads files. This many, at most. */
    private const MAX_DEEP_READS = 400;

    /** And at most this much of each message. */
    private const MAX_PEEK_BYTES = 65536;

    // ── Snapshot ────────────────────────────────────────────────────────────

    private static function cacheFile(): string
    {
        return rtrim(Database::storagePath('logs'), '/') . '/mailqueue-snapshot.json';
    }

    public static function eximBin(): ?string
    {
        foreach (MailGuard::$eximPaths as $b) {
            if (@is_executable($b)) { return $b; }
        }
        return null;
    }

    private static function exigrepBin(): ?string
    {
        foreach (['/usr/sbin/exigrep', '/usr/bin/exigrep'] as $b) {
            if (@is_executable($b)) { return $b; }
        }
        return null;
    }

    /** Domains this server is the destination for. */
    public static function localDomains(): array
    {
        static $cache = null;
        if ($cache !== null) { return $cache; }
        if (MailServer::isPostfix()) { return $cache = Postfix::localDomains(); }
        $cache = [];
        foreach (['/etc/localdomains', '/etc/exim/localdomains'] as $f) {
            if (!@is_file($f) || !@is_readable($f)) { continue; }
            $fh = @fopen($f, 'rb');
            if ($fh === false) { continue; }
            $raw = (string) @fread($fh, 1048576);
            @fclose($fh);
            foreach (explode("\n", $raw) as $d) {
                $d = strtolower(trim($d));
                if ($d !== '' && $d[0] !== '#') { $cache[$d] = true; }
            }
            break;
        }
        return $cache;
    }

    /**
     * The queue, parsed.
     *
     * Cached for CACHE_TTL seconds. A UI that re-runs `exim -bp` for every
     * search and every page is unusable exactly when the queue is big enough
     * to need searching — which is the moment it matters.
     *
     * @return array{messages:array,total:int,built_at:int,truncated:bool,error?:string}
     */
    public static function snapshot(bool $refresh = false): array
    {
        $file = self::cacheFile();
        if (!$refresh && @is_file($file)) {
            $age = time() - (int) (@filemtime($file) ?: 0);
            if ($age >= 0 && $age < self::CACHE_TTL) {
                $raw = (string) @file_get_contents($file);
                $j   = json_decode($raw, true);
                if (is_array($j) && isset($j['messages'])) {
                    $j['cached'] = true;
                    $j['age']    = $age;
                    return $j;
                }
            }
        }

        if (MailServer::isPostfix()) {
            // At most Postfix::MAX_LIST (10,000) messages per build.
            $snap = Postfix::queue();
            foreach ($snap['messages'] as &$m) { $m['direction'] = self::directionOf($m['recipients']); }
            unset($m);
        } else {
        $na = MailServer::unsupported();
        $bin = self::eximBin();
        if ($bin === null || $na !== '') {
            return ['messages' => [], 'total' => 0, 'built_at' => time(),
                    'truncated' => false, 'error' => $na !== '' ? 'Mail queue ' . $na : 'exim not found'];
        }

        $r = BoundedRun::shell('nice -n 19 ' . escapeshellarg($bin) . ' -bp 2>/dev/null', MailGuard::lim(MailGuard::RUN_LIST), '', MailGuard::LIST_BYTES);
        // SERV-243: a listing that timed out parsed as an empty queue, was
        // cached, and the panel said "queue empty". Not cached; said.
        if ($r['timed_out']) {
            return ['messages' => [], 'total' => 0, 'built_at' => time(), 'truncated' => false, 'timed_out' => true,
                    'cached' => false, 'age' => 0,
                    'error' => 'exim -bp did not finish within ' . MailGuard::lim(MailGuard::RUN_LIST) . ' s: the queue could not be read'];
        }
        $snap = self::parseQueue($r['out']);
        if ($r['truncated']) {
            $snap['truncated'] = true;
            $snap['note'] = 'exim -bp printed more than ' . (MailGuard::LIST_BYTES >> 20) . ' MB; only the first part was read';
        }
        }
        $snap['built_at'] = time();

        // Best effort: a queue we cannot cache still works, just slower.
        @file_put_contents($file, json_encode($snap), LOCK_EX);
        @chmod($file, 0600);

        $snap['cached'] = false;
        $snap['age']    = 0;
        return $snap;
    }

    /**
     * Parse `exim -bp`.
     *
     *   25m  2.5K 1abcDe-0001AB-XY <from@dom>
     *            recipient@example.com
     *          D delivered@example.com
     *
     * The "D " prefix means that recipient has ALREADY been delivered to and
     * the message is only still queued for the others. Showing it as pending
     * tells the operator the opposite of the truth, so it is marked.
     */
    public static function parseQueue(string $out): array
    {
        $messages  = [];
        $cur       = null;
        $truncated = false;

        $flush = function () use (&$cur, &$messages, &$truncated) {
            if ($cur === null) { return; }
            if (count($messages) >= self::MAX_MESSAGES) { $truncated = true; $cur = null; return; }
            $cur['direction'] = self::directionOf($cur['recipients']);
            $messages[] = $cur;
            $cur = null;
        };

        foreach (explode("\n", $out) as $line) {
            if (trim($line) === '') { $flush(); continue; }

            if (preg_match('/^\s*(\S+)\s+(\S+)\s+([A-Za-z0-9]{6}-[A-Za-z0-9]{6,20}-[A-Za-z0-9]{2,6})\s*(.*)$/',
                           $line, $m)) {
                $flush();
                $rest   = $m[4];
                $sender = '';
                if (preg_match('/<([^>]*)>/', $rest, $sm)) { $sender = $sm[1]; }
                $cur = [
                    'id'         => $m[3],
                    'age'        => $m[1],
                    'age_mins'   => self::ageMinutes($m[1]),
                    'size'       => $m[2],
                    'sender'     => $sender === '' ? '<>' : $sender,
                    // An empty envelope sender is a bounce. Worth separating:
                    // a queue full of bounces is a different problem from a
                    // queue full of outbound mail.
                    'bounce'     => $sender === '',
                    'frozen'     => stripos($rest, 'frozen') !== false,
                    'recipients' => [],
                    'subject'    => '',
                ];
                continue;
            }

            if ($cur !== null) {
                $r = trim($line);
                if ($r === '') { continue; }
                $delivered = false;
                // "D recipient@x" — already delivered for this message.
                if (preg_match('/^\+?D\s+(.+)$/', $r, $dm)) {
                    $delivered = true;
                    $r = trim($dm[1]);
                }
                if ($r === '' || $r[0] === '*') { continue; }
                $cur['recipients'][] = ['address' => mb_substr($r, 0, 320),
                                        'delivered' => $delivered];
            }
        }
        $flush();

        return ['messages' => $messages, 'total' => count($messages),
                'truncated' => $truncated];
    }

    /** "25m", "3h", "2d" -> minutes. */
    public static function ageMinutes(string $age): int
    {
        if (!preg_match('/^(\d+)\s*([mhdws])/i', trim($age), $m)) { return 0; }
        $n = (int) $m[1];
        switch (strtolower($m[2])) {
            case 'm': return $n;
            case 'h': return $n * 60;
            case 'd': return $n * 1440;
            case 'w': return $n * 10080;
            case 's': return 0;
        }
        return 0;
    }

    /**
     * inbound, outbound, or mixed.
     *
     * A recipient whose domain is in /etc/localdomains is being delivered TO
     * this server; anything else is leaving it. On a cPanel box that single
     * split separates "my customers' mail is stuck" from "we are relaying".
     */
    public static function directionOf(array $recipients): string
    {
        $local = self::localDomains();
        if ($local === []) { return 'unknown'; }
        $in = false; $out = false;
        foreach ($recipients as $r) {
            $addr = is_array($r) ? (string) ($r['address'] ?? '') : (string) $r;
            $at   = strrpos($addr, '@');
            if ($at === false) { continue; }
            $dom = strtolower(substr($addr, $at + 1));
            if (isset($local[$dom])) { $in = true; } else { $out = true; }
        }
        if ($in && $out) { return 'mixed'; }
        if ($in)  { return 'inbound'; }
        if ($out) { return 'outbound'; }
        return 'unknown';
    }

    // ── Search ──────────────────────────────────────────────────────────────

    /**
     * Filter the snapshot.
     *
     * $f: direction (any|inbound|outbound|mixed), state (any|frozen|bounce|normal),
     *     older_than_mins, field (from|to|id|subject), op (contains|starts|ends|equals),
     *     text, negate, sort (newest|oldest|largest), limit, offset
     *
     * Searching the SUBJECT reads a file per message, so it is capped and the
     * result says when the cap was reached — a search that silently examined
     * only part of the queue would be worse than refusing.
     */
    public static function search(array $f): array
    {
        $snap = self::snapshot(!empty($f['refresh']));
        $rows = $snap['messages'] ?? [];
        $deepTruncated = false;

        $dir   = (string) ($f['direction'] ?? 'any');
        $state = (string) ($f['state'] ?? 'any');
        $older = max(0, (int) ($f['older_than_mins'] ?? 0));
        $field = (string) ($f['field'] ?? '');
        $op    = (string) ($f['op'] ?? 'contains');
        $text  = trim((string) ($f['text'] ?? ''));
        $neg   = !empty($f['negate']);

        $kept = [];
        $deep = 0;
        foreach ($rows as $r) {
            if ($dir !== 'any' && ($r['direction'] ?? '') !== $dir) { continue; }

            if ($state === 'frozen'  && empty($r['frozen']))  { continue; }
            if ($state === 'bounce'  && empty($r['bounce']))  { continue; }
            if ($state === 'normal'  && (!empty($r['frozen']) || !empty($r['bounce']))) { continue; }

            if ($older > 0 && (int) ($r['age_mins'] ?? 0) < $older) { continue; }

            if ($text !== '') {
                // Typing text and pressing Search must SEARCH.
                //
                // This used to require a Field to be chosen as well, and the
                // default was "no text search" -- so the obvious action, type
                // a word and hit Search, silently matched everything and
                // reported "57 of 57 matching". A filter that ignores what you
                // typed is worse than no filter: it answers a question you did
                // not ask and looks like it worked.
                if ($field === '') { $field = 'any'; }

                if ($field === 'subject') {
                    if ($deep >= self::MAX_DEEP_READS) { $deepTruncated = true; continue; }
                    $deep++;
                    $r['subject'] = self::subjectOf((string) $r['id']);
                }
                $hay = [];
                switch ($field) {
                    case 'from':    $hay[] = (string) $r['sender']; break;
                    case 'id':      $hay[] = (string) $r['id']; break;
                    case 'subject': $hay[] = (string) $r['subject']; break;
                    case 'to':
                        foreach (($r['recipients'] ?? []) as $rc) {
                            $hay[] = (string) ($rc['address'] ?? '');
                        }
                        break;
                    // Everything that is already in the snapshot, so the
                    // default search costs nothing extra. Subject is NOT
                    // included: it is a file read per message and belongs
                    // behind an explicit choice.
                    case 'any':
                        $hay[] = (string) $r['sender'];
                        $hay[] = (string) $r['id'];
                        foreach (($r['recipients'] ?? []) as $rc) {
                            $hay[] = (string) ($rc['address'] ?? '');
                        }
                        break;
                    default: $hay[] = '';
                }
                $hit = false;
                foreach ($hay as $h) { if (self::matches($h, $op, $text)) { $hit = true; break; } }
                if ($neg ? $hit : !$hit) { continue; }
            }

            $kept[] = $r;
        }

        switch ((string) ($f['sort'] ?? 'newest')) {
            case 'oldest':  usort($kept, fn($a, $b) => ($b['age_mins'] ?? 0) <=> ($a['age_mins'] ?? 0)); break;
            case 'largest': usort($kept, fn($a, $b) => self::sizeBytes((string) $b['size'])
                                                   <=> self::sizeBytes((string) $a['size'])); break;
            default:        usort($kept, fn($a, $b) => ($a['age_mins'] ?? 0) <=> ($b['age_mins'] ?? 0));
        }

        $matched = count($kept);
        $offset  = max(0, (int) ($f['offset'] ?? 0));
        $limit   = max(1, min(500, (int) ($f['limit'] ?? 100)));
        $page    = array_slice($kept, $offset, $limit);

        // Subjects for the page being shown, not for the whole queue.
        foreach ($page as &$p) {
            if (($p['subject'] ?? '') === '') { $p['subject'] = self::subjectOf((string) $p['id']); }
        }
        unset($p);

        return [
            'messages'   => $page,
            'matched'    => $matched,
            'total'      => $snap['total'] ?? 0,
            'offset'     => $offset,
            'limit'      => $limit,
            'built_at'   => $snap['built_at'] ?? 0,
            'cached'     => !empty($snap['cached']),
            'truncated'  => !empty($snap['truncated']),
            // Said plainly: a search that quietly examined only part of the
            // queue is worse than one that refuses.
            'deep_truncated' => $deepTruncated,
            'deep_limit' => self::MAX_DEEP_READS,
            'error'      => $snap['error'] ?? null,
        ];
    }

    private static function matches(string $hay, string $op, string $needle): bool
    {
        $h = mb_strtolower($hay);
        $n = mb_strtolower($needle);
        switch ($op) {
            case 'equals': return $h === $n;
            case 'starts': return $n !== '' && strncmp($h, $n, strlen($n)) === 0;
            case 'ends':   return $n !== '' && substr($h, -strlen($n)) === $n;
            default:       return $n !== '' && strpos($h, $n) !== false;
        }
    }

    public static function sizeBytes(string $s): int
    {
        if (!preg_match('/^([\d.]+)\s*([KMG])?/i', trim($s), $m)) { return 0; }
        $n = (float) $m[1];
        switch (strtoupper($m[2] ?? '')) {
            case 'K': return (int) ($n * 1024);
            case 'M': return (int) ($n * 1048576);
            case 'G': return (int) ($n * 1073741824);
        }
        return (int) $n;
    }

    /** Subject from the spool header, bounded. Delegates to MailGuard's reader. */
    public static function subjectOf(string $id): string
    {
        require_once __DIR__ . '/MailGuard.php';
        if (!MailGuard::isMessageId($id)) { return ''; }
        $one = [['id' => $id]];
        MailGuard::fillSubjects($one);
        return (string) ($one[0]['subject'] ?? '');
    }

    // ── One message's story ─────────────────────────────────────────────────

    /**
     * What the main log says about this message.
     *
     * `exigrep` scans the whole of exim_mainlog, which on a busy server is
     * hundreds of megabytes — so it runs under a timeout and says so when it
     * runs out, rather than hanging the panel.
     */
    public static function deliveryLog(string $id, int $timeout = 20): array
    {
        require_once __DIR__ . '/MailGuard.php';
        if (!MailGuard::isMessageId($id)) {
            return ['success' => false, 'error' => 'Not a valid message id'];
        }
        if (MailServer::isPostfix()) { return Postfix::grepLog($id, $timeout); }
        $bin = self::exigrepBin();
        if ($bin === null) {
            return ['success' => false, 'error' => 'exigrep not found'];
        }
        $log = null;
        foreach (['/var/log/exim_mainlog', '/var/log/exim/mainlog'] as $f) {
            if (@is_file($f)) { $log = $f; break; }
        }
        if ($log === null) {
            return ['success' => false, 'error' => 'exim main log not found'];
        }

        // The inner timeout -k bounds exigrep; BoundedRun (SERV-231) bounds the
        // pipeline and never blocks on a pipe a child keeps open.
        $hasTimeout = BoundedRun::timeoutBin() !== null;
        $cmd = 'nice -n 19 ' . ($hasTimeout ? 'timeout -k ' . BoundedRun::KILL_AFTER . ' ' . max(5, $timeout) . ' ' : '')
             . escapeshellarg($bin) . ' ' . escapeshellarg($id) . ' '
             . escapeshellarg($log) . ' 2>/dev/null | head -c 65536';
        $r   = BoundedRun::shell($cmd, max(5, $timeout));
        $out = $r['out'];
        if ($r['timed_out']) {
            return ['success' => false, 'timed_out' => true, 'id' => $id, 'log' => $out, 'searched' => $log,
                    'error' => 'The log search did not finish within ' . max(5, $timeout) . ' s'
                             . ($out === '' ? '; nothing was found before it stopped' : '; what it found before it stopped is shown')];
        }

        return ['success' => true, 'id' => $id, 'log' => $out,
                'searched' => $log,
                // An empty result after a timeout is not "nothing happened".
                'note' => trim($out) === ''
                    ? 'Nothing found. On a busy server the log is large and this '
                    . 'search is time-limited, so an older message may have been '
                    . 'missed rather than absent.'
                    : ''];
    }

    /** Queue depth without parsing it. */
    public static function count(): int
    {
        if (MailServer::isPostfix()) { return max(0, Postfix::depth()); }
        $bin = self::eximBin();
        if ($bin === null) { return 0; }
        $r = BoundedRun::shell('nice -n 19 ' . escapeshellarg($bin) . ' -bpc 2>/dev/null', MailGuard::lim(MailGuard::RUN_COUNT));
        $o = trim($r['out']);
        // Not answered, or not a number, is unknown (-1), never an empty queue.
        return ($r['timed_out'] || !ctype_digit($o)) ? -1 : (int) $o;
    }

    /** Totals for the section header, from the snapshot we already have. */
    public static function summary(): array
    {
        $snap = self::snapshot();
        $in = 0; $out = 0; $frozen = 0; $bounce = 0; $oldest = 0;
        foreach (($snap['messages'] ?? []) as $m) {
            if (($m['direction'] ?? '') === 'inbound')  { $in++; }
            if (($m['direction'] ?? '') === 'outbound') { $out++; }
            if (!empty($m['frozen'])) { $frozen++; }
            if (!empty($m['bounce'])) { $bounce++; }
            $oldest = max($oldest, (int) ($m['age_mins'] ?? 0));
        }
        return [
            'total'       => $snap['total'] ?? 0,
            'inbound'     => $in,
            'outbound'    => $out,
            'frozen'      => $frozen,
            'bounce'      => $bounce,
            'oldest_mins' => $oldest,
            'built_at'    => $snap['built_at'] ?? 0,
            'cached'      => !empty($snap['cached']),
            'local_domains' => count(self::localDomains()),
            'error'       => $snap['error'] ?? null,
        ];
    }

    /**
     * Delete everything that has been queued too long.
     *
     * Exim retries a message until retry_data expires -- days by default --
     * and a message that has sat for three days is almost never going to be
     * delivered: the recipient server is gone, the domain does not resolve, or
     * it is a bounce for a bounce. Asked for directly: "any message which is
     * in queue for >= 72hrs just delete those message, because these will stay
     * there forever".
     *
     * Three guards, because this is a destructive path that runs unattended:
     *
     *   - it is OFF unless mq_autodelete is '1';
     *   - the age floor is never less than 24 hours, whatever the setting says.
     *     A typo of '1' meaning one day would otherwise read as one HOUR and
     *     delete live mail that was about to go out on its next retry;
     *   - a per-run cap, so the first run on a 93,000-message queue does not
     *     try to delete all of it in one pass. The rest goes on the next run,
     *     and nothing gets older than it already is by waiting.
     *
     * What it deletes is logged by id before it happens -- see
     * MailGuard::deleteMessages() -- because afterwards there is nothing left
     * to inspect.
     *
     * @return array{deleted:int,candidates:int,examined:int,capped:bool,
     *               enabled:bool,max_age_hours:int,error?:string}
     */
    public static function pruneStale(?int $maxAgeHours = null, ?int $cap = null): array
    {
        // Missing row reads as OFF, matching the seed (SERV-101).
        $enabled = (Database::setting('mq_autodelete', '0') ?? '0') === '1';

        $hours = $maxAgeHours !== null
            ? $maxAgeHours
            : (int) (Database::setting('mq_max_age_hours', '72') ?? 72);
        // THE FLOOR IS NOT NEGOTIABLE. Deleting queued mail is irreversible
        // and a plausible misconfiguration -- '1' for "one day" -- would
        // otherwise destroy an hour-old queue.
        $hours = max(24, min(8760, $hours));

        $cap = $cap !== null
            ? $cap
            : (int) (Database::setting('mq_autodelete_cap', '500') ?? 500);
        // 500 is MailGuard::deleteMessages()'s own per-call ceiling; asking for
        // more would be refused wholesale and delete nothing at all.
        $cap = max(1, min(500, $cap));

        $out = ['deleted' => 0, 'candidates' => 0, 'examined' => 0,
                'capped' => false, 'enabled' => $enabled, 'max_age_hours' => $hours];

        if (!$enabled) { return $out; }

        // Rebuilt rather than read from cache: the cached snapshot can be a
        // minute old, and this is the one caller whose decision is destructive.
        $snap = self::snapshot(true);
        if (!empty($snap['error'])) {
            $out['error'] = (string) $snap['error'];
            return $out;
        }

        $floor = $hours * 60;
        $ids   = [];
        // Frozen by Mail Shield and waiting to move into its quarantine store
        // (SERV-115 req 22). Quarantined mail is kept for its retention
        // period, never pruned as stale queue.
        // On Postfix the quarantine itself stays on the hold queue (SERV-144).
        $shield = array_flip(MailShieldStore::pendingIds()) + array_flip(MailShieldStore::keptOnPostfix());
        foreach (($snap['messages'] ?? []) as $m) {
            $out['examined']++;
            if (isset($shield[(string) ($m['id'] ?? '')])) { continue; }
            if ((int) ($m['age_mins'] ?? 0) < $floor) { continue; }
            $out['candidates']++;
            if (count($ids) < $cap) { $ids[] = (string) $m['id']; }
        }
        if ($out['candidates'] > count($ids)) { $out['capped'] = true; }
        if (!$ids) { return $out; }

        $r = MailGuard::deleteMessages($ids);
        $out['deleted'] = (int) ($r['deleted'] ?? 0);
        if (!empty($r['error'])) { $out['error'] = (string) $r['error']; }

        if ($out['deleted'] > 0) {
            self::invalidate();
            Logger::warn(sprintf(
                'Mail queue: deleted %d message(s) older than %dh%s',
                $out['deleted'], $hours,
                $out['capped'] ? ' (per-run cap reached; more remain)' : ''));
            // An operator looking at a shrinking queue needs to find out from
            // the product that the product did it, not infer it.
            Database::insert('security_events', [
                'type'        => 'mailqueue_pruned',
                'severity'    => 'low',
                'description' => sprintf(
                    '%d queued message(s) older than %d hours were deleted '
                  . 'automatically. ' . MailServer::detect()['label'] . ' would have retried these until they '
                  . 'expired; they are not deliverable.%s',
                    $out['deleted'], $hours,
                    $out['capped'] ? ' The per-run cap was reached, so more remain.' : ''),
            ]);
        }

        return $out;
    }

    /** Drop the cached snapshot, so the next read rebuilds it. */
    public static function invalidate(): void
    {
        @unlink(self::cacheFile());
    }
}
