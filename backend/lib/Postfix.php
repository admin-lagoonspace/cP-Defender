<?php
/**
 * Postfix, for the mail monitor and the mail queue (SERV-139).
 *
 * WHY. The user's rule for plain Linux (18 Dec 2026): "there should be
 * absolutely no difference in both installations". MailGuard and MailQueue
 * only ever spoke Exim: on a plain Linux server running Postfix the spam
 * monitor read no log, the queue page said "exim not found", and the panel had
 * no way to tell that apart from a quiet server. This is the Postfix half,
 * kept to the same shapes MailGuard and MailQueue already use, so thresholds,
 * findings and wording are the Exim ones (requirement 6).
 *
 *   postqueue -j        list (one JSON object per message, Postfix 3.1+)
 *   postcat -hq / -bq   headers / body of a queued message
 *   postqueue -i <id>   deliver now          postsuper -d <id>  remove
 *   postsuper -h / -H   hold / release (Exim's freeze / thaw)
 *
 * SENDER. Postfix logs a message over several lines keyed by its queue id:
 * pickup (local submission: uid=), smtpd (client=, sasl_username=), qmgr
 * (from=, size=, nrcpt=), smtp/local (to=, status=). An arrival is counted
 * once, when qmgr first lists a queue id whose origin was seen; retries that
 * re-enter the active queue are not counted again.
 *
 * NOT HERE YET. The per-user sending limit (a policy service) and the mapping
 * of a sending domain to its account on plain Linux (site discovery,
 * SERV-137). Until then an authenticated sender is shown by its login.
 */

require_once __DIR__ . '/SystemTime.php';
require_once __DIR__ . '/Database.php';
require_once __DIR__ . '/Logger.php';
require_once __DIR__ . '/MailGuard.php';       // accountForDomain (circular with MailGuard: require_once makes it safe)

class Postfix
{
    /** Where Postfix logs through syslog. First readable wins; else the journal. */
    public const LOGS = ['/var/log/maillog', '/var/log/mail.log', '/var/log/postfix.log'];

    /** At most this many messages listed per page load (spec bound). */
    public const MAX_LIST = 10000;

    /** Origins remembered between runs, waiting for their qmgr line. */
    public const MAX_PENDING = 5000;
    public const PENDING_TTL = 3600;

    /** Test seam: fn(string $cmd): array{out:string,rc:int}. */
    public static $run = null;
    /** Test seam: log paths to try instead of LOGS. */
    public static $logs = null;
    /** Test seam: fn(int $uid): ?string. */
    public static $userOf = null;

    public static function bin(string $name): ?string
    {
        foreach (['/usr/sbin/', '/usr/bin/', '/sbin/'] as $d) {
            if (@is_executable($d . $name)) return $d . $name;
        }
        return null;
    }

    /** @return array{out:string,rc:int} */
    public static function sh(string $cmd): array
    {
        if (self::$run) return (self::$run)($cmd);
        $o = []; $rc = 0;
        @exec($cmd . ' 2>&1', $o, $rc);
        return ['out' => implode("\n", $o), 'rc' => (int) $rc];
    }

    private static function tool(string $name): string
    {
        $b = self::$run ? '/usr/sbin/' . $name : self::bin($name);
        if ($b === null) throw new RuntimeException($name . ' not found');
        return escapeshellarg($b);
    }

    /** Postfix queue ids: short hex, or the long alphanumeric form. Never shell syntax. */
    public static function isQueueId(string $id): bool
    {
        return (bool) preg_match('/^(?:[0-9A-F]{6,12}|[0-9A-Za-z]{12,20})$/', $id);
    }

    // ── The queue ───────────────────────────────────────────────────────────

    /**
     * The queue in MailQueue's snapshot shape.
     * @return array{messages:array,total:int,truncated:bool,error?:string}
     */
    public static function queue(int $max = self::MAX_LIST): array
    {
        try { $pq = self::tool('postqueue'); } catch (Throwable $e) {
            return ['messages' => [], 'total' => 0, 'truncated' => false, 'error' => $e->getMessage()];
        }
        $r = self::sh('nice -n 19 ' . $pq . ' -j | head -n ' . ($max + 1));
        if ($r['rc'] !== 0 && trim($r['out']) !== '' && $r['out'][0] !== '{') {
            return ['messages' => [], 'total' => 0, 'truncated' => false, 'error' => 'postqueue: ' . mb_substr(trim($r['out']), 0, 200)];
        }
        return self::parseQueue($r['out'], $max);
    }

    /** Parse `postqueue -j`. Pure, for tests. */
    public static function parseQueue(string $out, int $max = self::MAX_LIST, ?int $now = null): array
    {
        $now = $now ?? time();
        $msgs = []; $truncated = false; $bad = 0;
        foreach (explode("\n", $out) as $line) {
            $line = trim($line);
            if ($line === '') continue;
            if (count($msgs) >= $max) { $truncated = true; break; }
            $j = json_decode($line, true);
            if (!is_array($j) || !self::isQueueId((string) ($j['queue_id'] ?? ''))) { $bad++; continue; }
            $sender = (string) ($j['sender'] ?? '');
            $rcpt = [];
            foreach ((array) ($j['recipients'] ?? []) as $rc) {
                $rcpt[] = ['address' => mb_substr((string) ($rc['address'] ?? ''), 0, 320), 'delivered' => false,
                           'reason' => mb_substr((string) ($rc['delay_reason'] ?? ''), 0, 300)];
            }
            $mins = max(0, intdiv($now - (int) ($j['arrival_time'] ?? $now), 60));
            $msgs[] = [
                'id'         => (string) $j['queue_id'],
                'age'        => $mins >= 1440 ? intdiv($mins, 1440) . 'd' : ($mins >= 60 ? intdiv($mins, 60) . 'h' : $mins . 'm'),
                'age_mins'   => $mins,
                'size'       => self::human((int) ($j['message_size'] ?? 0)),
                'sender'     => $sender === '' ? '<>' : $sender,
                'bounce'     => $sender === '' || strtoupper($sender) === 'MAILER-DAEMON',
                // Held is Postfix's parked state, as frozen is Exim's: nothing
                // is tried until somebody releases it.
                'frozen'     => ($j['queue_name'] ?? '') === 'hold',
                'queue'      => (string) ($j['queue_name'] ?? ''),
                'recipients' => $rcpt,
                'subject'    => '',
            ];
        }
        $res = ['messages' => $msgs, 'total' => count($msgs), 'truncated' => $truncated];
        if ($bad && !$msgs) $res['error'] = 'postqueue gave no readable listing';
        return $res;
    }

    private static function human(int $b): string
    {
        if ($b >= 1048576) return round($b / 1048576, 1) . 'M';
        if ($b >= 1024) return round($b / 1024, 1) . 'K';
        return (string) $b;
    }

    /** Queue depth from the spool's file count, not a listing. -1 when unreadable. */
    public static function depth(bool $heldOnly = false): int
    {
        $dirs = $heldOnly ? ['hold'] : ['incoming', 'active', 'deferred', 'hold'];
        $spool = self::spoolDir();
        $paths = implode(' ', array_map(function ($d) use ($spool) { return escapeshellarg("$spool/$d"); }, $dirs));
        $r = self::sh('nice -n 19 find ' . $paths . ' -type f 2>/dev/null | wc -l');
        $n = trim($r['out']);
        return ctype_digit($n) ? (int) $n : -1;
    }

    public static function spoolDir(): string
    {
        static $d = null;
        if ($d !== null && !self::$run) return $d;
        try { $r = self::sh(self::tool('postconf') . ' -h queue_directory'); } catch (Throwable $e) { return '/var/spool/postfix'; }
        $v = trim($r['out']);
        return $d = ($r['rc'] === 0 && preg_match('#^/[\w./-]+$#', $v) ? $v : '/var/spool/postfix');
    }

    /** Ids still in the queue, of those asked. */
    public static function queued(array $ids): array
    {
        $q = self::queue(self::MAX_LIST);
        if (!empty($q['error']) || $q['truncated']) return array_fill_keys($ids, true);   // cannot tell: assume still queued
        $set = [];
        foreach ($q['messages'] as $m) $set[$m['id']] = true;
        return array_intersect_key($set, array_fill_keys($ids, true));
    }

    /**
     * postsuper on up to 500 ids: -d remove, -h hold, -H release.
     * @return array{done:int,failed:array}
     */
    public static function postsuper(string $flag, array $ids): array
    {
        $done = 0; $failed = [];
        $ps = self::tool('postsuper');
        foreach (array_chunk($ids, 50) as $chunk) {
            $args = '';
            foreach ($chunk as $id) $args .= ' ' . $flag . ' ' . escapeshellarg($id);
            $r = self::sh('nice -n 19 ' . $ps . $args);
            // "postsuper: Deleted: 3 messages" / "Placed on hold: 2 messages" / "Released from hold: 1 message"
            $n = preg_match('/(?:Deleted|Placed on hold|Released from hold|Requeued):\s*(\d+)/', $r['out'], $m) ? (int) $m[1] : 0;
            $done += $n;
            if ($r['rc'] !== 0 || $n < count($chunk)) {
                $failed[] = ['id' => implode(' ', array_slice($chunk, 0, 3)) . (count($chunk) > 3 ? ' ...' : ''),
                             'error' => $r['rc'] !== 0 ? (mb_substr(trim($r['out']), 0, 200) ?: 'postsuper refused')
                                                       : ($n . ' of ' . count($chunk) . ' done: the rest had already left the queue')];
            }
        }
        return ['done' => $done, 'failed' => $failed];
    }

    /** Ask Postfix to try one message now (released from hold first, as Exim -M thaws). */
    public static function deliverNow(string $id, int $timeout): array
    {
        self::postsuper('-H', [$id]);
        $t = self::bin('timeout') || self::$run ? 'timeout ' . max(5, $timeout) . ' ' : '';
        return self::sh('nice -n 19 ' . $t . self::tool('postqueue') . ' -i ' . escapeshellarg($id));
    }

    /** postcat of a queued message: 'h' headers, 'b' body. */
    public static function postcat(string $part, string $id, int $maxBytes): array
    {
        $r = self::sh('nice -n 19 ' . self::tool('postcat') . ' -' . ($part === 'b' ? 'b' : 'h') . 'q ' . escapeshellarg($id)
                    . ' | head -c ' . (int) $maxBytes);
        // postcat frames its output with "*** HEADER EXTRACTED <id> ***" style lines.
        $out = preg_replace('/^\*\*\* .*\*\*\*\s*$\n?/m', '', $r['out']);
        if ($r['rc'] !== 0 && stripos($r['out'], 'not found') !== false) return ['out' => '', 'rc' => 1];
        return ['out' => (string) $out, 'rc' => $r['rc']];
    }

    /** Domains this server receives mail for: mydestination, with $myhostname / $mydomain expanded. */
    public static function localDomains(): array
    {
        try { $pc = self::tool('postconf'); } catch (Throwable $e) { return []; }
        $r = self::sh($pc . ' -x -h mydestination virtual_mailbox_domains virtual_alias_domains');
        $out = [];
        foreach (preg_split('/[\s,]+/', strtolower($r['out'])) as $d) {
            if ($d === '' || $d[0] === '$' || strpos($d, ':') !== false || $d === 'localhost') continue;
            $out[$d] = true;
        }
        return $out;
    }

    // ── The log ─────────────────────────────────────────────────────────────

    public static function logPath(): ?string
    {
        foreach (self::$logs ?? self::LOGS as $p) if (@is_readable($p)) return $p;
        return null;
    }

    /** Unix time of a syslog line ("Dec 18 10:00:01" or RFC 3339), or null. */
    public static function lineTime(string $line, ?int $now = null): ?int
    {
        $now = $now ?? time();
        if (preg_match('/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})(?:\.\d+)?([+-]\d{2}:?\d{2}|Z)?/', $line, $m)) {
            $t = strtotime($m[1] . ' ' . $m[2] . (isset($m[3]) ? ' ' . $m[3] : ''));
            return $t === false ? null : $t;
        }
        if (preg_match('/^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}:\d{2}:\d{2})/', $line, $m)) {
            // Syslog writes the SERVER's local time with no zone. PHP's own
            // default is often UTC (it was on the AlmaLinux test server, 5 hours
            // from the system's EST), which put every send in the wrong hour.
            $tz = SystemTime::zone();   // syslog writes the server's local time (SERV-145)
            $y = (int) (new DateTime('@' . $now))->setTimezone($tz)->format('Y');
            $mk = function (int $year) use ($m, $tz) {
                $d = DateTime::createFromFormat('Y M j H:i:s', "$year $m[1] $m[2] $m[3]", $tz);
                return $d === false ? null : $d->getTimestamp();
            };
            $t = $mk($y);
            if ($t !== null && $t > $now + 86400) $t = $mk($y - 1);   // December's lines read in January
            return $t;
        }
        return null;
    }

    /**
     * One Postfix log line, in MailGuard::parseLine's shape, or null.
     * $pending carries origins (by queue id) until qmgr lists the message.
     */
    public static function parseLine(string $line, array &$pending, ?int $now = null): ?array
    {
        if (!preg_match('#\spostfix(?:/[\w.-]+)*/(\w+)\[\d+\]:\s+([0-9A-Za-z]{6,20}):\s+(.*)$#', rtrim($line), $m)) return null;
        [$daemon, $qid, $rest] = [$m[1], $m[2], $m[3]];
        $now = $now ?? time();

        if ($daemon === 'pickup' && preg_match('/\buid=(\d+)/', $rest, $u)) {
            $pending[$qid] = ['src' => 'script', 'account' => self::userOf((int) $u[1]), 'at' => $now];
            return null;
        }
        if ($daemon === 'smtpd' && strpos($rest, 'client=') === 0) {
            if (preg_match('/\bsasl_username=([^,\s]+)/', $rest, $s)) {
                $login = $s[1];
                $acct = $login;
                if (strpos($login, '@') !== false && class_exists('MailGuard')) {
                    $mapped = MailGuard::accountForDomain(substr($login, strpos($login, '@') + 1));
                    if ($mapped !== null) $acct = $mapped;
                }
                $pending[$qid] = ['src' => 'smtp_auth', 'account' => $acct, 'at' => $now];
            } else {
                $pending[$qid] = ['src' => 'unknown', 'account' => null, 'at' => $now];   // inbound or relay: not a customer send
            }
            return null;
        }
        if ($daemon === 'qmgr' && strpos($rest, 'from=') === 0 && isset($pending[$qid])) {
            $o = $pending[$qid];
            unset($pending[$qid]);   // counted once; a retry entering the active queue again is not a new message
            return ['kind' => 'arrival', 'account' => $o['account'], 'source' => $o['src'], 'script' => null,
                    'recipients' => preg_match('/\bnrcpt=(\d+)/', $rest, $n) ? max(1, (int) $n[1]) : 1,
                    'bytes' => preg_match('/\bsize=(\d+)/', $rest, $z) ? (int) $z[1] : 0];
        }
        if (preg_match('/\bstatus=(bounced|deferred)\b\s*\((.*)\)\s*$/', $rest, $s)) {
            return ['kind' => $s[1] === 'bounced' ? 'failed' : 'deferred', 'account' => null, 'source' => 'unknown',
                    'script' => null, 'recipients' => 1, 'bytes' => 0] + self::failureReason($s[2]);
        }
        return null;
    }

    /** Same normalising as MailGuard::failureReason, on Postfix's parenthesised reason. */
    public static function failureReason(string $why): array
    {
        $code = preg_match('/\b([45]\d{2})(?:[-\s]|$)/', $why, $m) ? $m[1] : '';
        $r = $why;
        $r = preg_replace('/\b\d{1,3}(?:\.\d{1,3}){3}\b/', 'IP', $r);
        $r = preg_replace('/<[^>]*>/', '', (string) $r);
        $r = preg_replace('/\S+@\S+/', 'ADDR', (string) $r);
        $r = preg_replace('/\b\d+\b/', 'N', (string) $r);
        $r = trim((string) preg_replace('/\s+/', ' ', (string) $r));
        return ['code' => $code, 'reason' => substr($r, 0, 160)];
    }

    private static function userOf(int $uid): ?string
    {
        if (self::$userOf) return (self::$userOf)($uid);
        if (function_exists('posix_getpwuid')) {
            $p = @posix_getpwuid($uid);
            if (is_array($p) && isset($p['name'])) return (string) $p['name'];
        }
        return 'uid ' . $uid;
    }

    /** Origins between runs: bounded and aged, so a lost qmgr line cannot grow it. */
    public static function loadPending(): array
    {
        $p = json_decode((string) Database::setting('mg_postfix_pending', '{}'), true);
        return is_array($p) ? $p : [];
    }

    public static function savePending(array $p, ?int $now = null): void
    {
        $now = $now ?? time();
        $p = array_filter($p, function ($o) use ($now) { return $now - (int) ($o['at'] ?? 0) < self::PENDING_TTL; });
        if (count($p) > self::MAX_PENDING) $p = array_slice($p, -self::MAX_PENDING, null, true);
        Database::setSetting('mg_postfix_pending', (string) json_encode($p));
    }

    /** One message's lines from the log, time-limited. */
    public static function grepLog(string $id, int $timeout): array
    {
        $log = self::logPath();
        if ($log === null) return ['success' => false, 'error' => 'no readable Postfix log (' . implode(', ', self::LOGS) . ')'];
        $r = self::sh('nice -n 19 timeout ' . max(5, $timeout) . ' grep -F ' . escapeshellarg(': ' . $id . ':') . ' '
                    . escapeshellarg($log) . ' | head -c 65536');
        return ['success' => true, 'id' => $id, 'log' => $r['out'], 'searched' => $log,
                'note' => trim($r['out']) === '' ? 'Nothing found. The search is time-limited and reads the current log only, '
                                                 . 'so an older message may have been missed rather than absent.' : ''];
    }
}
