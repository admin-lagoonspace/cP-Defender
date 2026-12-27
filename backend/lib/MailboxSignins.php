<?php

require_once __DIR__ . '/Database.php';

/**
 * ServerScrub — who signed in to which mailbox, from where (SERV-194).
 *
 * Reads only the lines that record a successful sign-in or an authenticated
 * send, from the position the last run stopped at, at most LINES lines a run
 * across all logs. Nothing else in a line is kept: no subject, no recipient,
 * no message id, never a password (none of these logs carry one).
 *
 *   IMAP/POP   Dovecot "imap-login: Login: user=<..>, ..., rip=<addr>"
 *              (/var/log/maillog on cPanel and RHEL, /var/log/mail.log on
 *              Debian, or a dedicated dovecot log).
 *   SMTP       Exim "<= ... [addr] ... A=dovecot_login:<user>" on cPanel,
 *              Postfix "client=..[addr], sasl_method=.., sasl_username=<user>"
 *              on plain Linux. Each is also one message sent.
 *   Webmail    cPanel session_log "[webmaild] <addr> NEW <user>:..". Webmail
 *              reaches Dovecot from 127.0.0.1, so the real address is only
 *              here. On plain Linux, Roundcube's userlogins log, if present.
 *   Account    cPanel session_log "[cpaneld] <addr> NEW <login>:.." -- the
 *              account owner is "another user of that account" too.
 *
 * Loopback is never recorded as an address: it is the webmail proxy.
 *
 * A log rotated since the last run is started again from the top; the end of
 * the old file is not read and the status says so. A log that is missing or
 * unreadable is "not checked: <reason>", never an empty result.
 */
class MailboxSignins
{
    public const LINES = 50000;

    /** @var string path prefix; tests point it at a sandbox */
    public static $root = '';

    /** @return array<int,array{path:string,kind:string}> the logs that exist here */
    public static function logs(bool $cpanel): array
    {
        $want = $cpanel
            ? [['/var/log/maillog', 'dovecot'], ['/var/log/exim_mainlog', 'exim'],
               ['/usr/local/cpanel/logs/session_log', 'cpsession']]
            : [['/var/log/maillog', 'syslog'], ['/var/log/mail.log', 'syslog'], ['/var/log/dovecot.log', 'dovecot'],
               ['/var/log/roundcubemail/userlogins.log', 'roundcube'], ['/var/log/roundcube/userlogins.log', 'roundcube'],
               ['/var/lib/roundcube/logs/userlogins.log', 'roundcube'], ['/var/www/roundcube/logs/userlogins.log', 'roundcube']];
        $out = [];
        foreach ($want as $w) { $out[] = ['path' => $w[0], 'kind' => $w[1]]; }
        return $out;
    }

    /**
     * Read new lines from every log.
     *
     * @return array{events:array,sources:array,oldest:?int}
     *   events: list of [ts, mailbox(lower), ip, via, sent(0|1)]
     */
    public static function read(bool $cpanel, int $budget = self::LINES, ?int $now = null): array
    {
        $now = $now ?? time();
        $logs = self::logs($cpanel);
        $present = [];
        $sources = [];
        foreach ($logs as $l) {
            if (@is_file(self::$root . $l['path'])) { $present[] = $l; }
        }
        $kinds = array_unique(array_column($present, 'kind'));
        // What each channel needs, and why it is not checked when absent.
        $need = $cpanel
            ? ['dovecot' => 'IMAP/POP sign-ins (/var/log/maillog)', 'exim' => 'SMTP sign-ins (exim_mainlog)',
               'cpsession' => 'webmail sign-ins (cPanel session_log)']
            : ['syslog|dovecot' => 'IMAP/POP and SMTP sign-ins (mail log)', 'roundcube' => 'webmail sign-ins (Roundcube userlogins log)'];
        foreach ($need as $k => $what) {
            if (!array_intersect(explode('|', $k), $kinds)) {
                $sources[] = ['name' => $what, 'ok' => false,
                              'reason' => 'not checked: log not found' . ($cpanel ? '' : ' (a journald-only system keeps no mail log file)')];
            }
        }
        $events = [];
        $oldest = null;
        $share = $present ? max(1, intdiv($budget, count($present))) : 0;
        foreach ($present as $l) {
            $r = self::readOne($l['path'], $l['kind'], $share, $now);
            foreach ($r['events'] as $e) { $events[] = $e; }
            if ($r['oldest'] !== null) { $oldest = $oldest === null ? $r['oldest'] : min($oldest, $r['oldest']); }
            $sources[] = ['name' => $l['path'], 'ok' => $r['ok'], 'reason' => $r['reason']];
        }
        return ['events' => $events, 'sources' => $sources, 'oldest' => $oldest];
    }

    /** @return array{events:array,ok:bool,reason:string,oldest:?int} */
    public static function readOne(string $path, string $kind, int $max, int $now): array
    {
        $p = self::$root . $path;
        $key = 'mbw_pos_' . md5($path);
        $h = @fopen($p, 'rb');
        if (!$h) { return ['events' => [], 'ok' => false, 'reason' => 'not checked: cannot be read', 'oldest' => null]; }
        $st = fstat($h);
        $pos = json_decode((string) Database::setting($key, ''), true);
        $off = 0; $note = '';
        if (is_array($pos) && (int) ($pos['ino'] ?? -1) === (int) $st['ino'] && (int) ($pos['off'] ?? 0) <= (int) $st['size']) {
            $off = (int) $pos['off'];
        } elseif (is_array($pos)) {
            $note = 'rotated since the last run: read again from the top, the end of the old file was not read';
        }
        fseek($h, $off);
        $events = [];
        $oldest = null;
        $n = 0;
        $year = (int) date('Y', $now);
        while ($n < $max && ($line = fgets($h, 16384)) !== false) {
            if (substr($line, -1) !== "\n") { break; }   // a line still being written: next run
            $n++;
            $off += strlen($line);
            $e = self::parse($line, $kind, $year, $now);
            if ($e === null) { continue; }
            if ($oldest === null || $e[0] < $oldest) { $oldest = $e[0]; }
            $events[] = $e;
        }
        $left = (int) $st['size'] - $off;
        fclose($h);
        Database::setSetting($key, (string) json_encode(['ino' => (int) $st['ino'], 'off' => $off]));
        if ($left > 0) {
            $note = trim($note . ($note ? '; ' : '') . sprintf('%d lines read, %s KB left for the next run', $n, number_format(intdiv($left, 1024))));
        }
        return ['events' => $events, 'ok' => true, 'reason' => $note, 'oldest' => $oldest];
    }

    private const IP = '([0-9a-fA-F:.]{3,45})';

    /**
     * One line to [ts, mailbox, ip, via, sent], or null.
     * @return array|null
     */
    public static function parse(string $line, string $kind, int $year, int $now): ?array
    {
        if ($kind === 'exim') {
            if (strpos($line, ' <= ') === false || strpos($line, 'A=dovecot_') === false) { return null; }
            if (!preg_match('/^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)/', $line, $t)) { return null; }
            if (!preg_match('/ H=(?:\S+ )?(?:\([^)]*\) )?\[' . self::IP . '\]/', $line, $ip)) { return null; }
            if (!preg_match('/ A=dovecot_(?:login|plain):(\S+)/', $line, $u)) { return null; }
            return self::ev(strtotime($t[1]), $u[1], $ip[1], 'smtp', 1);
        }
        if ($kind === 'cpsession') {
            if (!preg_match('/^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?: ([+-]\d{4}))?\] \w+ \[(webmaild|cpaneld)\] ' . self::IP
                            . ' NEW ([^:\s]+):/', $line, $m)) { return null; }
            $ts = strtotime($m[1] . (isset($m[2]) && $m[2] !== '' ? ' ' . $m[2] : ''));
            // cpaneld: the account owner, recorded as "@<login>".
            $who = $m[3] === 'cpaneld' ? '@' . $m[5] : $m[5];
            return self::ev($ts, $who, $m[4], $m[3] === 'cpaneld' ? 'cpanel' : 'webmail', 0);
        }
        if ($kind === 'roundcube') {
            if (!preg_match('/^\[([^\]]+)\]: (?:<\w+> )?Successful login for (\S+) \(ID: \d+\) from ' . self::IP . '/', $line, $m)) { return null; }
            return self::ev(strtotime($m[1]), $m[2], $m[3], 'webmail', 0);
        }
        // dovecot / syslog (Dovecot and Postfix in one file)
        $ts = self::syslogTime($line, $year, $now);
        if (preg_match('/(imap|pop3|submission)-login: Login: user=<([^>]+)>.*?rip=' . self::IP . '/', $line, $m)) {
            return self::ev($ts, $m[2], $m[3], $m[1] === 'pop3' ? 'pop' : ($m[1] === 'submission' ? 'smtp' : 'imap'), 0);
        }
        if ($kind === 'syslog' && strpos($line, 'sasl_username=') !== false
            && preg_match('/postfix\/[\w\/-]*smtpd\[\d+\]: \w+: client=[^\[]*\[' . self::IP . '\].*?sasl_username=([^,\s]+)/', $line, $m)) {
            return self::ev($ts, $m[2], $m[1], 'smtp', 1);
        }
        return null;
    }

    private static function ev($ts, string $who, string $ip, string $via, int $sent): ?array
    {
        if (!$ts) { return null; }
        $ip = strtolower($ip);
        if ($ip === '::1' || strpos($ip, '127.') === 0 || $ip === '::ffff:127.0.0.1') { return null; }
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) { return null; }
        $who = strtolower(trim($who));
        if ($who === '' || strlen($who) > 254) { return null; }
        return [(int) $ts, $who, $ip, $via, $sent];
    }

    /** "Dec  2 10:11:12" (year assumed, never in the future) or ISO 8601. */
    public static function syslogTime(string $line, int $year, int $now): ?int
    {
        if (preg_match('/^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)/', $line, $m)) {
            $t = strtotime($m[1]);
            return $t ?: null;
        }
        if (preg_match('/^([A-Z][a-z]{2}) +(\d{1,2}) (\d\d:\d\d:\d\d)/', $line, $m)) {
            $t = strtotime("$m[1] $m[2] $year $m[3]");
            if ($t && $t > $now + 86400) { $t = strtotime("$m[1] $m[2] " . ($year - 1) . " $m[3]"); }
            return $t ?: null;
        }
        return null;
    }
}
