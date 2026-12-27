<?php

require_once __DIR__ . '/MailboxInventory.php';
require_once __DIR__ . '/MailboxSignins.php';

/**
 * ServerScrub — lock and unlock one mailbox, only when the operator asks
 * (SERV-194 req 4).
 *
 * NEVER CALLED BY THE DETECTOR. Nothing in MailboxWatch::run() reaches this
 * class; the only callers are the CLI and the API (routeMailboxes), each behind an
 * explicit confirmation.
 *
 * WHAT LOCK DOES, AND WHAT IT LEAVES ALONE.
 *   cPanel  UAPI Email suspend_login + suspend_outgoing for the mailbox, then
 *           `doveadm kick` to end IMAP/POP sessions already open (webmail
 *           reaches mail through IMAP, so its session goes with them). The
 *           password, the hash and every message stay as they are; cPanel's
 *           own unsuspend reverses it.
 *   Linux   the mailbox name is added to a deny list that a Dovecot passdb
 *           with `deny = yes` reads (backend/install/dovecot-mailbox-lock.conf).
 *           Postfix authenticates SMTP through Dovecot, so one list refuses
 *           IMAP, POP, submission and webmail. The user database and its
 *           hashes are never written.
 *
 * "LOCKED" ONLY AFTER IT IS READ BACK. The state is asked for again after
 * the change; if it does not say locked, the answer is "not locked" with what
 * was read, never a hopeful "locked".
 *
 * UNLOCK RESTORES EXACTLY. On cPanel a mailbox that was already suspended for
 * sending before the lock stays suspended after Unlock: the state before the
 * lock is recorded and only what the lock changed is undone.
 */
class MailboxLock
{
    /** Where the Linux deny list lives; the Dovecot snippet names the same path. */
    public const DENY_FILE = '/etc/serverscrub/mailbox-locked';

    /** @var int seconds for Dovecot to notice the deny list changed (it re-checks once a second); tests set 0 */
    public static $settle = 2;

    private static function run(array $argv): array { return MailboxInventory::exec($argv); }

    private static function uapiBin(): string
    {
        foreach (['/usr/local/cpanel/bin/uapi', '/usr/bin/uapi'] as $b) {
            if (is_executable(MailboxInventory::$root . $b) || MailboxInventory::$run !== null) { return $b; }
        }
        return 'uapi';
    }

    /**
     * The mailbox's current lock-relevant state, read from the source.
     * @return array{ok:bool,login:?bool,outgoing:?bool,reason:string}
     */
    public static function state(string $mailbox, string $account, bool $cpanel): array
    {
        if (!self::validName($mailbox)) { return ['ok' => false, 'login' => null, 'outgoing' => null, 'reason' => 'not a mailbox name']; }
        if ($cpanel) {
            if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,31}$/', $account)) {
                return ['ok' => false, 'login' => null, 'outgoing' => null, 'reason' => 'not an account name'];
            }
            $dom = substr($mailbox, strpos($mailbox, '@') + 1);
            $r = self::run([self::uapiBin(), '--output=json', '--user=' . $account, 'Email', 'list_pops_with_disk',
                            'email=' . substr($mailbox, 0, (int) strpos($mailbox, '@')), 'domain=' . $dom, 'no_disk=1']);
            // Fields per cPanel's documentation of Email::list_pops_with_disk:
            // suspended_login / suspended_outgoing are 0 or 1; the account's own
            // row has email "Main Account" and is never this mailbox.
            $j = json_decode($r['out'], true);
            $rows = $j['result']['data'] ?? null;
            if ($r['rc'] !== 0 || !is_array($rows)) {
                return ['ok' => false, 'login' => null, 'outgoing' => null, 'reason' => 'cPanel did not answer (uapi exit ' . $r['rc'] . ')'];
            }
            foreach ($rows as $row) {
                if (strtolower((string) ($row['email'] ?? '')) === $mailbox) {
                    return ['ok' => true, 'login' => !empty($row['suspended_login']),
                            'outgoing' => !empty($row['suspended_outgoing']), 'reason' => ''];
                }
            }
            return ['ok' => false, 'login' => null, 'outgoing' => null, 'reason' => 'cPanel does not list this mailbox'];
        }
        $active = self::linuxDenyActive();
        if ($active !== '') { return ['ok' => false, 'login' => null, 'outgoing' => null, 'reason' => $active]; }
        $on = in_array($mailbox, self::denyList(), true);
        return ['ok' => true, 'login' => $on, 'outgoing' => $on, 'reason' => ''];
    }

    /**
     * Lock. Returns what was read back afterwards.
     * @return array{locked:bool,before:?array,reason:string}
     */
    public static function lock(string $mailbox, string $account, bool $cpanel): array
    {
        $before = self::state($mailbox, $account, $cpanel);
        if (!$before['ok']) { return ['locked' => false, 'before' => null, 'reason' => 'not locked: ' . $before['reason']]; }
        if ($cpanel) {
            foreach (['login' => 'suspend_login', 'outgoing' => 'suspend_outgoing'] as $k => $fn) {
                if ($before[$k]) { continue; }
                self::run([self::uapiBin(), '--output=json', '--user=' . $account, 'Email', $fn, 'email=' . $mailbox]);
            }
        } else {
            $l = self::denyList();
            if (!in_array($mailbox, $l, true)) {
                $l[] = $mailbox;
                if (!self::writeDeny($l)) { return ['locked' => false, 'before' => $before, 'reason' => 'not locked: the deny list could not be written']; }
            }
        }
        // Dovecot looks at a passwd-file at most once a second: a sign-in in
        // that second still passes. Wait it out, then end what got in.
        if (!$cpanel && self::$settle > 0) { sleep(self::$settle); }
        self::run(['doveadm', 'kick', $mailbox]);
        if (!$cpanel) { self::endSmtpSessions($mailbox); }
        $after = self::state($mailbox, $account, $cpanel);
        $ok = $after['ok'] && $after['login'] && $after['outgoing'];
        return ['locked' => $ok, 'before' => ['login' => $before['login'], 'outgoing' => $before['outgoing']],
                'reason' => $ok ? 'locked (read back: sign-in and sending suspended)'
                                : 'not locked: read back ' . ($after['ok'] ? sprintf('sign-in %s, sending %s',
                                    $after['login'] ? 'suspended' : 'allowed', $after['outgoing'] ? 'suspended' : 'allowed') : $after['reason'])];
    }

    /**
     * Unlock: undo what lock() changed, and only that.
     * @param array|null $before the state lock() recorded; null = undo both
     * @return array{unlocked:bool,reason:string}
     */
    public static function unlock(string $mailbox, string $account, bool $cpanel, ?array $before): array
    {
        $now = self::state($mailbox, $account, $cpanel);
        if (!$now['ok']) { return ['unlocked' => false, 'reason' => 'not unlocked: ' . $now['reason']]; }
        $keepLogin = !empty($before['login']);
        $keepOut = !empty($before['outgoing']);
        if ($cpanel) {
            if ($now['login'] && !$keepLogin) {
                self::run([self::uapiBin(), '--output=json', '--user=' . $account, 'Email', 'unsuspend_login', 'email=' . $mailbox]);
            }
            if ($now['outgoing'] && !$keepOut) {
                self::run([self::uapiBin(), '--output=json', '--user=' . $account, 'Email', 'unsuspend_outgoing', 'email=' . $mailbox]);
            }
        } else {
            $l = array_values(array_filter(self::denyList(), function ($x) use ($mailbox) { return $x !== $mailbox; }));
            if (!self::writeDeny($l)) { return ['unlocked' => false, 'reason' => 'not unlocked: the deny list could not be written']; }
            if (self::$settle > 0) { sleep(self::$settle); }
        }
        $after = self::state($mailbox, $account, $cpanel);
        $ok = $after['ok'] && $after['login'] === $keepLogin && $after['outgoing'] === $keepOut;
        return ['unlocked' => $ok, 'reason' => $ok ? 'unlocked (read back: as before the lock)'
                : 'not unlocked: read back ' . ($after['ok'] ? sprintf('sign-in %s, sending %s',
                    $after['login'] ? 'suspended' : 'allowed', $after['outgoing'] ? 'suspended' : 'allowed') : $after['reason'])];
    }

    public static function validName(string $m): bool
    {
        return (bool) preg_match('/^[a-z0-9._+-]{1,64}@[a-z0-9.-]+\.[a-z0-9-]+$/', $m);
    }

    /** @return string[] */
    public static function denyList(): array
    {
        $out = [];
        foreach ((array) @file(MailboxInventory::$root . self::DENY_FILE, FILE_IGNORE_NEW_LINES) as $l) {
            $l = trim((string) $l);
            if ($l !== '' && $l[0] !== '#' && self::validName($l)) { $out[] = $l; }
        }
        return $out;
    }

    private static function writeDeny(array $list): bool
    {
        $f = MailboxInventory::$root . self::DENY_FILE;
        if (!is_dir(dirname($f)) && !@mkdir(dirname($f), 0755, true)) { return false; }
        $tmp = $f . '.tmp' . getmypid();
        $body = "# ServerScrub: mailboxes locked by an operator. One per line. Do not edit by hand.\n"
              . implode("\n", array_unique($list)) . ($list ? "\n" : '');
        if (@file_put_contents($tmp, $body) === false) { return false; }
        @chmod($tmp, 0644);
        return @rename($tmp, $f);
    }

    /**
     * '' when Dovecot is set up to read the deny list, else why not. Without
     * it a name in the list changes nothing, so lock() refuses rather than
     * report a lock that does not hold.
     */
    public static function linuxDenyActive(): string
    {
        $r = self::run(['doveconf', '-n']);
        if ($r['rc'] !== 0) { return 'not available: doveconf could not be run'; }
        if (strpos($r['out'], self::DENY_FILE) === false || !preg_match('/deny\s*=\s*yes/', $r['out'])) {
            return 'not available: the Dovecot deny list is not set up (backend/install/dovecot-mailbox-lock.conf)';
        }
        // Passdbs are asked in order; a deny list after the real one is never reached.
        $blocks = preg_split('/^\s*passdb\b/m', $r['out']);
        if (count($blocks) < 2 || strpos($blocks[1], self::DENY_FILE) === false) {
            return 'not available: the Dovecot deny list is not the first passdb, so a correct password would still sign in';
        }
        $p = self::run(['postconf', '-h', 'smtpd_sasl_type']);
        if ($p['rc'] === 0 && trim($p['out']) !== '' && trim($p['out']) !== 'dovecot') {
            return 'not available: Postfix signs in through ' . trim($p['out']) . ', not Dovecot, so SMTP would stay open';
        }
        return '';
    }

    /**
     * Postfix keeps an authenticated session open, and a deny list only stops
     * the next sign-in: an attacker mid-session would go on sending. (Exim on
     * cPanel checks the suspension per message, so there it stops at once.)
     * The smtpd processes that signed this mailbox in are found in the tail
     * of the mail log and ended. One may since serve another client, which
     * then reconnects; that is the price of not leaving the sender connected.
     *
     * @return int processes ended
     */
    public static function endSmtpSessions(string $mailbox): int
    {
        $pids = [];
        foreach (MailboxSignins::logs(false) as $l) {
            if ($l['kind'] !== 'syslog') { continue; }
            $h = @fopen(MailboxInventory::$root . $l['path'], 'rb');
            if (!$h) { continue; }
            $size = (int) (fstat($h)['size'] ?? 0);
            fseek($h, max(0, $size - 2097152));     // the last 2 MB: open sessions are recent
            while (($line = fgets($h, 16384)) !== false) {
                if (strpos($line, 'sasl_username=' . $mailbox) !== false
                    && preg_match('/postfix\/[\w\/-]*smtpd\[(\d+)\]: \w+: client=.*sasl_username=([^,\s]+)/', $line, $m)
                    && strtolower($m[2]) === $mailbox) {
                    $pids[(int) $m[1]] = true;
                }
            }
            fclose($h);
        }
        $n = 0;
        foreach (array_keys($pids) as $pid) {
            if ($pid < 2) { continue; }
            $comm = trim((string) @file_get_contents(MailboxInventory::$root . "/proc/$pid/comm"));
            if ($comm !== 'smtpd') { continue; }            // gone, or the number is something else now
            if (self::run(['kill', '-TERM', (string) $pid])['rc'] === 0) { $n++; }
        }
        return $n;
    }
}
