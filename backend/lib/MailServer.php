<?php
/**
 * Which mail server this machine runs (SERV-139).
 *
 * The mail pages were written for cPanel's Exim and asked no question first,
 * so a server running Postfix got "exim not found" from every action and a
 * spam monitor that read nothing and said nothing -- which reads as a quiet
 * server. Now each mail feature asks here first. An MTA this product cannot
 * read is said by name ("not available: <MTA>"), never shown as no problems.
 *
 * The one that delivers is the one /usr/sbin/sendmail resolves to
 * (alternatives on RHEL, the package on Debian); an installed but unused
 * second MTA does not count. cPanel always means its own Exim.
 */
class MailServer
{
    /** Test seam: fn(): array as detect() returns. */
    public static $probe = null;

    /** @return array{mta:string,flavour:string,label:string} mta: exim | postfix | none | other */
    public static function detect(): array
    {
        static $cache = null;
        if (self::$probe) return (self::$probe)();
        if ($cache !== null) return $cache;
        $x = function (string $p): bool { return @is_executable($p); };
        if (@is_dir('/usr/local/cpanel') && ($x('/usr/sbin/exim') || $x('/usr/bin/exim'))) {
            return $cache = ['mta' => 'exim', 'flavour' => 'cpanel', 'label' => 'Exim (cPanel)'];
        }
        $sm = (string) @realpath('/usr/sbin/sendmail');
        $hasPostfix = $x('/usr/sbin/postqueue') || $x('/usr/bin/postqueue');
        $hasExim = $x('/usr/sbin/exim') || $x('/usr/sbin/exim4') || $x('/usr/bin/exim');
        if (stripos($sm, 'postfix') !== false && $hasPostfix) return $cache = ['mta' => 'postfix', 'flavour' => '', 'label' => 'Postfix'];
        if (stripos($sm, 'exim') !== false && $hasExim) {
            return $cache = ['mta' => 'exim', 'flavour' => $x('/usr/sbin/exim4') ? 'exim4' : 'distro', 'label' => 'Exim'];
        }
        if ($sm !== '' && @is_file($sm)) {
            // Something else answers sendmail: sendmail itself, OpenSMTPD, msmtp, ssmtp.
            if ($hasPostfix && !$hasExim) return $cache = ['mta' => 'postfix', 'flavour' => '', 'label' => 'Postfix'];
            if ($hasExim && !$hasPostfix) return $cache = ['mta' => 'exim', 'flavour' => 'distro', 'label' => 'Exim'];
            return $cache = ['mta' => 'other', 'flavour' => '', 'label' => basename($sm)];
        }
        if ($hasPostfix) return $cache = ['mta' => 'postfix', 'flavour' => '', 'label' => 'Postfix'];
        if ($hasExim) return $cache = ['mta' => 'exim', 'flavour' => 'distro', 'label' => 'Exim'];
        return $cache = ['mta' => 'none', 'flavour' => '', 'label' => 'no mail server'];
    }

    public static function isPostfix(): bool { return self::detect()['mta'] === 'postfix'; }

    /** '' when supported; otherwise the sentence the panel shows. */
    public static function unsupported(): string
    {
        // No MTA at all keeps the Exim path's own messages ("exim not found",
        // "no readable exim log"), which already say nothing was read.
        $d = self::detect();
        if ($d['mta'] !== 'other') return '';
        return 'not available: ' . $d['label'];
    }
}
