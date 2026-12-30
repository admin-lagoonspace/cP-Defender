<?php
/**
 * WAFAppExceptions — the narrow OWASP CRS exceptions ServerScrub ships for
 * genuine requests that Blocking mode refused (SERV-223, 249, 252, 263).
 *
 * Prod, 29 Dec 2026, the first day in Blocking: the CRS anomaly verdict
 * refused a cache plugin's PURGE from the server itself every 15 minutes
 * (911100), ServerScrub's own licence check (930120) and a real Contact Form 7
 * message (941160 + 932380). Each was fixed by hand in modsec2.user.conf
 * (9913010-9913012); these rules are the product's version, so every server
 * gets them and an install does not need hand rules at all.
 *
 * Each rule is one (method, exact path, contributing rule ids, and where it
 * can be, the one field) tuple. Never 949110 or 980170: those are the verdict,
 * and removing them lets anything through on that path. Everything else in
 * CRS, and every ServerScrub rule (301xx), still runs on these requests, which
 * docker/waf-genuine-requests.sh proves with SQL injection, PHP code and
 * <script> sent to the same paths.
 *
 * Phase 1, as 30148-30153 (#84): a removal made in phase 1 precedes every
 * phase-2 rule whichever order the CRS and this file are loaded in. 911100 is
 * itself a phase-1 rule; it is removed in time where ServerScrub loads the CRS
 * (its own config does, after these rules), which is how it ships.
 *
 * Ids 30180-30189. Requires nothing: the server's own addresses are passed in.
 */
class WAFAppExceptions
{
    /** Hand rules on prod that these supersede: id => what it did. */
    const HAND_RULES = [
        '9913010' => 'PURGE from the server itself (now 30180/30181)',
        '9913011' => 'the licence check POST (now 30182)',
        '9913012' => 'Contact Form 7 feedback POST (now 30183)',
    ];

    /** SERV-272: the rules that scored genuine Livewire updates on prod. */
    const LIVEWIRE_RULES = ['941100', '941160', '932370', '932380'];

    /** Where a cPanel server keeps the operator's own ModSecurity rules. */
    const USER_CONF = '/etc/apache2/conf.d/modsec/modsec2.user.conf';

    /** At most this many of the server's addresses go into the PURGE rule. */
    const MAX_ADDRESSES = 64;

    /** Tests only: stands in for USER_CONF. */
    public static $userConf = null;

    /**
     * The rules, for WAFInstaller::writeConfig(), inside its own-rules block.
     *
     * @param string[] $own the server's own addresses (WAFScanBlock::serverAddresses())
     */
    public static function render(array $own): string
    {
        $ips = ['127.0.0.1', '::1'];
        foreach ($own as $ip) {
            $ip = trim((string) $ip);
            if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) { continue; }
            if (!in_array($ip, $ips, true)) { $ips[] = $ip; }
            if (count($ips) >= self::MAX_ADDRESSES) { break; }
        }
        $local = implode(',', $ips);
        $p1 = 'phase:1,pass,nolog,t:none,chain';
        // SERV-272: the four rules, for the whole Livewire request (see 30187).
        $lw = implode(',', array_map(function (string $id): string {
            return 'ctl:ruleRemoveById=' . $id;
        }, self::LIVEWIRE_RULES));
        return <<<CONF
    # ServerScrub's shipped exceptions (30180-30189, WAFAppExceptions). Each
    # names the method, the exact path and the OWASP rules that refused the
    # genuine request; every other rule still runs on it.
    #
    # SERV-249: cache plugins (EPC, Nginx Helper, WP Rocket) send PURGE to
    # their own site from the server itself; 911100 (method not allowed)
    # refused it. Only from this server's own addresses, found when the config
    # is written (install, update, mode change): {$local}.
    # Behind cPanel's nginx every visitor arrives from the server's own address,
    # so the connection alone proves nothing: 30180 takes a request with no
    # X-Forwarded-For; 30181 one whose last X-Forwarded-For entry -- the one
    # nginx appends, the rest is the client's own text -- is also local.
    SecRule REQUEST_METHOD "@streq PURGE" \\
        "id:30180,{$p1}"
        SecRule REMOTE_ADDR "@ipMatch {$local}" "chain"
        SecRule &REQUEST_HEADERS:X-Forwarded-For "@eq 0" "ctl:ruleRemoveById=911100"
    SecRule REQUEST_METHOD "@streq PURGE" \\
        "id:30181,{$p1}"
        SecRule REMOTE_ADDR "@ipMatch {$local}" "chain"
        SecRule &REQUEST_HEADERS:X-Forwarded-For "@eq 1" "chain"
        SecRule REQUEST_HEADERS:X-Forwarded-For "@rx ([0-9A-Fa-f:.]+)\s*$" "capture,chain"
        SecRule TX:1 "@ipMatch {$local}" "ctl:ruleRemoveById=911100"
    # SERV-252: ServerScrub's licence check, a POST to the licence server's
    # WHMCS. 930120 (OS file access) refused it. That path, that method only.
    SecRule REQUEST_METHOD "@streq POST" \\
        "id:30182,{$p1}"
        SecRule REQUEST_FILENAME "@streq /modules/servers/licensing/verify.php" "ctl:ruleRemoveById=930120"
    # SERV-263: Contact Form 7's submit endpoint. A visitor's message with a
    # link and punctuation scored 941160 + 932380. Only those two, only there.
    SecRule REQUEST_METHOD "@streq POST" \\
        "id:30183,{$p1}"
        SecRule REQUEST_FILENAME "@rx ^/(?:[A-Za-z0-9_.-]+/)*wp-json/contact-form-7/v1/contact-forms/[0-9]+/feedback$" "ctl:ruleRemoveById=941160,ctl:ruleRemoveById=932380"
    # SERV-223: Elementor's editor saves its global classes as a PUT to its
    # REST route (?context=preview|frontend). CRS refused the method (911100)
    # and the "\$\$type" key every Elementor prop carries (942290, the MongoDB
    # operator check; WordPress runs on MySQL). The whole of 942290 on this one
    # route: ModSecurity 2.9.6 does not honour a regex key in the removal
    # (measured), and the whole ARGS_NAMES collection would be wider than one
    # rule. The SQL, XSS and PHP rules still read every key and value.
    SecRule REQUEST_METHOD "@streq PUT" \\
        "id:30184,{$p1}"
        SecRule REQUEST_FILENAME "@rx ^/(?:[A-Za-z0-9_.-]+/)*wp-json/elementor/v1/global-classes$" "ctl:ruleRemoveById=911100,ctl:ruleRemoveById=942290"
    # SERV-223: WHMCS support tickets. A customer pasting a file path into a
    # new ticket or a reply scored 930120. That one field on those two client
    # area pages; WHMCS's own names.
    SecRule REQUEST_METHOD "@streq POST" \\
        "id:30185,{$p1}"
        SecRule REQUEST_FILENAME "@rx ^/(?:[A-Za-z0-9_.-]+/)*submitticket\.php$" "ctl:ruleRemoveTargetById=930120;ARGS:message"
    SecRule REQUEST_METHOD "@streq POST" \\
        "id:30186,{$p1}"
        SecRule REQUEST_FILENAME "@rx ^/(?:[A-Za-z0-9_.-]+/)*viewticket\.php$" "ctl:ruleRemoveTargetById=930120;ARGS:replymessage"
    # SERV-272: Laravel Livewire (Filament admin panels). A component update
    # is a JSON POST carrying the form's state, rich-text HTML included; on a
    # billing app creating an invoice scored 941100 + 941160 (HTML) and
    # 932370 + 932380 (ordinary words read as Windows commands), 11 refusals
    # in 11 minutes. Livewire 2 posts to /livewire/message/<component>,
    # Livewire 3 to /livewire/update, both with X-Livewire and a JSON body.
    # Those four rules stand aside for that request only, and only when it has
    # no query string (Livewire's never does), so nothing in the URL is
    # excused. The whole rule, not Livewire's fields: ModSecurity 2.9.6 does
    # not honour a regex field in the removal (measured: the rule still fired
    # on serverMemo.data.data.notes), and the fields carrying the HTML are
    # named by the app (serverMemo.data.<field>). Every other rule -- SQL,
    # PHP, script tags, event handlers, Unix commands -- still reads every
    # field. A Windows command in a Livewire field is no longer scored here.
    SecRule REQUEST_METHOD "@streq POST" \\
        "id:30187,{$p1}"
        SecRule &REQUEST_HEADERS:X-Livewire "@eq 1" "chain"
        SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "chain"
        SecRule &ARGS_GET "@eq 0" "chain"
        SecRule REQUEST_FILENAME "@rx ^/(?:[A-Za-z0-9_.-]+/)*livewire/(?:message/[A-Za-z0-9_.:-]+|update)$" "{$lw}"

CONF;
    }

    /**
     * Hand copies of these rules in the operator's modsec2.user.conf.
     *
     * Read only, and only that one file, bounded to 4 MB: the file is the
     * operator's, so it is reported as superseded and never edited -- removing
     * it needs their yes. A file we cannot read is said so, not passed as clean.
     *
     * @return array{readable:bool, path:string, found:array<string,string>}
     */
    public static function handCopies(): array
    {
        $path = self::$userConf ?? self::USER_CONF;
        if (!is_file($path)) { return ['readable' => true, 'path' => $path, 'found' => []]; }
        $body = is_readable($path) ? @file_get_contents($path, false, null, 0, 4194304) : false;
        if ($body === false) { return ['readable' => false, 'path' => $path, 'found' => []]; }
        $found = [];
        foreach (self::HAND_RULES as $id => $what) {
            // A commented-out copy is not in force.
            if (preg_match('/^[^#\n]*\bid\s*:\s*' . $id . '\b/m', $body)) { $found[$id] = $what; }
        }
        // SERV-272: no prod id was fixed for Livewire, so a live rule naming
        // its path is the hand copy.
        if (preg_match('#^[^\#\n]*livewire/#mi', $body)) { $found['livewire'] = 'Livewire component updates (now 30187)'; }
        return ['readable' => true, 'path' => $path, 'found' => $found];
    }

    /** One line per superseded hand rule, for install output and the panel; [] when none. */
    public static function handCopyNotes(): array
    {
        $h = self::handCopies();
        if (!$h['readable']) {
            return ['Could not read ' . $h['path'] . ', so ServerScrub cannot tell whether hand-written '
                  . 'copies of its WAF exceptions are still in it.'];
        }
        $out = [];
        foreach ($h['found'] as $id => $what) {
            $out[] = ($id === 'livewire' ? 'A Livewire rule' : 'Rule ' . $id) . ' in ' . $h['path'] . ' is superseded by ServerScrub\'s shipped exception for '
                   . $what . '. It does no harm, but it is no longer needed; remove it when convenient, then run apachectl -t.';
        }
        return $out;
    }
}
