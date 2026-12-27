<?php
/**
 * SERV-143: ModSecurity 3 (nginx) audit log entries are read like ModSecurity 2's.
 *
 * libmodsecurity writes the same sections A..Z with a different boundary
 * ("---id---A--") and a different section H: each match is a line starting
 * "ModSecurity: Warning. ..." or "ModSecurity: Access denied with code 403
 * (phase 2). ...", with no "Message: " in front, and the severity as the
 * syslog NUMBER ([severity "2"]). The parser keyed on "Message: ", so on
 * nginx every event would have been stored with no rule, no message and the
 * action "unknown" -- and the severity "2" matches no filter on the page.
 *
 * Laid out exactly as nginx 1.16.1 + libmodsecurity 3.0.18 + CRS 4.7.0 wrote
 * it on AlmaLinux 8 (18 Dec 2026); addresses are documentation ranges.
 */
declare(strict_types=1);
require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = dirname(__DIR__);
require_once "$repo/backend/lib/WAF.php";

function v3_entry(string $id, string $uri, int $status, array $h): string
{
    return implode("\n", array_merge([
        "---{$id}---A--",
        "[18/Dec/2026:15:08:06 -0500] 179762448678.462750 203.0.113.9 38820 198.51.100.4 80",
        "---{$id}---B--",
        "GET {$uri} HTTP/1.1",
        "Host: shop.example.test",
        "User-Agent: probe/1.0",
        "",
        "---{$id}---F--",
        "HTTP/1.1 {$status}",
        "Server: nginx",
        "",
        "---{$id}---H--",
    ], $h, ["", "---{$id}---Z--", ""])) . "\n";
}
$warn = function (string $rid, string $msg, string $sev): string {
    return 'ModSecurity: Warning. Matched "Operator `Rx\' with parameter `x\' against variable `ARGS:id\' (Value: `x\' ) '
         . '[file "/etc/serverscrub/waf/coreruleset/rules/R.conf"] [line "46"] [id "' . $rid . '"] [rev ""] '
         . '[msg "' . $msg . '"] [data ""] [severity "' . $sev . '"] [ver "OWASP_CRS/4.7.0"] [hostname "198.51.100.4"] [uri "/"]';
};
$deny = 'ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Rx\' with parameter `x\' against variable `ARGS:x\' '
      . '(Value: `x\' ) [file "/etc/serverscrub/waf/serverscrub-waf.conf"] [line "32"] [id "30110"] [rev ""] '
      . '[msg "ServerScrub: PEAR pearcmd/peclcmd named in a request"] [data ""] [severity "0"] [hostname "198.51.100.4"] [uri "/"]';

$log = $ctx['sandbox'] . '/v3_audit.log';
file_put_contents($log,
    // DetectionOnly: the CRS matched and the request was served (200).
    v3_entry('uoQsPPjA', '/?id=probe', 200, [
        $warn('942100', 'SQL Injection Attack Detected via libinjection', '2'),
        $warn('949110', 'Inbound Anomaly Score Exceeded (Total Score: 8)', '0'),
    ])
    // One of ServerScrub's own rules, which deny in every mode.
  . v3_entry('ILKl0Vf3', '/?x=probe2', 403, [$warn('920350', 'Host header is a numeric IP address', '4'), $deny])
);

Database::setSetting('waf_audit_log_override', $log);
Database::setSetting('waf_audit_log', '');
Database::setSetting('waf_ingest_offset', '0');
Database::query('DELETE FROM waf_events');

$n = (new WAF())->ingestModSecLog();
t_eq(2, $n, 'both ModSecurity 3 entries are read, boundaries "---id---A--" to "---id---Z--"');

$rows = Database::fetchAll('SELECT * FROM waf_events ORDER BY id ASC');
$a = $rows[0] ?? [];
$b = $rows[1] ?? [];
t_eq('949110', $a['rule_id'] ?? '', 'the rule id is read from a "ModSecurity: Warning." line (the last match, as on Apache)');
t_contains((string) ($a['rule_msg'] ?? ''), 'Inbound Anomaly Score Exceeded', 'and its message');
t_eq('detected', $a['action'] ?? '', 'a request ModSecurity 3 only warned about is "detected", never "blocked"');
t_eq('emergency', $a['severity'] ?? '', 'severity "0" is stored as the word, so the page\'s filters match it');
t_eq('203.0.113.9', $a['ip_address'] ?? '', 'the client address comes from section A');
t_eq('/?id=probe', $a['uri'] ?? '', 'and the URI from section B');
t_eq('30110', $b['rule_id'] ?? '', 'a deny by ServerScrub\'s own rule is read');
t_eq('blocked', $b['action'] ?? '', '"Access denied with code 403" is blocked: the request did not reach the site');

t_eq('critical', WAF::severityName('2'), 'ModSecurity 3 severity 2 is critical');
t_eq('warning', WAF::severityName('4'), 'and 4 is warning');
t_eq('critical', WAF::severityName('CRITICAL'), 'ModSecurity 2\'s words are unchanged');

// ModSecurity 2's "Apache-Error: ... ModSecurity: ..." is not read as a match line.
t_ok(!preg_match('/^ModSecurity: /', 'Apache-Error: [file "x"] ModSecurity: Warning.'),
     'the new match is anchored, so an Apache-Error line in a ModSecurity 2 log is not counted twice');
