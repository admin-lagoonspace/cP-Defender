<?php
/**
 * A block made while CSF is in TESTING mode is not reported as plainly blocked.
 *
 * On a cPanel server with no CSF, install.sh adds cpanel-csf and forces
 * TESTING = "1" on purpose, so the operator reviews CSF before it goes live.
 * FirewallEngine::detect() then picks 'csf' and every block becomes
 * `csf -d <ip> "ServerScrub"`. In TESTING mode that exits 0: the csf.deny line
 * is written, Firewall::blockIP() records the block, BruteForce sets
 * blocked=1, and CSF's TESTING cron flushes the rule within about five
 * minutes. lfd does not run at all.
 *
 * Before this ServerScrub's own nftables/iptables engine would have enforced
 * those blocks. After the install they were silently undone, while the
 * offender table said "Blocked", the dashboard counted them, and the one
 * banner that knew about TESTING (bfBlockAlert) only appeared when a block
 * was REFUSED -- which in TESTING mode never happens. Same class of fault as
 * the WAF writing action = 'block' on 148,551 events in DetectionOnly.
 *
 * The decision is option (a) in docs/specs/2026-11-27-csf-testing-mode-not-
 * enforcing.md: keep installing CSF in TESTING mode, and stop claiming the
 * protection. Pinned here:
 *
 *   1. ExternalDefence::enforcement() maps CSF's state to live / testing /
 *      unknown / not_csf, and only live and not_csf go unqualified. An
 *      unreadable csf.conf is "could not be read", never "enforced".
 *   2. Every backend surface that reports a block carries the qualifier:
 *      Firewall::blockIP, getBlockedIPs, getStats; BruteForce::offenders and
 *      stats; HttpFlood::offenders and enforce; BotShield::getBlockedBots and
 *      getStats; the overview route; the security event written per block.
 *   3. The qualifier is read at render time, so switching TESTING off clears
 *      it on the next request with no restart.
 *   4. csf.conf is read once per request, not per row.
 *   5. The panel shows it: a landing-page banner with the exact fix, the
 *      Brute Force banner even when nothing was refused, and a note on every
 *      count and row.
 *   6. install.sh still forces TESTING = "1" (R4: behaviour unchanged).
 *
 * What this cannot show: that CSF really flushes in TESTING mode. That rests on
 * CSF's documentation; docker/csf-stub.sh never touches iptables.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

// ── 1. The decision ─────────────────────────────────────────────────────────

$none = ExternalDefence::enforcementFor(['installed' => false]);
t_eq('not_csf', $none['state'], 'without CSF the TESTING qualifier does not apply');
t_ok(!$none['qualified'] && $none['label'] === '',
     'and nothing is appended to a block, so non-CSF servers read as before');

$live = ExternalDefence::enforcementFor(['installed' => true, 'conf_readable' => true, 'testing' => false]);
t_eq('live', $live['state'], 'CSF with TESTING = "0" is live');
t_ok(!$live['qualified'], 'and its blocks are shown plainly, as they hold');

$test = ExternalDefence::enforcementFor(['installed' => true, 'conf_readable' => true, 'testing' => true]);
t_eq('testing', $test['state'], 'CSF with TESTING = "1" is testing');
t_ok($test['qualified'], 'and every block it reports must be qualified');
t_contains($test['label'], 'not enforced', 'the qualifier says the block is not enforced');
t_contains($test['label'], 'TESTING', 'and names TESTING mode as the reason');
t_contains($test['message'], 'ServerScrub or lfd',
     'the full message says neither our blocks nor lfd\'s hold, since lfd does not run');
t_contains($test['fix'], 'TESTING = "0"', 'the fix names the exact setting');
t_contains($test['fix'], '/etc/csf/csf.conf', 'and the file it lives in');
t_contains($test['fix'], 'csf -r', 'and the restart that applies it');

$unk = ExternalDefence::enforcementFor(['installed' => true, 'conf_readable' => false, 'testing' => false]);
t_eq('unknown', $unk['state'],
     'an unreadable csf.conf is unknown -- testing=false from a failed read is not "live"');
t_ok($unk['qualified'], 'so its blocks are qualified too, never shown as enforced');
t_contains($unk['label'], 'could not be read', 'and the qualifier says the state could not be read');

// ── 2. Every surface, with CSF in TESTING mode ──────────────────────────────

// CSF's state is primed into the per-request cache rather than written to
// /etc/csf, which the test machine does not have. The backend is pinned to
// csf and the runner makes `csf -d` succeed, exactly as it does in TESTING.
$cache = new ReflectionProperty('ExternalDefence', 'csfCache');
$bp    = new ReflectionProperty('FirewallEngine', 'backend');
if (PHP_VERSION_ID < 80100) { $cache->setAccessible(true); $bp->setAccessible(true); }
$prime = function (array $state) use ($cache) {
    ExternalDefence::resetCache();
    $cache->setValue(null, array_merge(['installed' => true, 'path' => '/usr/sbin/csf',
        'testing' => false, 'deny_count' => 0, 'allow_count' => 0,
        'conf_readable' => true], $state));
};
$bp->setValue(null, 'csf');
$calls = [];
FirewallEngine::setRunner(function ($cmd) use (&$calls) {
    $calls[] = $cmd;
    return ['out' => '', 'code' => 0];
});

$prime(['testing' => true]);

$fw  = new Firewall();
$res = $fw->blockIP('203.0.113.50', 'test: manual block', false, 3600);
t_ok(!empty($res['success']),
     'CSF accepts the block in TESTING mode, so blockIP still succeeds (the rule was written)');
t_ok((bool) array_filter($calls, fn($c) => strpos($c, ' -d ') !== false),
     'and it really went through csf -d, which is the path that gets flushed');
t_eq('testing', $res['enforcement']['state'] ?? null,
     'but the result carries the qualifier, so the toast cannot say plainly "blocked"');

$ev = Database::fetchOne(
    "SELECT description FROM security_events WHERE type='block_ip' ORDER BY id DESC LIMIT 1");
t_contains((string) ($ev['description'] ?? ''), 'not enforced',
     'the security event written for the block records that it was not enforced');

$rows = $fw->getBlockedIPs(100, 0);
$row  = null;
foreach ($rows as $r) { if ($r['ip_address'] === '203.0.113.50') { $row = $r; } }
t_ok($row !== null, 'the block is in the firewall list');
t_eq('testing', $row['enforcement']['state'] ?? null,
     'and the firewall list row carries the TESTING qualifier');

$st = $fw->getStats();
t_eq('testing', $st['enforcement']['state'] ?? null,
     'the firewall counts (and the dashboard, which reuses them) carry it too');
t_ok($st['blocked_ips'] >= 1, 'the count itself is unchanged; it is qualified, not hidden');

// Brute force: one blocked offender, one under the threshold.
BruteForce::ensureSchema();
Database::query('DELETE FROM brute_force_offenders');
$now = time();
foreach ([['198.51.100.7', 1], ['198.51.100.8', 0]] as [$ip, $blocked]) {
    Database::query(
        'INSERT INTO brute_force_offenders
            (ip_address, service, attempts, usernames, first_seen, last_seen, blocked, blocked_at, blocked_until, offences)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
        [$ip, 'sshd', 40, 'root', $now - 60, $now, $blocked,
         $blocked ? $now : null, $blocked ? $now + 3600 : null, $blocked]);
}
$off = [];
foreach (BruteForce::offenders(100) as $r) { $off[$r['ip_address']] = $r; }
t_eq('blocked', $off['198.51.100.7']['state'] ?? null, 'the blocked offender is still in the blocked state');
t_eq('testing', $off['198.51.100.7']['enforcement']['state'] ?? null,
     'but its row carries the qualifier, so the badge cannot read plain "Blocked"');
t_ok(array_key_exists('enforcement', $off['198.51.100.8'] ?? []) && $off['198.51.100.8']['enforcement'] === null,
     'an address that is only being watched gets no qualifier -- nothing is claimed for it');
t_eq('testing', BruteForce::stats()['enforcement']['state'] ?? null,
     'the Brute Force "Blocked" count carries it');

// HTTP flood.
HttpFlood::ensureSchema();
Database::query('DELETE FROM http_flood_offenders');
$hfCols = array_column(Database::fetchAll('PRAGMA table_info(http_flood_offenders)'), 'name');
$hfRow  = ['ip_address' => '192.0.2.9', 'blocked' => 1, 'last_seen' => $now];
foreach ($hfCols as $c) {
    if (!array_key_exists($c, $hfRow) && $c !== 'id') { $hfRow[$c] = in_array($c, ['kind', 'reason'], true) ? 'x' : 0; }
}
Database::insert('http_flood_offenders', $hfRow);
$hf = HttpFlood::offenders(10);
t_eq('testing', $hf[0]['enforcement']['state'] ?? null,
     'an HTTP-flood offender marked blocked carries the qualifier');
$hfSrc = t_code($repo . '/backend/lib/HttpFlood.php');
t_contains(t_fn_body($hfSrc, 'enforce', 'php'), "'enforcement'",
     'and HttpFlood::enforce returns it, so "N blocked" in the toast and the cron log is qualified');

// Bot shield.
$bs = new BotShield();
Database::insert('bot_events', ['ip_address' => '192.0.2.44', 'user_agent' => 'x',
                                'threat_type' => 'scanner', 'action' => 'block']);
$bb = $bs->getBlockedBots(50, 0)['items'];
t_ok(count($bb) >= 1, 'the bot shield lists the block');
t_eq('testing', $bb[0]['enforcement']['state'] ?? null, 'and every bot shield row carries the qualifier');
t_eq('testing', $bs->getStats()['enforcement']['state'] ?? null,
     'as do the bot shield counts');

// ── 3. TESTING switched off: the qualifier goes on the next request ─────────

$prime(['testing' => false]);
$r0 = $fw->getBlockedIPs(100, 0)[0];
t_ok(array_key_exists('enforcement', $r0) && $r0['enforcement'] === null,
     'with TESTING = "0" the same block shows plainly; csf -r has applied the csf.deny line');
$b0 = BruteForce::offenders(100)[0];
t_ok(array_key_exists('enforcement', $b0) && $b0['enforcement'] === null,
     'and so does the brute force row -- nothing was stored at block time to go stale');
t_eq('live', $fw->getStats()['enforcement']['state'], 'and the counts read as live');

// ── Unreadable csf.conf (A3) ────────────────────────────────────────────────

$prime(['conf_readable' => false, 'testing' => false]);
$u = $fw->getBlockedIPs(100, 0)[0]['enforcement'] ?? null;
t_eq('unknown', $u['state'] ?? null,
     'with csf.conf unreadable the row says the state is unknown rather than showing it enforced');
t_contains((string) ($u['label'] ?? ''), 'could not be read', 'in those words');

FirewallEngine::setRunner(null);
$bp->setValue(null, null);
ExternalDefence::resetCache();

// ── 4. One read of csf.conf per request ─────────────────────────────────────

$ed = t_code($repo . '/backend/lib/ExternalDefence.php');
$enfBody = t_fn_body($ed, 'enforcement', 'php');
t_contains($enfBody, 'self::csf()',
     'enforcement() goes through csf(), which is cached for the request');
t_ok(strpos($enfBody, 'head(') === false && strpos($enfBody, 'detect(') === false,
     'and reads no file and probes no service itself (getStats promises not to spawn a process)');

// In every list, the state is read BEFORE the loop over rows, never inside it.
$lists = [
    ['backend/lib/Firewall.php',   'getBlockedIPs'],
    ['backend/lib/BruteForce.php', 'offenders'],
    ['backend/lib/HttpFlood.php',  'offenders'],
    ['backend/lib/BotShield.php',  'getBlockedBots'],
];
foreach ($lists as [$file, $fn]) {
    $body = t_fn_body(t_code($repo . '/' . $file), $fn, 'php');
    $at   = strpos($body, 'ExternalDefence::enforcement()');
    $loop = strpos($body, 'foreach');
    t_ok($at !== false && $loop !== false && $at < $loop
         && substr_count($body, 'ExternalDefence::enforcement()') === 1,
         "$fn reads CSF's state once, before its row loop -- 200 offenders is one read, not 200");
}

// ── The overview route and the cron log ─────────────────────────────────────

$api = t_code($repo . '/backend/api/index.php');
$ov  = t_fn_body($api, 'routeOverview', 'php');
t_contains($ov, 'ExternalDefence::enforcement()', 'the overview reads the qualifier');
t_ok(substr_count($ov, "'qualifier' => \$blkQual") === 2,
     'and attaches it to both the "Connections blocked" card and the "Addresses blocked" summary');

$sched = t_code($repo . '/backend/cron/scheduler.php');
t_ok(preg_match('/^require_once .*ExternalDefence\.php/m', $sched) === 1,
     'the scheduler requires ExternalDefence at the top of the file, where cron needs it');
t_ok(substr_count($sched, 'ExternalDefence::qualify(') >= 3,
     'and qualifies its brute-force, network and http-flood "blocked" log lines');

// ── 5. The panel ────────────────────────────────────────────────────────────

$js   = t_js($repo . '/frontend/js/app.js');
$html = (string) file_get_contents($repo . '/frontend/index.html');

$dashStart = strpos($html, 'id="page-dashboard"');
$dashEnd   = strpos($html, 'id="page-scanner"');
$bannerAt  = strpos($html, 'id="csf-testing-banner"');
t_ok($bannerAt !== false && $bannerAt > $dashStart && $bannerAt < $dashEnd,
     'the TESTING notice is on the landing page, not only on Brute Force (R2)');

$banner = t_fn_body($js, 'renderCsfTestingBanner');
t_contains($banner, 'TESTING = "0"', 'the landing notice gives the exact setting');
t_contains($banner, '/etc/csf/csf.conf', 'and the file');
t_contains($banner, 'csf -r', 'and the command that applies it');
t_contains($banner, "'unknown'", 'and also appears when the state could not be read');
t_contains($banner, "classList.add('hidden')", 'and goes away when TESTING is off');
t_contains(t_fn_body($js, 'refreshDashboard'), 'renderCsfTestingBanner(',
     'the dashboard load actually calls it');

$alert = t_fn_body($js, 'bfBlockAlert');
t_ok(strpos($alert, 'failed.length < 1 && !csf.testing') !== false,
     'the Brute Force banner checks TESTING before its "nothing was refused" exit -- '
   . 'in TESTING mode CSF refuses nothing, which is why it never showed');

$badge = t_fn_body($js, 'bfStatusBadge');
t_contains($badge, 'enfInline(r.enforcement)', 'every Blocked badge carries the row\'s qualifier');
t_ok(substr_count($badge, 'enfBr') >= 4,
     'on Blocked, Blocked-permanent and Blocked-by-lfd alike');

foreach (['stat-fw-sub', 'dash-bf-blocked', 'fw-stat-blocked', 'fw-stat-today',
          'bf-blocked', 'bot-stat-today', 'bot-stat-total'] as $id) {
    t_ok(preg_match('/enfMark\([^;]*' . preg_quote($id, '/') . '/', $js) === 1,
         "the $id count is qualified in the panel");
}
t_contains(t_fn_body($js, 'loadFirewallStages'), 'enfInline(b.enforcement)',
     'each recently-blocked address on the Firewall page is qualified');
t_contains(t_fn_body($js, 'loadBotBlocked'), 'enfInline(b.enforcement)',
     'each bot shield row is qualified');
t_contains(t_fn_body($js, 'blockIP'), 'res.enforcement',
     'a manual block toast does not say plainly "blocked" in TESTING mode');
t_contains(t_fn_body($js, 'loadOverview'), 'c.qualifier',
     'the overview card shows the qualifier');
t_contains(t_fn_body($js, 'loadOverview'), 'r.qualifier',
     'and so does the summary row');
t_contains(t_fn_body($js, 'renderOverviewAlerts'), "enf.state === 'testing'",
     'and the alerts list does not say "Nothing needs attention" while CSF is in TESTING');

// ── 6. Install behaviour is unchanged (R4) ──────────────────────────────────

$inst = (string) file_get_contents($repo . '/install.sh');
t_contains($inst, 'sed -i \'s/^TESTING *=.*/TESTING = "1"/\' /etc/csf/csf.conf',
     'install.sh still forces TESTING = "1" on the cpanel-csf it adds (option (a): keep it)');
t_contains($inst, 'CSF is in TESTING mode: rules are NOT enforced yet and lfd is down.',
     'and still prints its warning');
$fe = t_code($repo . '/backend/lib/FirewallEngine.php');
t_ok(strpos(t_fn_body($fe, 'detect', 'php'), 'testing') === false,
     'detect() still picks csf regardless of TESTING; only the reporting changed');

// ════════════════════════════════════════════════════════════════════════════
// Shakaal's findings on 84f67d4 (docs/findings/2026-11-27-honest-claims-and-
// csf-testing.md). Each of these shipped past the assertions above.
// ════════════════════════════════════════════════════════════════════════════

// ── Finding 1: two more renderings of the same count, bare ─────────────────
//
// The overview's card and summary were qualified, but the same blocks were
// drawn twice more on the landing page with no qualifier: the donut legend
// ("Blocked IPs 251") and the period bars ("Connections blocked 251 / 0").
// The checks above named the places I had edited, so a third and fourth
// rendering of the same number passed. This one is generic: every markup
// template in loadOverview() that prints a card's or slice's label must also
// print its qualifier, whichever element it lands in.
$ovJs = t_fn_body($js, 'loadOverview');
$chunks = preg_split('/\binnerHTML\s*=/', $ovJs);
array_shift($chunks);                         // the code before the first template
$labelled = 0;
foreach ($chunks as $n => $chunk) {
    if (!preg_match('/esc\(\s*([a-z])\.label\s*\)/', $chunk, $m)) { continue; }
    $labelled++;
    t_ok(strpos($chunk, $m[1] . '.qualifier') !== false,
         'overview template #' . ($n + 1) . ' prints ' . $m[1] . '.label and also '
       . $m[1] . '.qualifier -- a count of blocks with its qualifier dropped is the '
       . 'bare "Blocked IPs 251" finding 1 reported');
}
t_ok($labelled >= 4,
     'the generic check really saw the cards, donut legend, period bars and summary '
   . "($labelled labelled templates)");
t_ok(preg_match('/label:\s*\'Blocked IPs\'[^}]*qualifier:\s*d\.cards\[2\]\.qualifier/s', $ovJs) === 1,
     'the donut\'s "Blocked IPs" slice is given the blocked card\'s qualifier');

// The Brute Force chart's "Blocked" series is the same count again.
t_ok(preg_match("/label:\s*'Blocked'\s*\+\s*\(enfLabel\(State\.bfEnf\)/", t_fn_body($js, 'loadBruteForce')) === 1,
     'the Brute Force chart\'s "Blocked" series names the qualifier too');

// ── Finding 4: "CSF ✗ not found" beside "blocks not enforced: CSF ..." ─────
//
// install.sh takes its one firewall measurement before its CSF section
// installs cpanel-csf, so the cached status said installed=false until the
// scheduler's next probe. The status line then made two claims that cannot
// both be true. The cache is now checked against the disk on every read.
$stale = Firewall::reconcileCsfStatus(
    ['installed' => false, 'running' => false, 'version' => ''], true);
t_eq(true, $stale['installed'],
     'a cache taken before cpanel-csf was installed no longer says CSF is missing '
   . 'once the binary exists');
t_eq(null, $stale['running'],
     'and lfd\'s state is unknown (null), not the stale "not running", until the '
   . 'scheduler measures it');
t_eq(true, $stale['stale'], 'and the reading is marked stale');

$gone = Firewall::reconcileCsfStatus(
    ['installed' => true, 'running' => true, 'version' => 'v15'], false);
t_eq(false, $gone['installed'], 'CSF removed since the probe reads as removed');
t_eq(null, $gone['running'], 'with nothing carried over from when it was there');

$fresh = ['installed' => true, 'running' => true, 'version' => 'v15'];
t_eq($fresh, Firewall::reconcileCsfStatus($fresh, true),
     'a cache that agrees with the disk is returned untouched, version and all');
t_eq(false, Firewall::reconcileCsfStatus(null, false)['stale'],
     'with no measurement at all it is "not measured", not "stale"');

// Wired into both readers, and still without starting a process.
$fwSrc = t_code($repo . '/backend/lib/Firewall.php');
t_contains(t_fn_body($fwSrc, 'getStats', 'php'), 'self::csfStatusNow()',
     'the Firewall page\'s stats read the reconciled status');
t_contains(t_fn_body($fwSrc, 'getCSFStatus', 'php'), 'self::csfStatusNow()',
     'and so does firewall/status');
$now = t_fn_body($fwSrc, 'csfStatusNow', 'php') . t_fn_body($fwSrc, 'reconcileCsfStatus', 'php');
t_ok(!preg_match('/\b(shBounded|exec|shell_exec|proc_open|popen)\s*\(/', $now),
     'and the reconciliation spawns nothing: pgrep and csf --version stay in the scheduler');

// Behaviourally, through getStats: in the sandbox there is no /usr/sbin/csf,
// so a cache claiming CSF is installed must be overridden by the disk.
Database::setSetting('fwcache_csf_status',
    (string) json_encode(['installed' => true, 'running' => true, 'version' => 'x']));
$gs = (new Firewall())->getStats();
t_eq(file_exists(CSF_BIN), $gs['csf_status']['installed'],
     'getStats() reports what is on disk, not what the last probe saw');
Database::setSetting('fwcache_csf_status', '');


// ── Findings 2, 3, 5, 6: wording and colour that contradicted the note ─────
$badge2 = t_fn_body($js, 'bfStatusBadge');
t_contains($badge2, "r.enforcement ? 'badge-amber' : 'badge-green'",
     '"Blocked by lfd" is green only when lfd is actually holding it; in TESTING '
   . 'lfd is not running, and a green badge over "not enforced" contradicts itself');

t_contains(t_fn_body($js, 'hfRun'), "(enfLabel(r.enforcement) ? 'warn' : 'success')",
     'the HTTP flood toast warns, like the manual-block and Brute Force toasts, '
   . 'when its blocks are not enforced');

$bfLoad = t_fn_body($js, 'loadBruteForce');
t_contains($bfLoad, "TESTING state could not be read",
     'with csf.conf unreadable the peers line does not say CSF/lfd is defending unqualified');
t_ok(preg_match("/'detecting and blocking automatically'\s*\+\s*\(q \?/", $bfLoad) === 1,
     '"detecting and blocking automatically" carries the qualifier');

$hfLoad = t_fn_body($js, 'loadHttpFlood');
t_ok(preg_match("/'— blocking enabled'\s*\+\s*\(q \?/", $hfLoad) === 1,
     'HTTP flood "blocking enabled" carries the qualifier');
t_contains(t_fn_body($js, 'hfAnalyse'), 'not enforced',
     'and its findings no longer promise "will block" in TESTING mode');
$hfSrc2 = t_code($repo . '/backend/lib/HttpFlood.php');
t_contains(t_fn_body($hfSrc2, 'status', 'php'), 'ExternalDefence::enforcement()',
     'HttpFlood::status() sends the state those two read');

t_contains(t_fn_body($js, 'renderEventsTable'), 'evEnfNote(e.description, enf, e.type)',
     'the dashboard\'s trimmed events table shows the qualifier stored in the '
   . 'description, which it has no column for');
t_contains(t_fn_body($js, 'evEnfNote'), 'not enforced|enforcement unknown',
     'matching both the TESTING and the unknown wording ExternalDefence::qualify() writes');

// ── Round 2, R2-1: the events note followed the stored text, not CSF now ────
//
// After TESTING = "0" and `csf -r` (which applies the csf.deny lines written
// during TESTING) the dashboard's events table still printed, in amber and in
// the present tense, "not enforced: CSF is in TESTING mode" under every block
// event -- because evEnfNote() echoed the qualifier baked into the
// description at block time. The CHANGELOG promised every qualifier clears on
// the next load. The note is now decided by the CURRENT state, and once CSF is
// live it becomes a neutral record of when the block was made, since the
// address genuinely was unprotected for that stretch.
$note = t_fn_body($js, 'evEnfNote');
t_ok(preg_match('/function evEnfNote\(\s*desc\s*,\s*enf\s*(?:,\s*type\s*)?\)/', $note) === 1,
     'the events note takes the current enforcement state, not only the stored text');
t_contains($note, 'enfLabel(enf)',
     'while CSF is still in TESTING (or unknown) it shows the CURRENT qualifier');
t_contains($note, 'made while CSF was in TESTING mode',
     'once CSF is live it says when the block was made, as history');
t_contains($note, 'TESTING state could not be read',
     'and the same for a block made while the state could not be read');
$amberAt = strpos($note, 'color:var(--amber)');
$histAt  = strpos($note, 'made while CSF was in TESTING mode');
t_ok($amberAt !== false && $histAt !== false
     && strpos(substr($note, $histAt), 'var(--amber)') === false,
     'the history note is not amber: amber is the "not enforced now" colour, and '
   . 'after TESTING is off nothing on the page should still look like a warning');
t_ok(strpos($note, 'm[1])}</div>') === false,
     'the stored present-tense qualifier is never printed verbatim any more');
t_contains(t_fn_body($js, 'refreshDashboard'),
     "renderEventsTable(data.events || [], 'dash-events-body', data.firewall?.enforcement)",
     'the dashboard passes this request\'s enforcement state to the events table');

// ── Round 2, R2-2: "not enforced" on the HTTP flood badge in the unknown state
//
// With csf.conf unreadable the findings badge still said "will be added to
// CSF, not enforced" -- a confident claim the failure behaviour forbids.
$hfA = t_fn_body($js, 'hfAnalyse');
t_ok(preg_match("/\(State\.hfEnf \|\| \{\}\)\.state === 'unknown'\s*\?\s*'may not be enforcing'\s*:\s*'not enforced'/", $hfA) === 1,
     'the HTTP flood badge says "may not be enforcing" when the state is unknown, '
   . 'and "not enforced" only in TESTING');

// SERV-10 (Shakaal R3-1): a block made while CSF was live has no stored
// qualifier, and after TESTING was switched on it rendered as a bare row
// between rows that said "not enforced". Block events take the current
// qualifier whether or not one was stored.
$ev = t_fn_body($js, 'evEnfNote');
t_ok(strpos($ev, 'EV_BLOCK_TYPES[type]') !== false && strpos($ev, '(m || EV_BLOCK_TYPES[type])') !== false,
     'a block event without a stored qualifier still gets the current "not enforced" note in TESTING');
foreach (['block_ip', 'bot_blocked', 'http_flood_blocked'] as $t) {
    t_ok(preg_match('/const EV_BLOCK_TYPES\s*=\s*\{[^}]*\b' . $t . '\b/', $js) === 1, "$t is one of the block events that carry it");
}
t_contains($js, 'evEnfNote(e.description, enf, e.type)', 'the dashboard table passes the event type, or the rule above never applies');
