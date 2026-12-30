#!/usr/bin/env php
<?php
/**
 * ServerScrub — task scheduler
 *
 * Runs every 15 minutes from cron and decides which scheduled tasks are due,
 * based on the user's settings.
 *
 * Why a dispatcher rather than one cron line per task: the schedules are
 * user-configurable from Settings, and rewriting /etc/cron.d whenever someone
 * changes a dropdown needs root at runtime, races with the file being read, and
 * silently diverges from the UI if any single write fails. Here the crontab is
 * fixed and dumb, the settings are the single source of truth, and a change
 * takes effect on the next tick with nothing to keep in sync.
 *
 * Usage:  php backend/cron/scheduler.php [--force <task>] [--dry-run] [--status]
 *
 * Settings consumed (all have defaults, so an upgrade needs no migration):
 *   scan_schedule        off | hourly | daily | weekly     (default daily)
 *   scan_time            HH:MM  — for daily/weekly         (default 02:00)
 *   scan_day             0-6, Sunday=0 — for weekly        (default 0)
 *   scan_type            quick | full                      (default full)
 *   scan_paths           comma-separated                   (default /home)
 *   sig_update_schedule  off | daily | weekly              (default weekly)
 *   sig_update_day       0-6 — for weekly                  (default 0)
 *   iprep_schedule       off | hourly | daily | weekly     (default daily)
 */

if (PHP_SAPI !== 'cli') { fwrite(STDERR, "scheduler: CLI only\n"); exit(2); }
// Finding 52: a tick that starts while ServerScrub is uninstalled must not run.
// Uninstall writes this marker before it removes anything; a tree that is
// already gone is the same answer.
function sgUninstalling(): bool
{
    $root = dirname(__DIR__, 2);
    return is_file($root . '/.uninstalling') || !is_file($root . '/backend/config/config.php');
}
if (sgUninstalling()) { fwrite(STDERR, "scheduler: ServerScrub is being uninstalled; not running\n"); exit(3); }

require_once __DIR__ . '/../config/config.php';
require_once SG_ROOT . '/backend/lib/Database.php';
require_once SG_ROOT . '/backend/lib/Logger.php';
require_once SG_ROOT . '/backend/lib/BoundedRun.php';
require_once SG_ROOT . '/backend/lib/Heuristics.php';
require_once SG_ROOT . '/backend/lib/UpdateChecker.php';
require_once SG_ROOT . '/backend/lib/Updater.php';
// SERV-246: stand aside while an update installs.
require_once SG_ROOT . '/backend/lib/UpdateHold.php';
require_once SG_ROOT . '/backend/lib/PanelAccess.php';
require_once SG_ROOT . '/backend/lib/Scanner.php';
require_once SG_ROOT . '/backend/lib/Quarantine.php';
require_once SG_ROOT . '/backend/lib/IPReputation.php';
require_once SG_ROOT . '/backend/lib/GeoCountry.php';
require_once SG_ROOT . '/backend/lib/HtaccessClean.php';
// Used by the iprep task to check this server's own addresses. Calling a
// class the scheduler never required is a fatal error at 03:00, in cron,
// where nobody is looking.
require_once SG_ROOT . '/backend/lib/BlocklistRegistry.php';
require_once SG_ROOT . '/backend/lib/License.php';
// Newly scheduled modules. Omitting these is a fatal on the first cron run,
// which nothing would have reported until a panel stayed empty for a week.
require_once SG_ROOT . '/backend/lib/CMSGuard.php';
require_once SG_ROOT . '/backend/lib/WPDatabaseScanner.php';
// Outdated plugins and themes, run after CMS discovery (SERV-123).
require_once SG_ROOT . '/backend/lib/CoreIntegrity.php';
require_once SG_ROOT . '/backend/lib/WPComponents.php';
require_once SG_ROOT . '/backend/lib/BotShield.php';
require_once SG_ROOT . '/backend/lib/LogRotate.php';
require_once SG_ROOT . '/backend/lib/ProxyRanges.php';
require_once SG_ROOT . '/backend/lib/GoodBots.php';
require_once SG_ROOT . '/backend/lib/HttpFlood.php';
require_once SG_ROOT . '/backend/lib/RootkitScanner.php';
require_once SG_ROOT . '/backend/lib/RootkitEngine.php';
require_once SG_ROOT . '/backend/lib/FileIntegrity.php';
// Feeds the cPanel user plugin: it can read nothing else, because the
// database is root-only and must stay that way.
require_once SG_ROOT . '/backend/lib/UserReport.php';
require_once SG_ROOT . '/backend/lib/UserScanRequest.php';
require_once SG_ROOT . '/backend/lib/PearLock.php';
require_once SG_ROOT . '/backend/lib/WAFInstaller.php';
require_once SG_ROOT . '/backend/lib/WAFHealth.php';
// The rtguard task starts the monitor once backups finish; without this
// require the task fatals in cron and nothing ever resumes.
require_once SG_ROOT . '/backend/lib/RealTimeMonitor.php';
// The wafingest task reads ModSecurity events into waf_events.
require_once SG_ROOT . '/backend/lib/WAF.php';
// The bruteforce task reads auth logs and blocks repeat offenders.
require_once SG_ROOT . '/backend/lib/Schedule.php';
require_once SG_ROOT . '/backend/lib/ServerSweep.php';
require_once SG_ROOT . '/backend/lib/BruteForce.php';
require_once SG_ROOT . '/backend/lib/NetworkGuard.php';
require_once SG_ROOT . '/backend/lib/MailGuard.php';
// pruneStale() runs from the mailqueueprune task below. MailQueue was only
// ever loaded by the API before now, so without this the task fatals in cron
// with "Class MailQueue not found" and every task after it is skipped.
require_once SG_ROOT . '/backend/lib/MailQueue.php';
// Mail Shield (SERV-115): the quarantine mover, retention, the hourly
// "is the Exim block still there" check and the learned-fingerprint export.
require_once SG_ROOT . '/backend/lib/MailShield.php';
require_once SG_ROOT . '/backend/lib/MailShieldStore.php';
// SERV-245: the nightly dbcheck keeps its result and rebuilds damaged indexes.
require_once SG_ROOT . '/backend/lib/DbRepair.php';
// The fwprobe task measures iptables and CSF off the request path.
require_once SG_ROOT . '/backend/lib/Firewall.php';
// Stop reinfection automatically (SERV-45): the daily core check, the queued
// targeted checks and the morning report. At the top, as every cron require
// must be: a missing one fatals in cron where nobody sees it.
require_once SG_ROOT . '/backend/lib/Prevent.php';
require_once SG_ROOT . '/backend/lib/CoreIntegrity.php';
require_once SG_ROOT . '/backend/lib/WpConfigRepair.php';
require_once SG_ROOT . '/backend/lib/PreventReport.php';
require_once SG_ROOT . '/backend/lib/SiteInventory.php';
// Links between accounts and readable wp-config.php, daily advice (SERV-90).
require_once SG_ROOT . '/backend/lib/CrossAccount.php';
require_once SG_ROOT . '/backend/lib/TrustedSoftware.php';
require_once SG_ROOT . '/backend/lib/ExternalDefence.php';
require_once SG_ROOT . '/backend/lib/WebShellRequests.php';
require_once SG_ROOT . '/backend/lib/PhpExecHardening.php';

$force  = null;
$dryRun = false;
$status = false;
for ($i = 1; $i < $argc; $i++) {
    if ($argv[$i] === '--force' && isset($argv[$i + 1])) { $force = $argv[++$i]; }
    elseif ($argv[$i] === '--dry-run') { $dryRun = true; }
    elseif ($argv[$i] === '--status')  { $status = true; }
}

function slog(string $m): void {
    echo '[' . gmdate('Y-m-d\TH:i:s\Z') . "] $m\n";
}

// Keep the flag the Python daemon reads fresh — this is the most frequent PHP
// entry point, so it is the most reliable place to do it.
License::publishFlag();

// --status is a read-only diagnostic, so it answers even on an unlicensed
// server. "Is my nightly scan running?" is exactly the question an operator
// asks when something is wrong, and refusing to say because of the licence
// state would hide the licence state itself.
if (!$status && !License::protectionAllowed()) {
    $s = License::status();
    slog("skipped: license {$s['status']} — {$s['message']}");
    exit(0);
}

// ── One scheduler at a time ──────────────────────────────────────────────────
//
// FROM A LIVE SERVER. 49 of 141 addresses in /etc/csf/csf.deny had been written
// TWICE, the pairs 0-1 seconds apart, always on a quarter hour. The cron is
// `*/15 scheduler.php`, so that is one tick overlapping the next: a run that
// takes longer than fifteen minutes is still going when the following one
// starts, and then both parse the auth logs, both read the mail queue, and both
// block the same offenders.
//
// The duplicate deny lines were only the visible part. The cost is that on a
// busy server -- which is exactly when a run overruns -- this product quietly
// does all of its work twice, and the overlap grows the busier the box gets.
// scan.php has guarded itself since 3.x; this, the entry point that runs
// everything else, never did.
//
// The kernel holds the lock for the lifetime of the process, so a run killed
// mid-flight cannot leave a stale one behind.
//
// --status and --dry-run do no work and take no lock: refusing to answer "is
// my nightly scan running?" because a scan is running would hide the one fact
// the operator asked for.
if (!$status && !$dryRun) {
    if (!is_dir(SG_TMP)) { @mkdir(SG_TMP, 0750, true); }
    $schedLock = @fopen(SG_TMP . '/scheduler.lock', 'c');
    if ($schedLock === false) {
        // Not fatal. A scheduler that refuses to run because it cannot create
        // a lock file is worse than one that occasionally overlaps.
        Logger::warn('scheduler: could not open its lock file; running unguarded');
    } elseif (!@flock($schedLock, LOCK_EX | LOCK_NB)) {
        $holder = trim((string) @fread($schedLock, 32));
        slog('skipped: another scheduler run is still going'
           . ($holder !== '' ? ' (pid ' . $holder . ')' : '')
           . ' — declining to run everything twice');
        @fclose($schedLock);
        // Exit 0: standing aside is the correct outcome, and a cron that
        // reported failure for it would page somebody every quarter hour.
        exit(0);
    } else {
        // Kept in a global purely so the handle is not garbage collected:
        // closing it releases the lock.
        $GLOBALS['__sg_sched_lock'] = $schedLock;
        @ftruncate($schedLock, 0);
        @fwrite($schedLock, (string) getmypid());
        @fflush($schedLock);
    }
}

// ── Not while an update installs (SERV-246) ─────────────────────────────────
//
// A scheduled scan job started at 06:52 on a production server in the middle
// of an install and died: the installer had already stopped every scan and
// was replacing the code beneath it. The whole tick waits -- scans, the
// customer-scan fallback, migrations-by-side-effect -- until the install is
// done. A hold whose owner died, or older than 30 minutes, is ignored (see
// UpdateHold), so a killed update cannot switch protection off. --force is
// an operator's explicit request and is not held.
if (!$status && !$dryRun && $force === null) {
    $hold = UpdateHold::check();
    if ($hold['ignored'] !== '') { slog('update hold: ' . $hold['ignored']); }
    if ($hold['held']) {
        slog('held: ' . $hold['why'] . ' -- nothing started until it finishes');
        exit(0);
    }
}

$now = time();

function setting(string $k, string $default): string {
    $v = (string)Database::setting($k, $default);
    return $v === '' ? $default : $v;
}

function lastRun(string $task): int  { return (int)Database::setting("last_run_$task", 0); }
function markRun(string $task): void { Database::setSetting("last_run_$task", (string)time()); }

/**
 * Is a task due?
 *
 * Uses "has enough time elapsed" rather than "does the clock read HH:MM right
 * now". A wall-clock match only fires if a tick lands exactly in that window —
 * a reboot, a slow run or a missed tick would skip the day entirely and nobody
 * would notice until an incident. Elapsed-time means a missed window runs late
 * instead of not at all.
 */
function isDue(string $task, string $schedule, int $now,
               string $atTime = '02:00', int $onDay = 0): bool {
    // The decision itself lives in Schedule, where it can be tested. This
    // wrapper only supplies the task's last-run time.
    return Schedule::isDue($schedule, lastRun($task), $now, $atTime, $onDay);
}

// ── Tasks ─────────────────────────────────────────────────────────────────────
$tasks = [
    // The standalone panel: plain HTTP opened for a while, and the page at the
    // old address, end on time.
    'panel' => [
        'schedule' => 'hourly',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            foreach (PanelAccess::housekeeping() as $d) { slog('  panel: ' . $d); }
            return true;
        },
    ],
    'scan' => [
        'schedule' => setting('scan_schedule', 'daily'),
        'time'     => setting('scan_time', '02:00'),
        'day'      => (int)setting('scan_day', '0'),
        'run'      => function () {
            $paths = array_filter(array_map('trim', explode(',', setting('scan_paths', '/home'))));
            $type  = setting('scan_type', 'full');
            $sc    = new Scanner();

            // Do not start a scheduled scan into a backup window -- WHEN THE
            // OPERATOR HAS ASKED FOR THAT. This check used to be
            // unconditional, so scan_pause_on_backup was a setting that did
            // not work: startScan() and waitOutBackup() both honoured it, but
            // the scheduled sweep -- the only scan that matters for coverage
            // -- deferred regardless. Turning the gate off left the nightly
            // scan exactly as blocked as before, which is the worst kind of
            // setting: one that reports a state it does not have.
            if (setting('scan_pause_on_backup', '0') === '1') {
                $busy = Scanner::backupRunning();
                if ($busy) {
                    slog('  backup in progress (' . implode(', ', $busy) . ') - scan deferred');
                    return false;  // still due: try again on the next tick
                }
            }

            $usable = array_values(array_filter($paths, 'is_dir'));
            foreach (array_diff($paths, $usable) as $missing) {
                slog("  skip missing path: $missing");
            }
            if (!$usable) {
                // Marked as run deliberately: this is a misconfiguration that
                // will not fix itself, and retrying every fifteen minutes
                // would bury the log line that says so.
                slog('  no usable scan paths — check scan_paths');
                return true;
            }

            // ONE job covering every path. This loop used to call startScan()
            // per path, and startScan() spawns a detached worker immediately --
            // so three configured paths meant three workers and three clamscan
            // processes running at once, every scheduled run, by design.
            try {
                $job = $sc->startScan(implode(',', $usable), $type, false, '@schedule');
                slog("  started $type scan of " . implode(', ', $usable) . " (job $job)");
                // The schedule is working again; stop saying it is not.
                Scanner::clearScheduleRefusal();
            } catch (Throwable $e) {
                // Declining to stack a second scan is the correct outcome, not
                // a failure worth alarming about -- but it is also not a run,
                // so the nightly scan stays due rather than being skipped for
                // a day because one was already in progress at 02:00.
                //
                // RECORDED, because a correct refusal repeated every fifteen
                // minutes for two days is indistinguishable from a broken
                // scheduler when the only trace is this log line. The Scanner
                // page reads it back and says what is in the way and how old
                // it is.
                slog('  ' . $e->getMessage());
                Scanner::recordScheduleRefusal($e->getMessage());
                return false;
            }
            return true;
        },
    ],

    'sigs' => [
        'schedule' => setting('sig_update_schedule', 'weekly'),
        'time'     => setting('sig_update_time', '01:00'),
        'day'      => (int)setting('sig_update_day', '0'),
        'run'      => function () {
            $r = (new Scanner())->updateSignatures();
            $ok = is_array($r) ? ($r['success'] ?? false) : (bool)$r;
            slog('  signature update ' . ($ok ? 'completed' : 'FAILED'));
            Database::setSetting('sig_last_update', (string)time());
            Database::setSetting('sig_last_result', $ok ? 'ok' : 'failed');
        },
    ],

    'iprep' => [
        'schedule' => setting('iprep_schedule', 'daily'),
        'time'     => setting('iprep_time', '03:00'),
        'day'      => (int)setting('iprep_day', '0'),
        'run'      => function () {
            // Re-check the addresses that have actually attacked this server
            // recently. Re-checking the whole historical table would grow
            // without bound and mostly re-confirm stale entries.
            // The local country table (SERV-100): refreshed monthly, here,
            // never per lookup.
            slog('  country database: ' . GeoCountry::refreshIfStale());
            $rep  = new IPReputation();
            $rows = Database::fetchAll(
                "SELECT DISTINCT source_ip FROM security_events
                  WHERE timestamp > ? AND source_ip IS NOT NULL AND source_ip != ''
                  ORDER BY timestamp DESC LIMIT 200",
                [time() - 7 * 86400]
            );
            $n = 0;
            foreach ($rows as $r) {
                $ip = $r['source_ip'] ?? '';
                if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) { continue; }
                try { $rep->check($ip); $n++; } catch (Throwable $e) { /* one bad IP must not stop the sweep */ }
            }
            slog("  refreshed reputation for $n address(es)");
            Database::setSetting('iprep_last_run', (string)time());
            Database::setSetting('iprep_last_count', (string)$n);

            // The server's OWN addresses, which nothing checked. Attacker IPs
            // and the server's IPs are different questions, and this is the one
            // that costs money: a mail IP quietly landing on a blocklist is
            // only noticed when customers report undelivered mail.
            $listed = 0;
            foreach (BlocklistRegistry::serverIps() as $mine) {
                try {
                    $r = BlocklistRegistry::checkAll($mine);
                } catch (Throwable $e) {
                    continue;
                }
                if ((int)($r['listed'] ?? 0) > 0) {
                    $listed++;
                    slog("  WARNING: server IP $mine is listed on "
                       . (int)$r['listed'] . ' blocklist(s)');
                    Logger::event('ip_reputation', 'high', $mine, 'server',
                        'This server address is listed on ' . (int)$r['listed'] . ' blocklist(s)');
                }
            }
            Database::setSetting('iprep_server_last_run', (string)time());
            Database::setSetting('iprep_server_listed', (string)$listed);
        },
    ],

    // ── Modules that were never scheduled ────────────────────────────────────
    // CMS Guard, Bot Shield, rootkit and file integrity all read their panels
    // from database tables, and NOTHING wrote to those tables unless the user
    // happened to press a button. So every one of them showed zero for ever and
    // read as broken. Building the module and then never running it is the
    // single most common fault in this codebase.

    'cmsguard' => [
        'schedule' => setting('cmsguard_schedule', 'daily'),
        'time'     => setting('cmsguard_time', '04:00'),
        'day'      => (int)setting('cmsguard_day', '0'),
        'run'      => function () {
            $found = (new CMSGuard())->scanInstalls();
            slog('  CMS discovery found ' . count($found) . ' install(s)');
            // Plugins and themes of those installs against wordpress.org. Its own
            // failure is said and does not undo the discovery above.
            try {
                $c = WPComponents::run();
                slog(sprintf('  plugins/themes: %d of %d installs read, %d components, %d wordpress.org request(s), %d waiting, %.1fs',
                             $c['read'], $c['found'], $c['components'], $c['requests'], $c['waiting'], $c['seconds']));
                if ($c['error']) slog('  ! ' . $c['error']);
                if ($c['net_error']) slog('  ! ' . $c['net_error']);
            } catch (Throwable $e) {
                slog('  ! plugins/themes check failed: ' . $e->getMessage());
            }
        },
    ],

    // The database half of a WordPress compromise.
    //
    // Scheduled at 03:30, half an hour before CMS discovery, so a nightly run
    // reads the install list that discovery left and the two never contend for
    // the disk. Weekly, not daily: it opens a database connection per install
    // and this is the most expensive task in the file, so it runs often enough
    // to catch a new compromise within days and rarely enough not to be a
    // standing load on a shared server.
    //
    // The sweep carries its own wall-clock budget and resumes where it
    // stopped, so an install count that grows past what fits in one night
    // degrades into "every site every few nights" rather than "the first 200
    // sites every night and the rest never".
    'wpdbscan' => [
        'schedule' => setting('wpdbscan_schedule', 'weekly'),
        'time'     => setting('wpdbscan_time', '03:30'),
        'day'      => (int)setting('wpdbscan_day', '0'),
        'run'      => function () {
            $r = WPDatabaseScanner::sweep(null, (int)setting('wpdbscan_budget', '1800'));
            slog(sprintf('  WordPress database sweep: %d of %d installs, '
                       . '%d new findings%s',
                         $r['scanned'], $r['installs'], $r['findings'],
                         $r['complete'] ? '' : ' (budget reached, resumes next run)'));
            // Errors are logged, not swallowed. A sweep that could not read
            // half the installs and a server with nothing wrong produce the
            // same finding count.
            foreach (array_slice($r['errors'], 0, 10) as $e) {
                slog('  ! ' . $e);
            }
            if (count($r['errors']) > 10) {
                slog(sprintf('  ! and %d more', count($r['errors']) - 10));
            }
        },
    ],

    // Check for a new version, and install it.
    //
    // There was already a daily update CHECK, installed by install.sh as its
    // own cron entry, which cached a notice and did nothing else. So a server
    // sat on a known-vulnerable version indefinitely while the dashboard
    // displayed a tidy "update available" badge that nobody was looking at.
    // For a security product that is the wrong default: the thing most likely
    // to be out of date is the thing supposed to be watching everything else.
    //
    // Two steps, in this order, and the order matters:
    //
    //   1. reconcile() reads the state file the LAST run left behind and
    //      records whether it worked. It has to happen here rather than in the
    //      updater, because the updater rsyncs over its own code and cannot be
    //      relied on to write its own obituary.
    //   2. shouldApply() decides, and refuses with a stated reason -- not
    //      while a scan or backup is running, not a major version, not after
    //      repeated failures.
    'autoupdate' => [
        'schedule' => setting('autoupdate_schedule', 'daily'),
        'time'     => setting('autoupdate_time', '04:30'),
        'day'      => (int)setting('autoupdate_day', '0'),
        'run'      => function () {
            $rec = Updater::reconcile();
            if (!empty($rec['changed'])) {
                slog('  previous update finished: ' . $rec['status']
                     . (isset($rec['failures'])
                        ? ' (consecutive failures: ' . $rec['failures'] . ')' : ''));
            }

            $st = UpdateChecker::checkForUpdates();
            slog(sprintf('  current v%s, latest v%s',
                 $st['current_version'] ?? '?', $st['latest_version'] ?? '?'));

            // A channel that cannot be reached is reported, never treated as
            // "up to date". An unreachable update server and a patched server
            // look identical otherwise, and only one of them is safe.
            $err = Database::setting('update_check_error', '');
            if ($err !== '') {
                slog('  ! ' . $err);
                return;
            }

            $d = Updater::shouldApply($st);
            if (!$d['go']) {
                slog('  not updating: ' . $d['reason']);
                return;
            }

            slog('  ' . $d['reason']);
            $r = Updater::launch(true);
            slog($r['success']
                ? '  updater launched (pid ' . ($r['pid'] ?? 0) . '); '
                  . 'result recorded on the next run'
                : '  ! could not launch: ' . ($r['error'] ?? 'unknown'));
        },
    ],

    // Port scans and connection floods.
    //
    // Every 15 minutes, which is the scheduler's own tick -- a scan is over in
    // seconds, so this samples rather than watches. That is a deliberate
    // trade: a continuous watcher means a daemon reading /proc/net in a loop
    // on a shared host, and an unbounded read of kernel connection state is
    // itself a performance incident. This server has already had one of those
    // this month.
    //
    // A sample is enough: a scanner that opens enough of our services to matter
    // is still mid-scan or still in TIME_WAIT when the sample lands, and a
    // flood by definition persists.
    //
    // It records; BruteForce escalates and releases. One blocking path.
    'netguard' => [
        'schedule' => setting('netguard_schedule', 'every'),
        'time'     => setting('netguard_time', '00:00'),
        'day'      => (int)setting('netguard_day', '0'),
        'run'      => function () {
            $r = NetworkGuard::run();
            if (!empty($r['released_protected'])) {
                slog(sprintf('  released %d block(s) on this server\'s own, DNS or update-server addresses (SERV-164)',
                     $r['released_protected']));
            }
            foreach (['scan' => 'port-scan', 'flood' => 'flood'] as $k => $label) {
                if (!empty($r[$k]['skipped'])) {
                    slog("  $label: " . $r[$k]['skipped']);
                }
            }
            if (!empty($r['scan']['scanners'])) {
                slog(sprintf('  port scans: %d address(es) opening many services at once',
                     $r['scan']['scanners']));
            }
            if (!empty($r['flood']['offenders'])) {
                slog(sprintf('  connection floods: %d address(es) over %d concurrent',
                     $r['flood']['offenders'], NetworkGuard::floodLimit()));
            }
            if (!empty($r['blocked'])) {
                slog(ExternalDefence::qualify(sprintf(
                     '  %d address(es) blocked through the brute-force ladder',
                     $r['blocked'])));
            }
        },
    ],

    // Outbound mail.
    //
    // THE GAP THIS CLOSES: on 2026-10-18 one Contact Form 7 autoresponder
    // relayed 92,954 messages off this server in about a day. No file was
    // modified, so the scanner had nothing to find, and no tool noticed -- it
    // was discovered by hand afterwards by reading exim_mainlog. Every signal
    // needed was already on the server.
    //
    // Every tick, because mail reputation is lost in hours. Reading the log is
    // incremental and capped at 8 MB a pass, so keeping up costs almost
    // nothing while a runaway log cannot turn the monitor into a second
    // incident.
    //
    // It reports. It does not clear the queue or suspend accounts: 92,954 of
    // 93,255 queued messages were the relay, which still left 301 somebody was
    // waiting for.
    'mailguard' => [
        'schedule' => setting('mailguard_schedule', 'every'),
        'time'     => setting('mailguard_time', '00:00'),
        'day'      => (int)setting('mailguard_day', '0'),
        'run'      => function () {
            $r = MailGuard::run();
            if (!empty($r['skipped'])) { slog('  ' . $r['skipped']); return; }
            slog(sprintf('  read %s bytes, %d arrival(s)',
                 number_format((int)$r['read']), (int)$r['arrivals']));
            $q = MailGuard::queueDepth();
            // -1 is reported as unreadable, never as an empty queue: those
            // are very different and must not look the same in a log.
            slog('  queue: ' . ($q >= 0 ? number_format($q) : 'could not read exim'));
            if (!empty($r['findings'])) {
                slog(sprintf('  %d outbound mail finding(s) — see Events',
                     (int)$r['findings']));
            }
        },
    ],

    // Mail Shield (SERV-115). Every tick, because a quarantined message sits
    // frozen in Exim's queue until this moves it, and a hold the MailGuard
    // pass just applied must not wait. The hourly presence check and the
    // 15-minute export rate-limit themselves; an Exim rebuild happens at most
    // once an hour unless an operator changes something.
    'mailshield' => [
        'schedule' => setting('mailshield_schedule', 'every'),
        'time'     => setting('mailshield_time', '00:00'),
        'day'      => (int)setting('mailshield_day', '0'),
        'run'      => function () {
            if (!MailShield::enabled()) {
                // Messages already frozen still move, so a disable never
                // strands quarantined mail in the queue.
                if (MailShieldStore::pendingIds(1) === []) { slog('  Mail Shield is off'); return; }
            }
            $m = MailShieldStore::moveFrozen();
            slog(sprintf('  quarantine: %d moved, %d waiting, %d failed', $m['moved'], $m['waiting'], $m['failed']));
            $x = MailShieldStore::expire();
            if ($x > 0) slog(sprintf('  quarantine: %d expired past retention', $x));
            if (!MailShield::enabled()) return;
            $p = MailShield::presenceCheck();
            if (!empty($p['checked'])) {
                slog('  Exim block: ' . (!empty($p['present']) ? 'present' : (!empty($p['repaired']) ? 'MISSING, re-inserted' : 'MISSING, not repaired -- see Events')));
            }
            $e = MailShield::exportLearned();
            if (!empty($e['exported'])) slog(sprintf('  learned fingerprints exported: %d', (int)$e['count']));
        },
    ],

    'botshield' => [
        // Hourly: log lines age out, and a bot seen only in yesterday's rotated
        // access log cannot be acted on at all.
        'schedule' => setting('botshield_schedule', 'hourly'),
        'time'     => setting('botshield_time', '00:00'),
        'day'      => (int)setting('botshield_day', '0'),
        'run'      => function () {
            // Only what was written since the last run, every line once
            // (SERV-138): a tail of 50,000 lines an hour skipped the rest of a
            // busy hour.
            $r = (new BotShield())->runAnalysis(true);
            if (isset($r['error'])) { slog('  bot analysis: nothing checked. ' . $r['error']); return; }
            slog('  bot analysis: ' . (int)$r['newly_blocked'] . ' blocked, '
                 . (int)$r['already_blocked'] . ' already blocked, '
                 . (int)$r['too_few'] . ' with too few requests to block, '
                 . count($r['spared']) . ' left alone (allow list, admin, editor or this server), '
                 . (int)$r['crawlers'] . ' declared crawlers not blocked, '
                 . (int)$r['refused'] . ' refused by the firewall');
        },
    ],

    'rootkit' => [
        'schedule' => setting('rootkit_schedule', 'weekly'),
        'time'     => setting('rootkit_time', '05:00'),
        'day'      => (int)setting('rootkit_day', '0'),
        'run'      => function () {
            // runScan() refuses when rkhunter/chkrootkit are absent, which is
            // the normal case on a clean box. The built-in engine has no such
            // dependency, so fall back to it rather than silently doing nothing.
            $rs = new RootkitScanner();
            $r  = $rs->runScan();
            if (isset($r['error'])) {
                slog('  rkhunter/chkrootkit unavailable — using built-in engine');
                $r = RootkitEngine::scan();
            }
            $n = is_array($r['findings'] ?? null)
                ? count($r['findings'])
                : (int)($r['findings'] ?? 0);
            // Recorded so the settings page can show when this last ran and
            // what it found. Without it a scheduled scan is invisible: it
            // either runs or does not, and the operator cannot tell which.
            Database::setSetting('rootkit_last_run', (string)time());
            Database::setSetting('rootkit_last_findings', (string)$n);
            slog('  rootkit scan: ' . $n . ' finding(s)');
        },
    ],

    'integrity' => [
        'schedule' => setting('integrity_schedule', 'daily'),
        'time'     => setting('integrity_time', '06:00'),
        'day'      => (int)setting('integrity_day', '0'),
        'run'      => function () {
            // runCheck('') walks every watched path.
            $r = (new FileIntegrity())->runCheck('');
            slog('  integrity check: ' . (int)($r['changed'] ?? 0) . ' change(s)');
        },
    ],

    // Per-user reports for the cPanel-side plugin.
    //
    // Runs on its own schedule rather than being appended to each scan: the
    // scan, CMS and integrity tasks all contribute to a report, and rebuilding
    // it three times in one night writes into every customer's home three
    // times for no benefit. Hourly is cheap -- it is a few queries and one
    // small file per account -- and means a user sees a finding within the
    // hour rather than at the next scan.
    'userreports' => [
        'schedule' => setting('user_reports_schedule', 'hourly'),
        'time'     => setting('user_reports_time', '00:00'),
        'day'      => (int)setting('user_reports_day', '0'),
        'run'      => function () {
            // Customer scan requests are picked up unconditionally, before
            // any of this -- see the dispatch section. They must not wait on
            // a task schedule an operator can set to weekly.
            $r = UserReport::writeAll();
            slog('  per-user reports: ' . $r['written'] . ' written, '
               . $r['skipped'] . ' skipped');
        },
    ],

    // Bring real-time monitoring back once the backups are done.
    //
    // The daemon suspends its own scanning while a backup runs, but a daemon
    // that is STOPPED cannot do that for itself -- and a monitor that went
    // down during a backup window otherwise stays down until somebody notices
    // and presses Start. This probes for JetBackup and rsync directly and
    // starts the monitor once they have gone.
    // Read new ModSecurity events into waf_events.
    //
    // This had no scheduled run at all: ingestModSecLog() was reachable only
    // from an API route nothing calls, so waf_events stayed empty for ever and
    // the WAF page reported no attacks on a server certainly receiving some.
    // Cheap now that it reads only what has been appended since last time.
    // Read authentication logs, and block addresses that keep failing.
    //
    // Every tick: an attack that lasts ten minutes is over before an hourly
    // task would notice, and reading is incremental so the cost is small.
    // Measure the things the firewall page shows that cost a process spawn.
    //
    // Off the request path deliberately: iptables can sit on the xtables lock,
    // and cpsrvd serialises requests, so one slow call stalls every page. The
    // page now reads what this leaves behind.
    // PEAR's pearcmd.php/peclcmd.php kept 0600 root so no website can
    // include them (3 Dec 2026: an LFI into pearcmd.php's config-create wrote
    // a web shell). Hourly, because a PHP package update resets them to 0644.
    // pear_lock = 0 turns it off. A no-op where the files do not exist.
    'pearlock' => [
        'schedule' => setting('pear_lock', '1') === '1' ? 'hourly' : 'off',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            slog('  ' . PearLock::summary(PearLock::apply()));
        },
    ],

    // Vhosts the WAF does not cover (per-domain SecRuleEngine Off and the
    // like). The 3 Dec break-in was a server-wide gap (no blocks 1-10 Dec),
    // not a vhost; this is the per-site form of the same gap.
    // Reported in the log and on the WAF status, never edited.
    // Is the WAF protecting anything? Off, DetectionOnly, our rules missing,
    // nothing refused in 24 h while attacks arrive, and a self-test request
    // our own rule must refuse. 1-10 Dec 2026 nothing was refused and nothing
    // said so. Hourly; the first tick after an install or update is the
    // start-up self-test. Stored for the panel.
    'wafhealth' => [
        'schedule' => setting('waf_health_schedule', 'hourly'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            if (Database::setting('waf_managed', '') !== '1' && WAFInstaller::currentMode() === 'unknown') {
                slog('  WAF health: the WAF is not set up by ServerScrub on this server - nothing to check');
                return;
            }
            $h = WAFHealth::refresh();
            slog('  ' . WAFHealth::summary($h));
        },
    ],

    // SERV-197: ServerScrub's own logs within their caps, every tick (a stat
    // per log). monitor.log reached 134 MB against a 50 MB cap on prod.
    // SERV-211: JetBackup's package files by hash while the package database
    // answers, so a failing database does not make /usr/local/jetapps/ a
    // place where any root binary is trusted.
    'jetbackup_known' => [
        'schedule' => 'daily',
        'time'     => '05:40',
        'day'      => 0,
        'run'      => function () {
            $r = TrustedSoftware::recordKnown();
            slog('  JetBackup files: ' . ($r['ok'] ? $r['files'] . ' recorded' . ($r['complete'] ? '' : ' (not all: over the bounds)') : $r['why']));
            return true;
        },
    ],

    'logrotate' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            foreach (LogRotate::run() as $line) { slog('  logs: ' . $line); }
        },
    ],

    // SERV-178: the ModSecurity audit log kept under 4 x 100 MB. A stat per
    // file each tick; a copy and an emptying only past 100 MB.
    'wafauditlog' => [
        'schedule' => setting('waf_audit_rotate_schedule', 'every'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            foreach (WAF::rotateAuditLog() as $line) { slog('  WAF audit log: ' . $line); }
        },
    ],

    'wafcoverage' => [
        'schedule' => setting('waf_coverage_schedule', 'hourly'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $c = WAF::coverageGaps();
            Database::setSetting('waf_coverage_gaps', (string) json_encode($c));
            slog('  WAF coverage: ' . $c['checked'] . ' userdata include(s) read, ' . count($c['gaps']) . ' gap(s)'
               . ($c['truncated'] ? ' (stopped at ' . WAF::COVERAGE_MAX_FILES . ' files: NOT all checked)' : ''));
            foreach (array_slice($c['gaps'], 0, 20) as $g) {
                slog('    ' . ($g['domain'] !== '' ? $g['domain'] : ($g['user'] !== '' ? $g['user'] . ' (all domains)' : 'every vhost')) . ': ' . $g['directive']);
            }
        },
    ],

    'fwprobe' => [
        'schedule' => setting('fw_probe_schedule', 'every'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $r = Firewall::refreshProbes();
            slog('  firewall probes: iptables=' . $r['iptables_rules']
               . ' csf=' . (($r['csf_status']['installed'] ?? false) ? 'installed' : 'absent'));
        },
    ],

    // HTTP flood and scanner detection.
    //
    // Runs on every tick, like brute force, because the thing it catches is
    // measured in minutes: the scanner that took a live server to load 22 did
    // it inside the five-minute window this reads. A detector that runs hourly
    // would have reported the attack after it finished.
    'httpflood' => [
        'schedule' => setting('hf_schedule', 'every'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $r = HttpFlood::enforce();
            if (!empty($r['skipped'])) { slog('  http flood: ' . $r['skipped']); return; }
            $line = '  http flood: ' . (int) $r['scanned'] . ' request(s) read from '
               . (int) $r['logs'] . ' log(s), ' . (int) $r['findings'] . ' over '
               . 'threshold, ' . (int) $r['blocked'] . ' blocked'
               . (!empty($r['monitor_only']) ? ' (monitor only)' : '');
            // A count of blocks made while CSF is in TESTING mode says so.
            slog(!empty($r['blocked']) ? ExternalDefence::qualify($line) : $line);
            // A refused block is the failure that matters, so it is logged
            // loudly rather than folded into a count.
            foreach (($r['failed'] ?? []) as $f) {
                slog('  http flood: COULD NOT BLOCK ' . $f['ip'] . ' — ' . $f['error']);
            }
        },
    ],

    'bruteforce' => [
        'schedule' => setting('bf_schedule', 'every'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $r = BruteForce::run();
            if (!$r['enabled']) { slog('  brute force: disabled'); return; }
            $line = '  brute force: ' . $r['collected'] . ' failure(s), '
               . $r['offenders'] . ' offender(s), ' . $r['blocked'] . ' blocked, '
               . (int) ($r['released'] ?? 0) . ' released';
            slog(!empty($r['blocked']) ? ExternalDefence::qualify($line) : $line);

            // Blocks placed by anything else -- the operator, another module --
            // carry a deadline too, and until 4.2.0 nothing anywhere acted on
            // one. Swept here rather than in its own task: it is cheap, and a
            // task that exists only to call one function is a task that gets
            // forgotten when the schedule is edited.
            $e = Firewall::expireBlocks();
            if ($e['released'] > 0 || $e['failed'] > 0) {
                slog('  firewall: ' . $e['released'] . ' expired block(s) released'
                   . ($e['failed'] > 0 ? ', ' . $e['failed'] . ' failed' : ''));
            }
        },
    ],

    'wafingest' => [
        'schedule' => setting('waf_ingest_schedule', 'every'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $w  = new WAF();
            $n  = $w->ingestModSecLog();
            $st = $w->ingestStatus();
            slog($st['log_found']
                ? "  WAF: ingested {$n} event(s) from {$st['log_path']}"
                : '  WAF: no ModSecurity audit log found - nothing to ingest');
        },
    ],

    // Start a scan the updater had to stop and could not restart.
    //
    // install.sh stops every running scan before replacing the code beneath
    // it, and update.sh starts them again afterwards. When a backup is
    // running at that moment the restart is refused -- correctly, since a
    // full /home sweep competes with rsync for the same disks -- and without
    // this the nightly sweep is simply gone until its next slot a day later.
    //
    // Runs on the ordinary scheduler tick, so it costs one stat of a file
    // that is absent on almost every run.
    'resumescan' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $marker = SG_ROOT . '/logs/.resume-scans.json';
            if (!is_file($marker)) { return; }
            // Not while an update runs: it stops every scan, and the one
            // started here would be stopped again half way.
            if (!empty(Updater::state()['running'])) {
                slog('  interrupted scan(s) wait until the update has finished');
                return;
            }

            $list = json_decode((string) @file_get_contents($marker), true);
            if (!is_array($list) || !$list) { @unlink($marker); return; }

            $left = [];
            $started = 0;
            foreach ($list as $j) {
                $path = (string) ($j['path'] ?? '');
                if ($path === '') { continue; }

                // Already running again? Then the marker has done its job.
                $busy = false;
                foreach (Scanner::liveScans() as $live) {
                    if ((string) $live['scan_path'] === $path) { $busy = true; break; }
                }
                if ($busy) { continue; }

                try {
                    $sc = new Scanner();
                    $id = $sc->startScan($path, (string) ($j['type'] ?? 'full'), false,
                                         (string) ($j['by'] ?? '@schedule'));
                    $n  = substr_count($path, ',') + 1;
                    slog('  resumed the scan the update stopped: '
                       . ($n > 1 ? $n . ' account(s)' : $path) . ' as job ' . $id);
                    $started++;
                } catch (Throwable $e) {
                    // Still refused -- a backup is probably still running.
                    // Keep it and try again on the next tick.
                    $left[] = $j;
                }
            }

            if ($left) {
                @file_put_contents($marker, json_encode($left));
                // Said once per tick at most, and only while something is
                // actually outstanding.
                slog('  ' . count($left) . ' interrupted scan(s) still waiting '
                   . 'to resume (a backup is usually why)');
            } else {
                @unlink($marker);
                if ($started) { slog('  all interrupted scans resumed'); }
            }
        },
    ],

    // Start the scheduled whole-server scan again when something stopped it.
    //
    // On a live server the schedule was daily and the last whole-server scan
    // that finished was weeks old: each night's sweep was stopped -- by an
    // update, or by scan-stop-all -- and nothing started it again until the
    // next night. An hour after the stop, at most three times per slot, the
    // same day only, and never while an update runs. ServerSweep decides.
    'sweepretry' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $m = ServerSweep::tick();
            // Quiet unless it did something: the reason not to is in the panel.
            if (strpos($m, 'not started again') !== 0) { slog('  ' . $m); }
        },
    ],

    // Clear mail that will never be delivered.
    //
    // Exim retries until a message's retry data expires, which on a default
    // cPanel box is days. A message that has sat for three days is not
    // waiting, it is stuck: the recipient server is gone, the domain does not
    // resolve, or it is a bounce of a bounce. They accumulate, and a queue
    // nobody can read is a queue in which a live relay goes unnoticed.
    //
    // Hourly rather than nightly: a relay incident puts tens of thousands of
    // messages in the queue in an afternoon, and the per-run cap means
    // clearing them takes several passes.
    'mailqueueprune' => [
        'schedule' => 'hourly',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            if ((string) setting('mq_autodelete', '0') !== '1') {
                return true;   // off by configuration; nothing to retry
            }

            $r = MailQueue::pruneStale();

            if (!empty($r['error'])) {
                slog('  mail queue prune: ' . $r['error']);
                return true;   // a missing exim is not something retrying fixes
            }
            if (($r['deleted'] ?? 0) > 0) {
                slog(sprintf('  deleted %d queued message(s) older than %dh%s',
                             $r['deleted'], $r['max_age_hours'],
                             !empty($r['capped']) ? ' (cap reached, more remain)' : ''));
            }
            return true;
        },
    ],

    // Is the database still sound?
    //
    // A live server answered every command with "database disk image is
    // malformed" and nobody knew until a command failed in an operator's
    // hands. The damage had been there for some time -- a miscounted
    // freelist and a doubly-referenced page do not appear at the moment they
    // are noticed. Checking nightly is what turns that into something the
    // product says rather than something the operator discovers.
    //
    // Nightly, not hourly: the check reads the whole file, which is 80 MB
    // here, and an hourly full read buys nothing a nightly one does not.
    'dbcheck' => [
        'schedule' => 'daily',
        'time'     => '04:30',
        'day'      => 0,
        'run'      => function () {
            $r = Database::integrityCheck(50);
            // SERV-245: every result is kept for the dashboard's red banner,
            // and damage confined to indexes is rebuilt after a backup.
            if (!empty($r['ok'])) { DbRepair::record($r); return true; }

            $what = implode('; ', array_slice($r['problems'], 0, 5));
            slog('  DATABASE INTEGRITY CHECK FAILED: ' . $what);
            Logger::error('Database integrity check failed: ' . $what);

            // Raised once a day at most, which is how often it is checked.
            // A damaged database is critical: everything this product knows
            // -- threats, quarantine, settings, the firewall's own block
            // list -- is in that one file.
            try {
                Database::insert('security_events', [
                    'type'        => 'database_corruption',
                    'severity'    => 'critical',
                    'description' => 'SQLite reported damage in the ServerScrub '
                                   . 'database: ' . mb_substr($what, 0, 500)
                                   . ' — run `serverscrub db-check` for the full '
                                   . 'report and the rebuild steps.',
                ]);
            } catch (Throwable $e) {
                // Writing the event may itself fail on a damaged file. The
                // log line above is the fallback, and it is deliberately
                // emitted first.
                slog('  (could not record the event: ' . $e->getMessage() . ')');
            }
            $h = DbRepair::nightly($r);
            if (isset($h['repair_result'])) {
                slog('  index repair: ' . ($h['repair_result']['ok'] ? 'rebuilt, check passes; backup ' . $h['repair_result']['backup']
                                                                    : $h['repair_result']['error']));
            } else {
                slog('  not repaired automatically (' . ($h['kind'] ?? '?') . ')');
            }
            return true;
        },
    ],

    // SERV-90: can one hacked site read another customer's database
    // password? Apache following links between accounts plus a wp-config.php
    // other accounts can read. Advice only, kept for the PHP Hardening page;
    // bounded by CrossAccount (5,000 sites, 60 s, sites from discovery).
    'xacct' => [
        'schedule' => 'daily',
        'time'     => '05:10',
        'day'      => 0,
        'run'      => function () {
            $r = CrossAccount::check();
            slog('  cross-account: link protection ' . $r['link']['state'] . ', '
               . count($r['wp']['readable']) . ' wp-config.php readable by other accounts'
               . ($r['wp']['cut'] ? ', ' . $r['wp']['cut'] . ' sites not checked' : ''));
            return true;
        },
    ],

    'rtguard' => [
        'schedule' => setting('rt_autostart_schedule', 'every'),
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $m = new RealTimeMonitor();
            $r = $m->autoResume();
            slog('  real-time guard: ' . ($r['reason'] ?? '?')
               . (!empty($r['acted']) ? ' (monitor started)' : ''));
        },
    ],

    'quarclean' => [
        // Quarantine only ever grew: nothing removed anything, so a server
        // scanning nightly keeps every infected file it has ever seen until the
        // disk is gone. That is what filled a live server's root partition.
        'schedule' => setting('quarantine_clean_schedule', 'daily'),
        'time'     => setting('quarantine_clean_time', '04:30'),
        'day'      => (int)setting('quarantine_clean_day', '0'),
        'run'      => function () {
            // Deletes only what a finding records as quarantined and due.
            $r = Scanner::sweepQuarantine();
            slog('  quarantine: ' . (int)$r['expired'] . ' deleted at their deadline, '
                 . (int)$r['kept'] . ' kept'
                 . ((int)$r['failed'] > 0 ? ', ' . (int)$r['failed'] . ' COULD NOT BE DELETED' : '')
                 . ($r['stopped'] !== '' ? ', stopped at its ' . $r['stopped'] . ' limit, '
                    . (int)$r['left'] . ' left' : '')
                 . ($r['error'] !== '' ? ', ' . $r['error'] : ''));

            // Per-scan logs are one file per scan and were never pruned either.
            $logs = defined('SG_LOGS') ? SG_LOGS : null;
            if ($logs && is_dir($logs)) {
                $cut = time() - 7 * 86400;
                $n = 0;
                foreach (glob($logs . '/scan_*.log') ?: [] as $f) {
                    if (@filemtime($f) < $cut && @unlink($f)) { $n++; }
                }
                if ($n) { slog("  removed {$n} old scan log(s)"); }
            }
        },
    ],

    // ── Stop reinfection automatically (SERV-45) ─────────────────────────────
    //
    // WordPress core against wordpress.org's checksums, after CMS discovery
    // (04:00). Started as its own process at nice 19 / ionice idle: it can
    // take up to 45 minutes and must not hold every other task behind it.
    'corecheck' => [
        'schedule' => setting('core_check_schedule', 'daily'),
        'time'     => setting('core_check_time', '04:30'),
        'day'      => 0,
        'run'      => function () {
            $cli = SG_ROOT . '/backend/cli/serverscrub.php';
            $cmd = BoundedRun::shLine('nice -n 19 ' . (is_executable('/usr/bin/ionice') ? '/usr/bin/ionice -c3 ' : '')
                 . escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg($cli) . ' core-check > /dev/null 2>&1 < /dev/null'
                 . BoundedRun::closeFdSuffix() . ' &');   // SERV-260: never with our scheduler.lock fd
            exec($cmd);
            slog('  core check started in the background');
        },
    ],

    // SERV-137: accounts, sites and document roots. get() rebuilds only when
    // the cache is 10 minutes old or a file it read has changed; the monitor
    // reads the file this keeps current.
    'siteinventory' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $i = SiteInventory::get();
            if (time() - (int) $i['built_at'] < 5) {
                slog('  site inventory: ' . $i['source'] . ', ' . count($i['accounts']) . ' account(s), '
                     . count($i['sites']) . ' site(s), ' . count($i['unresolved']) . ' unresolved');
            }
        },
    ],

    // SERV-47 R8: POSTs to web shells, from the Apache logs. At most every
    // 15 minutes; the class bounds each run (2 MB a log, 64 MB, 200 files, 120 s).
    'webshellrequests' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            if (WebShellRequests::mode() === 'off') { return; }
            if (time() - (int) setting('webshell_last_run', '0') < 900) { return; }
            Database::setSetting('webshell_last_run', (string) time());
            $r = WebShellRequests::run();
            if ($r['error'] !== '') { slog('  ' . $r['error']); return; }
            if ($r['malicious'] || $r['stale_skipped'] || $r['stopped'] !== '') {
                slog(sprintf('  web-shell requests: %d malicious target(s), %d blocked, %d not blocked, %d line(s) older than 24 h skipped%s',
                             count($r['malicious']), count($r['blocked']), count($r['not_blocked']), $r['stale_skipped'],
                             $r['stopped'] !== '' ? ', stopped at the ' . $r['stopped'] . ' limit' : ''));
            }
        },
    ],

    // SERV-47 R9: PHP-execution rules. Checked every run so turning the
    // setting off removes them promptly; regenerated once a day, after the
    // 04:00 CMSGuard discovery.
    'hardenphp' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $on = PhpExecHardening::enabled();
            if ($on && Schedule::local(time(), 'G') < 5 && (int) setting('harden_php_last_run', '0') > 0) { return; }
            $r = PhpExecHardening::apply();
            if (!in_array($r['state'], ['off', 'waiting'], true)) { slog('  ' . $r['message']); }
        },
    ],

    // Installs the monitor saw core written to, five minutes after it. The
    // monitor starts these itself; this catches what it left when stopped.
    'coredue' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $r = CoreIntegrity::runDue();
            if ($r['checked'] || $r['requeued']) {
                slog('  core queue: ' . $r['checked'] . ' checked, ' . $r['requeued'] . ' file(s) looked at again');
            }
        },
    ],

    // .htaccess files waiting to have the attacker's lock removed (SERV-81).
    // The monitor only queues them, so it is never kept waiting on the site check.
    'htclean' => [
        'schedule' => 'every',
        'time'     => '00:00',
        'day'      => 0,
        'run'      => function () {
            $r = HtaccessClean::runQueue();
            if ($r['cleaned'] || $r['other']) { slog('  .htaccess cleaning: ' . $r['cleaned'] . ' cleaned, ' . $r['other'] . ' held or waiting'); }
        },
    ],

    // The morning report: every day, including days with nothing to say.
    'preventreport' => [
        'schedule' => setting('prevent_report', '1') === '1' ? 'daily' : 'off',
        'time'     => setting('prevent_report_time', '07:00'),
        'day'      => 0,
        'run'      => function () {
            $r = PreventReport::send();
            slog('  morning report: ' . ($r['sent'] ? 'sent to ' . $r['to'] : 'NOT SENT - ' . $r['error']));
        },
    ],
];

// ── Customer scan requests: a floor under the minute cron ────────────────────
//
// backend/cron/user-scans.php owns this normally, every minute. This is what
// happens when that is not running: a cron file that never got written, a PHP
// path that moved, an administrator who tidied /etc/cron.d. Without it such a
// server picks requests up NEVER -- the customer presses the button, the card
// says "Queued", and nothing happens for as long as they look at it. That was
// reported from a live server, where the pickup had not run for eight hours.
//
// Unconditional, and before the task table, for two reasons. It is not an
// operator's scheduled job -- it is a customer waiting, and it must not be
// reachable by setting some schedule to weekly. And at a 15-minute scheduler
// this is the worst case a customer sees, not the normal one.
//
// Both callers go through the one lock inside process(), so this cannot race
// the minute cron. It costs a glob and one stat per account.
// --dry-run and --status answer questions; they must not start a scan.
if (!$status && !$dryRun && $force === null) {
    try {
        $q = UserScanRequest::process();
        foreach ($q['started'] as $st) {
            slog('user scan: started job ' . $st['job'] . ' for ' . $st['user']
               . ' (fallback - the minute cron did not get to it)');
        }
        foreach ($q['errors'] as $er) {
            slog('user scan: COULD NOT START for ' . $er['user'] . ' - ' . $er['error']);
        }
        foreach ($q['cancelled'] ?? [] as $c) {
            slog('user scan: ' . $c['user'] . ' cancelled job ' . $c['job']);
        }
    } catch (Throwable $e) {
        // One customer's request must not stop the scheduled work.
        slog('user scan: pickup failed - ' . $e->getMessage());
    }
}

// ── Dispatch ──────────────────────────────────────────────────────────────────

/* THE DATABASE, FIRST, AND AS A SENTENCE.
 *
 * Everything below reads or writes it, including --status, which exists to be
 * run when something is already wrong. Without this, a database that cannot be
 * opened came out of cron -- and out of the operator's own terminal -- as
 *
 *     PHP Fatal error: Uncaught PDOException: SQLSTATE[HY000]: General error:
 *     14 unable to open database file in .../Database.php:851
 *
 * which says nothing about which file or why, from the one command whose whole
 * purpose is to answer that question. */
$dbState = Database::ready();
if (!$dbState['ok']) {
    fwrite(STDERR, 'serverscrub scheduler: the database at ' . SG_DB . ' could not be opened, '
                 . 'so nothing could be read or scheduled: ' . $dbState['error'] . PHP_EOL
                 . 'This is usually ownership or permissions on ' . dirname(SG_DB)
                 . ' (root-owned, 0700), or SG_ROOT pointing somewhere unexpected.' . PHP_EOL);
    exit(1);
}

$ran = 0;
// ---- --status: what is scheduled, and when it last ran ---------------------
//
// Built from $tasks itself rather than a second list kept somewhere else. A
// copy of this table in the CLI was wrong within minutes of being written --
// one setting key misspelled, one task that does not exist, five missing --
// and a status report that lies is worse than no status report.
if ($status) {
    printf("%-12s %-9s %-7s %-22s %s\n", 'TASK', 'SCHEDULE', 'AT', 'LAST RUN', 'STATUS');
    foreach ($tasks as $name => $t) {
        $sched = (string) $t['schedule'];
        $last  = lastRun($name);

        if ($sched === 'off' || $sched === 'disabled' || $sched === '') {
            $state = 'disabled';
        } elseif ($last === 0) {
            $state = 'NEVER RUN';
        } else {
            $limit = ['every' => 900, 'hourly' => 3600,
                      'daily' => 86400, 'weekly' => 604800][$sched] ?? 86400;
            // Twice its own period with no run means it is not happening,
            // which is the question this command exists to answer.
            $state = ($now - $last) > ($limit * 2) ? 'OVERDUE' : 'ok';
        }

        printf("%-12s %-9s %-7s %-22s %s\n",
               $name, $sched, (string) ($t['time'] ?? '-'),
               $last ? gmdate('Y-m-d H:i:s', $last) . 'Z' : '-',
               $state);
    }
    echo PHP_EOL;
    echo 'Scheduler output goes to: ' . SG_LOGS . '/cron.log' . PHP_EOL;
    $live = Scanner::liveScans();
    echo 'Scans running now:        ' . count($live)
       . ($live ? ' (job ' . implode(', ', array_column($live, 'id')) . ')' : '')
       . PHP_EOL;

    /* CUSTOMER SCAN PICKUPS, in the command an operator already runs to ask
     * "is anything happening?".
     *
     * On 8 Nov every customer scan request on a 132-account server was
     * refused for two and a half days and nothing said so anywhere: the
     * pickup took a lock a child process had inherited, returned silently,
     * and exited 0. The two timestamps are printed together because a FRESH
     * attempt beside a STALE check is the signature of exactly that. */
    $att = (int) Database::setting('user_scan_last_attempt', '0');
    $chk = (int) Database::setting('user_scan_last_check', '0');
    $fmt = static function (int $ts): string {
        return $ts > 0 ? gmdate('Y-m-d H:i:s', $ts) . 'Z ('
                         . max(0, time() - $ts) . 's ago)' : 'never';
    };
    echo 'Customer scan pickup:     last attempt ' . $fmt($att) . PHP_EOL;
    echo '                          last run     ' . $fmt($chk) . PHP_EOL;

    $pk = UserScanRequest::pickupState();
    if ($pk['refused']) {
        echo '  *** PICKUPS ARE BEING REFUSED since '
           . gmdate('Y-m-d H:i:s', $pk['since']) . 'Z: '
           . ($pk['reason'] !== '' ? $pk['reason'] : 'the pickup lock is held')
           . PHP_EOL
           . '      Customer scan requests are NOT starting. `serverscrub '
           . 'scan-stop-all` releases a lock held by a running scan.' . PHP_EOL;
    }
    exit(0);
}

// ── Reconcile in-progress scans, before anything is decided ──────────────────
//
// Not a task, and deliberately not governed by scan_schedule: a server whose
// schedule is 'off' is exactly the server where a row stuck at 'running' would
// never be looked at again, and reconciliation used to happen only as a side
// effect of a scan being due. A stuck row refuses every subsequent scan, so on
// the production server the thing that would have cleared it was the thing it
// was blocking.
//
// Bounded and cheap: at most 50 candidate rows and ONE look at the process
// table. Nothing under /home is touched. Silent unless it changed something,
// because the scheduler is silent when idle by design.
if (!$dryRun) {
    try {
        Scanner::reapStaleJobs();
        $pass = Scanner::lastReapPass();
        foreach ($pass['jobs'] as $j) {
            if ($j['action'] === 'left alone') { continue; }
            slog('scan reconcile: job ' . $j['id'] . ' ' . $j['action']
               . ' - ' . $j['reason']);
        }
        if ($pass['error'] !== '') {
            slog('scan reconcile: aborted after ' . $pass['examined']
               . ' job(s) - ' . $pass['error']);
        }
    } catch (Throwable $e) {
        // One failing step must not stop the tick: the tasks below are the
        // product's whole scheduled surface.
        slog('scan reconcile: ERROR ' . $e->getMessage());
        Logger::error('scheduler[reconcile]: ' . $e->getMessage());
    }
}

// JetBackup's local destinations and workspace/downloads folders, read from
// JetBackup at most once a day (cached), on every tick whatever is scheduled,
// so the monitor -- which only reads the cache -- knows them too.
try { TrustedSoftware::dirs(); } catch (Throwable $e) { slog('trusted software: ERROR ' . $e->getMessage()); }

// Once after the upgrade to 4.42.4, on the first tick, whether or not the
// quarantine clean-up is scheduled: held files get deadlines under the rule
// that keeps them for quarantine_retention_days (Quarantine::deadline()).
try {
    $rd = Quarantine::redateHeld();
    if ($rd !== null) { slog('quarantine deadlines redone: ' . $rd['later'] . ' later, ' . $rd['removed'] . ' removed, of ' . $rd['seen']); }
} catch (Throwable $e) { slog('quarantine deadlines: ERROR ' . $e->getMessage()); Logger::error('scheduler[redate]: ' . $e->getMessage()); }

foreach ($tasks as $name => $t) {
    if (sgUninstalling()) { fwrite(STDERR, "scheduler: uninstall started; stopping before $name\n"); break; }
    $due = $force === $name
        ? true
        : ($force === null && isDue($name, $t['schedule'], $now, $t['time'], $t['day']));

    if (!$due) { continue; }

    if ($dryRun) { slog("DUE (dry run): $name [{$t['schedule']}]"); $ran++; continue; }

    slog("running: $name [{$t['schedule']}]");
    try {
        // A task that returns false did NOT do its work and must stay due.
        //
        // This is what stopped the nightly malware scan from ever running. The
        // scan task defers while a backup is in progress -- correctly, since
        // two processes reading the whole filesystem at once is the problem it
        // exists to avoid -- and then returned normally, so markRun() recorded
        // it as having run. A 'daily' task is not due again for 24 hours, so
        // on a server whose JetBackup window covers 02:00 the scan was
        // deferred and marked done every single night, for ever. The deferral
        // was right; counting it as a run was not.
        $outcome = $t['run']();
        if ($outcome === false) {
            slog("  deferred: $name stays due");
            continue;
        }
        markRun($name);
        $ran++;
    } catch (Throwable $e) {
        // One failing task must not prevent the others from running.
        slog("  ERROR in $name: " . $e->getMessage());
        Logger::error("scheduler[$name]: " . $e->getMessage());
    }
}

if ($ran === 0) { exit(0); }   // silent when idle — keeps the cron log readable
slog("done — $ran task(s)");
