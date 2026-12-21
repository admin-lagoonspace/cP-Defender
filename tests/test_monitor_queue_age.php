<?php
/**
 * SERV-50 R5: the panel says when the monitor is behind.
 *
 * During a 1,914 s update backlog (2026-12-11) the monitor card stayed a green
 * "Scanning" while new files waited minutes to be read. The daemon now
 * publishes the queue depth and the oldest wait every 5 s; the card turns
 * amber "Monitor is behind by N s" past 60 s, and a figure older than 30 s
 * is not believed.
 */
require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];
require_once $repo . '/backend/lib/RealTimeMonitor.php';

$now = 1000000;
Database::setSetting('rt_queue_published_at', (string) ($now - 3));
Database::setSetting('rt_queue_oldest_at', (string) ($now - 95));
t_eq(95, RealTimeMonitor::queueOldestAge($now), 'a file queued 95 s ago, freshly published: behind by 95 s');
Database::setSetting('rt_queue_oldest_at', '0');
t_eq(0, RealTimeMonitor::queueOldestAge($now), 'an empty queue is 0, not unknown');
Database::setSetting('rt_queue_published_at', (string) ($now - 31));
t_eq(null, RealTimeMonitor::queueOldestAge($now), 'a figure the daemon has not refreshed for 31 s is not known, never shown as current');

$js = t_js($repo . '/frontend/js/app.js');
$lab = t_fn_body($js, 'scanStateLabel');
t_contains($lab, "'Monitor is behind by '", 'the monitor card says how far behind it is');
t_contains($lab, 'Number(d.queue_oldest_age) > 60', 'from one minute of waiting');
t_contains($lab, "'badge-amber'", 'in amber');
t_contains(t_fn_body($js, 'startMonitorPolling'), '10000', 'and the card refreshes at least every 10 s');
$py = (string) file_get_contents($repo . '/backend/daemon/monitor.py');
t_contains($py, "db_set(conn, 'rt_queue_oldest_at'", 'the daemon publishes the oldest wait it is judged on');
