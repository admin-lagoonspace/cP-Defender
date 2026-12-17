<?php
// The scanner and the monitor skip the same trees: /home/virtfs is cPanel's
// per-user jail mirror of system folders, and a quarantine through it moves
// the real file. See tests/test_monitor_virtfs.py.
require_once __DIR__ . '/assert.php';
require __DIR__ . '/bootstrap.php';
t_ok(Heuristics::isExcluded('/home/virtfs/srvacct/usr/local/backuply/license.php'), 'virtfs mirror of a system file is excluded');
t_ok(Heuristics::isExcluded('/home2/virtfs/u/usr/local/x.php'), 'on any /homeN volume');
t_ok(!Heuristics::isExcluded('/home/alice/public_html/virtfs/index.php'), 'a customer folder that happens to be called virtfs is not');
t_ok(!Heuristics::isExcluded('/home/virtfsuser/public_html/a.php'), 'nor an account whose name starts with virtfs');
