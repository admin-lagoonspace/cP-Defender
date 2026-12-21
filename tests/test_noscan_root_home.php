<?php
/**
 * Evidence kept under /root can carry the no-scan marker (Shakaal 1,
 * finding 24, 18 Dec 2026).
 *
 * The marker is honoured only outside every account, and an account is any
 * passwd home with uid > 0. On AlmaLinux/RHEL 8 the system user `operator`
 * (uid 11) has /root as its home, so /root counted as an account and a marked
 * evidence folder under it was scanned anyway. /root is root's own folder:
 * whoever can write there is already root. Real account homes still count.
 */

require_once __DIR__ . '/assert.php';
$ctx = require __DIR__ . '/bootstrap.php';
require_once $ctx['repo'] . '/backend/lib/Heuristics.php';
$t = str_replace('\\', '/', $ctx['sandbox']) . '/nsroot';
@mkdir("$t/ud", 0755, true);
file_put_contents("$t/passwd", "root:x:0:0:root:/root:/bin/bash\noperator:x:11:0:operator:/root:/sbin/nologin\n"
    . "nobody:x:65534:65534::/:/sbin/nologin\nacct:x:1000:1000::/home/acct:/bin/bash\n");
putenv("SG_NOSCAN_PASSWD=$t/passwd"); putenv("SG_NOSCAN_USERDATA=$t/ud");
Heuristics::resetNoScan();
$roots = Heuristics::accountRoots();
t_ok(!in_array('/root', $roots, true), 'EL8\'s operator user does not make /root an account: evidence under /root can be marked');
t_ok(in_array('/home/acct', $roots, true), 'a real account home still counts, so its own marker is still refused');
t_ok(!in_array('/', $roots, true), 'and / is never an account root');
putenv('SG_NOSCAN_PASSWD'); putenv('SG_NOSCAN_USERDATA');
Heuristics::resetNoScan();
