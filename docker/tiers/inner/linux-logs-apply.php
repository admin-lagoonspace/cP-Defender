<?php
// SERV-218, inside each distro: what install.sh / uninstall.sh run
// (serverscrub nginx-logs apply|restore), without a whole install.
// php linux-logs-apply.php apply|restore
define('SG_API', true);
require_once '/w/backend/lib/NginxLogOwner.php';
NginxLogOwner::$stateFile = '/root/sg-nginx-logs.json';
$lines = ($argv[1] ?? '') === 'restore' ? NginxLogOwner::restore() : NginxLogOwner::apply()['lines'];
foreach ($lines as $l) { echo '  ', $l, "\n"; }
