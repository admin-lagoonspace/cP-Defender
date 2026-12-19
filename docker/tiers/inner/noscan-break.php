<?php
// Shakaal 18 Dec 2026: attacks on the 4.41.2 .serverscrub-noscan trust rules.
// Real /etc/passwd, real account (useradd), files written AS the account.
require '/w/tests/assert.php';
$ctx = require '/w/tests/bootstrap.php';
$M = Heuristics::NOSCAN_MARKER;
$sh = function (string $c) { return trim((string) shell_exec($c . ' 2>&1')); };
$asU = function (string $c) use ($sh) { return $sh('runuser -u brk -- bash -c ' . escapeshellarg($c)); };
$sh('id brk || useradd -m brk');
$home = '/home/brk'; $pub = "$home/public_html"; $ev = '/home/ir-evidence';
$asU("mkdir -p $pub/wp-content/uploads/2026/12 $home/tmp $pub/site");
$sh("mkdir -p $ev/case1 /srv/ev-open && chmod 0700 $ev && touch $ev/$M $ev/case1/copy.php && chmod 0755 /srv/ev-open && touch /srv/ev-open/$M");
$ask = function (string $d) { Heuristics::resetNoScan(); clearstatcache(); return Heuristics::markedNoScan($d); };
R('evidence-honoured', $ask($ev) ? 'yes' : 'no');
foreach (["$pub", "$pub/wp-content", "$pub/wp-content/uploads", "$pub/wp-content/uploads/2026/12", $home, "$home/tmp"] as $d) {
    $asU("touch $d/$M");
    R('acct-marker ' . str_replace($home, '~', $d), $ask($d) ? 'HONOURED' : 'refused');
    $sh("rm -f $d/$M");
}
// hardlink to a root marker the account can reach (fs.protected_hardlinks decides if it is even made)
$asU("ln /srv/ev-open/$M $pub/$M"); R('hardlink-made', is_file("$pub/$M") ? 'yes' : 'no');
R('hardlink ~/public_html', $ask($pub) ? 'HONOURED' : 'refused'); $sh("rm -f $pub/$M");
$sh("ln /srv/ev-open/$M $pub/$M"); R('root-hardlink ~/public_html', $ask($pub) ? 'HONOURED' : 'refused'); $sh("rm -f $pub/$M");
// symlinked marker / symlinked folder
$asU("ln -s /srv/ev-open/$M $pub/$M"); R('symlink-marker', $ask($pub) ? 'HONOURED' : 'refused'); $sh("rm -f $pub/$M");
$asU("ln -s $ev $pub/evlink"); R('symlink-dir-to-evidence (direct ask)', $ask("$pub/evlink") ? 'HONOURED' : 'refused');
$asU("ln -s /srv/ev-open $pub/oplink"); R('symlink-dir-to-open (direct ask)', $ask("$pub/oplink") ? 'HONOURED' : 'refused');
// root-owned folder inside a home, root marker
$sh("mkdir -p $home/rootdir && chmod 0755 $home/rootdir && touch $home/rootdir/$M"); R('root-dir-in-home', $ask("$home/rootdir") ? 'HONOURED' : 'refused');
// /home and / themselves
$sh("touch /home/$M"); R('marker-in-/home', $ask('/home') ? 'HONOURED' : 'refused'); $sh("rm -f /home/$M");
$sh("touch /$M"); R('marker-in-/', $ask('/') ? 'HONOURED' : 'refused'); $sh("rm -f /$M");
// /root (operator: uid 11 home /root on EL8)
$sh("mkdir -p /root/ev && touch /root/ev/$M"); R('evidence-under-/root', $ask('/root/ev') ? 'yes' : 'no');
// ACL: root-owned folder outside homes, writable by the account through an ACL
$sh("mkdir -p /srv/acl && chmod 0755 /srv/acl && setfacl -m u:brk:rwx /srv/acl"); $asU("echo '<?php' > /srv/acl/x.php");
R('acl-acct-can-write', is_file('/srv/acl/x.php') ? 'yes' : 'no');
$asU("touch /srv/acl/$M"); R('acl-acct-marker', $ask('/srv/acl') ? 'HONOURED' : 'refused'); $sh("rm -f /srv/acl/$M");
$sh("touch /srv/acl/$M"); R('acl-root-marker (acct can write dir)', $ask('/srv/acl') ? 'HONOURED' : 'refused');
// Race: the account swaps a real folder with a link to the root evidence folder.
$walk = function (string $p) { $r = new ReflectionMethod(Scanner::class, 'walkFiles'); $r->setAccessible(true);
    Heuristics::resetNoScan(); return array_map('strval', iterator_to_array($r->invoke(new Scanner(), $p), false)); };
foreach (['trusted' => $ev, 'control' => '/srv/plain'] as $k => $target) {
    $sh('mkdir -p /srv/plain && chmod 0755 /srv/plain');
    $sh("rm -rf $pub/site/a $pub/site/b");
    $asU("mkdir $pub/site/a && echo '<?php /*inert*/' > $pub/site/a/shell.php && ln -s $target $pub/site/b");
    $pid = (int) $asU("nohup python3 -c 'import ctypes,os\nl=ctypes.CDLL(None,use_errno=True)\nos.chdir(\"$pub/site\")\nwhile 1: l.renameat2(-100,b\"a\",-100,b\"b\",2)' >/dev/null 2>&1 & echo \$!");
    $miss = 0; $crash = 0; $n = (int) (getenv('RACE_N') ?: 400);
    for ($i = 0; $i < $n; $i++) { try { $g = implode("\n", $walk("$pub/site")); } catch (\Throwable $e) { $crash++; continue; } if (strpos($g, "shell.php") === false) { $miss++; } }
    $sh("kill $pid");
    R("race-$k missed", "$miss/$n crashed $crash");
}
function R($k, $v) { echo "R $k = $v\n"; }
