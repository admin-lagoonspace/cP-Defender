<?php
/** Real accounts for tests that need one, removed when the test ends. Root only. */

function sg_test_account(string $home = ''): array
{
    static $n = 0;
    $user = 'sgt' . getmypid() . chr(97 + $n++);
    $home = $home !== '' ? $home : '/home/' . $user;
    exec('useradd -M -d ' . escapeshellarg($home) . ' -s /bin/bash ' . $user . ' 2>&1', $o, $rc);
    if ($rc !== 0) { throw new RuntimeException('useradd: ' . implode(' ', $o)); }
    $pw = posix_getpwnam($user);
    mkdir($home, 0711);
    chown($home, $pw['uid']);
    chgrp($home, $pw['gid']);
    register_shutdown_function(function () use ($user, $home) {
        exec('rm -rf ' . escapeshellarg($home) . '; userdel ' . $user . ' 2>/dev/null; groupdel ' . $user . ' 2>/dev/null');
    });
    return ['user' => $user, 'home' => $home, 'uid' => $pw['uid'], 'gid' => $pw['gid']];
}
