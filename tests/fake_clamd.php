<?php
/**
 * Start tests/fake_clamd.py for a failure test, and change its rules.
 * See fake_clamd.py for what the rules mean. Linux only.
 */

/** @return string the socket */
function fake_clamd_start(string $dir, array $rules): string
{
    @mkdir($dir, 0755, true);
    fake_clamd_rules($dir, $rules);
    $sock = $dir . '/fake-clamd.sock';
    @unlink($sock);
    $pid = (int) shell_exec('python3 ' . escapeshellarg(__DIR__ . '/fake_clamd.py') . ' ' . escapeshellarg($sock) . ' '
                          . escapeshellarg($dir . '/fake-clamd.json') . ' >/dev/null 2>&1 & echo $!');
    register_shutdown_function(function () use ($pid) { if ($pid > 0) { posix_kill($pid, SIGTERM); } });
    for ($i = 0; $i < 100 && !file_exists($sock); $i++) { usleep(50000); }
    return $sock;
}

function fake_clamd_rules(string $dir, array $rules): void
{
    file_put_contents($dir . '/fake-clamd.json', json_encode((object) $rules));
}

/**
 * A clamscan stand-in body that reads each descriptor it is handed:
 * EICAR (the test file) is found as ClamAV finds it, and $rules is a shell
 * `case` over the CONTENT, given $t (the /dev/fd/N) and $c (its first bytes).
 */
function fake_clamscan(string $path, string $rules, string $pre = ''): string
{
    file_put_contents($path, "#!/bin/sh\nfor a; do case \$a in --file-list=*) l=\${a#--file-list=};; esac; done\n" . $pre
        . "while read -r t; do c=\$(head -c 4096 \"\$t\" 2>/dev/null)\n"
        . "case \$c in *EICAR-STANDARD-ANTIVIRUS-TEST-FILE*) echo \"\$t: Eicar-Test-Signature FOUND\"; v=1; continue;; esac\n"
        . $rules . "\ndone < \"\$l\"\nexit \${v:-0}\n");
    chmod($path, 0755);
    return $path;
}
