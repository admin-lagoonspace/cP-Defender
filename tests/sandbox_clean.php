<?php
/**
 * Remove a test sandbox without ever touching anything outside it.
 *
 * The old clean-ups (tests/run.php, tests/bootstrap.php) did chmod 0600 on
 * every entry before unlinking it. chmod follows symlinks. A test leaves links
 * to system folders in its sandbox on purpose (test_serv88_panels_and_links:
 * a link to /var), so at the end of every full run on a real host /var became
 * 0600. sshd's unprivileged child could no longer reach /var/empty/sshd, and
 * every new SSH connection closed after KEXINIT: testlinux was lost twice
 * (19 Dec 2026). Docker hid it, because its containers are thrown away.
 *
 * Rules: a link is unlinked and never followed, chmod'ed or descended into.
 * Nothing whose realpath is outside the sandbox is changed. A file with more
 * than one hard link is unlinked but not chmod'ed (the mode is the inode's).
 */
function sg_sandbox_clean(string $root): void
{
    clearstatcache();
    if (is_link($root)) { @unlink($root); return; }
    $top = realpath($root);
    if ($top === false || !is_dir($top)) { return; }
    $top = rtrim(str_replace('\\', '/', $top), '/');
    if ($top === '' || substr_count($top, '/') < 2) { return; }          // never /, /tmp, C:/x
    $inside = function (string $p) use ($top): bool {
        $r = realpath($p);
        return $r !== false && strpos(rtrim(str_replace('\\', '/', $r), '/') . '/', $top . '/') === 0;
    };
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($top, FilesystemIterator::SKIP_DOTS),     // no FOLLOW_SYMLINKS
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $f) {
        $p = $f->getPathname();
        if (is_link($p)) {
            if (!@unlink($p)) { @rmdir($p); }                // a Windows directory link needs rmdir
            continue;
        }
        if (!$inside($p)) { continue; }                      // refuse: not ours
        if (is_dir($p)) {
            @chmod($p, 0700);
            @rmdir($p);
        } else {
            $st = @lstat($p);
            if ($st !== false && (int) $st['nlink'] <= 1) { @chmod($p, 0600); }
            @unlink($p);
        }
    }
    @chmod($top, 0700);
    @rmdir($top);
}
