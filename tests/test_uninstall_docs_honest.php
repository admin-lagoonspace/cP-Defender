<?php
/**
 * The KB and wiki describe what uninstall and the firewall actually do.
 *
 * Dr. Dang's review of the 4.37.9 tree (marketing/FACTS.md #6-#8, #22, #23)
 * found the install docs contradicting the code in ways an operator would act
 * on:
 *
 *   - "removes everything, including ... anything held in quarantine".
 *     uninstall.sh has no step that removes a quarantine directory. The
 *     default one, /home/.serverscrub/quarantine, stays on disk; the database
 *     under /usr/local/serverscrub goes, and with it the only record of where
 *     each .quarantine file came from. An operator who believed the docs would
 *     not back up the database, and would be left with files nothing can put
 *     back.
 *   - "The ServerScrub firewall rules -- only ours ... removed". With CSF,
 *     FirewallEngine::teardown() has no csf case and uninstall.sh never edits
 *     csf.deny, so every "ServerScrub" entry, permanent blocks included, stays.
 *   - The wiki's path table put the quarantine under /usr/local/serverscrub/,
 *     which is false on every fresh install.
 *   - "Uses CSF ... otherwise manages nftables or iptables directly". On cPanel
 *     without CSF the installer adds cpanel-csf in TESTING mode, so nothing is
 *     enforced until the operator switches it live.
 *
 * website/*.html carries the same claims; that copy is corrected on top of the
 * redesign separately and is not asserted here.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$docs = [
    'KB-install-uninstall.md' => (string) file_get_contents($repo . '/docs/KB-install-uninstall.md'),
    'WIKI-Installation.md'    => (string) file_get_contents($repo . '/docs/WIKI-Installation.md'),
];

// The uninstall section, from its heading to the next "## ".
$uninstall = function (string $md): string {
    $a = strpos($md, "## Uninstalling");
    if ($a === false) { return ''; }
    $b = strpos($md, "\n## ", $a + 5);
    return substr($md, $a, $b === false ? null : $b - $a);
};

foreach ($docs as $name => $md) {
    // Whitespace collapsed, so a phrase that wraps across lines still matches.
    $u = preg_replace('/\s+/', ' ', $uninstall($md));
    t_ok($u !== '', "$name has an uninstall section");

    t_ok(stripos($u, 'removes everything') === false,
         "$name no longer says uninstall removes everything -- the quarantine stays");
    t_ok(!preg_match('/quarantine directory\s+wherever it lives/i', $u),
         "$name does not list the quarantine among what is removed");

    // R11a/b/c, all three, in every uninstall description.
    t_contains($u, 'left on disk', "$name says the quarantine is left on disk (R11a)");
    t_contains($u, '/home/.serverscrub/quarantine', "$name names the default location (R11a)");
    t_ok(strpos($u, 'serverscrub quarantine status') !== false
         || strpos($md, 'serverscrub quarantine status') !== false,
         "$name points at `serverscrub quarantine status` for the real location");
    t_contains($u, 'can no longer restore',
         "$name says quarantined files cannot be restored once the database is gone (R11b)");
    t_contains($u, 'cp -a /usr/local/serverscrub/database',
         "$name gives the database backup command (R11c)");
    t_contains($u, 'before** uninstalling', "$name says to back up BEFORE uninstalling (R11c)");

    // R9: CSF blocks stay, with a safe way to find and remove them.
    t_contains($u, 'grep ServerScrub /etc/csf/csf.deny', "$name says how to list the csf.deny entries left behind");
    t_contains($u, 'csf -dr', "$name says how to remove one");
    t_ok(!preg_match('/sed\s+-i[^\n]*csf\.deny/', $u),
         "$name offers no bulk edit of a live csf.deny");
    t_ok(!preg_match('/only ours; anything belonging to CSF/', $u),
         "$name no longer claims CSF-held blocks are removed");
    t_contains($u, 'Without CSF', "$name qualifies the table/chain removal with \"without CSF\" (R7)");

    // R3 of the CSF spec: the firewall row says what happens on cPanel.
    t_contains($md, 'cpanel-csf', "$name says the installer adds cpanel-csf on cPanel without CSF");
    t_contains($md, 'TESTING mode', "$name says it is left in TESTING mode");
    t_contains($md, '--no-csf', "$name says how to decline it");
    t_ok(!preg_match('/otherwise manages nftables or iptables directly/', $md),
         "$name no longer says it simply falls back to nftables/iptables");

    t_ok(stripos($md, 'malscan_quarantine') === false, "$name names no path this product does not use (R10)");
    t_ok(!preg_match('/reconcil\w*[^.\n]*cphulk|cphulk[^.\n]*(reconcil|duplicat)/i', $md),
         "$name makes no cPHulk reconciliation claim (R1)");
}

// R13: the wiki's path table.
$wiki = $docs['WIKI-Installation.md'];
t_ok(!preg_match('/^\|\s*`\/usr\/local\/serverscrub\/`\s*\|[^\n]*quarantine/mi', $wiki),
     'the wiki path table no longer puts the quarantine under /usr/local/serverscrub/');
t_ok(preg_match('/^\|\s*`\/home\/\.serverscrub\/quarantine\/`/m', $wiki) === 1,
     'and lists /home/.serverscrub/quarantine/ as the default, matching the KB');

// The uninstaller's own header comment said it removed the quarantine.
$un = t_shell($repo . '/uninstall.sh');
$head = implode("\n", array_slice(explode("\n", (string) file_get_contents($repo . '/uninstall.sh')), 0, 10));
t_ok(stripos($head, 'logs, quarantine') === false,
     'uninstall.sh\'s header no longer lists the quarantine among what it removes');
// SERV-10: since 4.40 uninstall.sh asks, and deletes the quarantine only on
// --delete-quarantine or a typed "delete"; the docs now say exactly that, so
// what is pinned is the default: kept, and the list of original paths.
t_contains($un, 'QUARANTINE_ACTION="keep"', 'uninstall.sh keeps the quarantine unless told otherwise -- the docs\' "left on disk" depends on it');
t_contains($un, 'serverscrub-quarantine-originals-', 'and writes the list of original paths the docs point at');
foreach ($docs as $name => $md) {
    $flat = preg_replace('/\s+/', ' ', $md);
    t_contains($flat, '--delete-quarantine', "$name says how the quarantine can be deleted, as uninstall.sh now offers");
    t_contains($flat, 'serverscrub-quarantine-originals-', "$name names the list of original paths written to /root");
    t_ok(stripos($flat, 'cannot be worked out from the file names') === false,
         "$name no longer says original locations are lost: uninstall.sh writes them down");
    t_ok(stripos($flat, 'does not ask for confirmation') === false, "$name no longer says uninstall never asks: it asks about the quarantine");
}

// Shakaal finding 7: the manifest sentence below "What is left in place" said
// the uninstaller "removes exactly what was added and nothing else", while the
// list above it says cpanel-csf, which the installer added, is left.
foreach ($docs as $name => $md) {
    $flat = preg_replace('/\s+/', ' ', $md);
    t_ok(stripos($flat, 'removes exactly what was added and nothing else.') === false,
         "$name no longer claims uninstall removes exactly what was added");
    t_contains($flat, 'except for what is listed under "What is left in place"',
         "$name points the manifest sentence at its exceptions");
}
