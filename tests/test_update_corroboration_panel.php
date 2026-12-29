<?php
/**
 * The panel must distinguish "no newer version" from "could not find out".
 *
 * Reported symptom (2026-11-23): the updater printed "Already up to date —
 * v4.37.7" minutes after v4.37.8 was published. The panel reads the same
 * channels through this class and would have agreed, because both mitigations
 * that were supposed to prevent it fail on the GitHub channel, as measured
 * that day:
 *
 *   - ?cb= is not part of raw.githubusercontent.com's cache key. Same object,
 *     two consecutive requests: plain -> X-Cache: MISS, ?cb=... -> X-Cache:
 *     HIT, identical ETag "f7a7cab...". The branch path carries max-age=300.
 *   - .../main/latest/VERSION is a 404, so channelManifest()'s cross-check --
 *     written specifically to catch a cached manifest -- has never been able
 *     to fire on the channel that is now the only working one.
 *
 * So the class could only ever read sources that might be five minutes old,
 * and it recorded the result as fact. Three states are now recorded: a newer
 * version is available, the install is CONFIRMED current, and the check could
 * not be corroborated. The third one is the one that was being rounded down.
 *
 * SERV-250: serverscrub.com/releases is now the ONLY channel. The GitHub raw
 * channel, its tag listing and the tag-path manifests are gone, so the cases
 * that exercised them are gone too; what is left is the same three states,
 * corroborated the way a file channel can be -- latest/VERSION read out of the
 * extracted build, and the per-build v<ver>/latest.json it names. The
 * two-channel "lagging mirror" cases went with the second channel.
 *
 * The fetcher seam feeds the real fetchManifest()/channelManifest(); these are
 * not text assertions about the class, except where the defect was structural.
 */

require_once __DIR__ . '/assert.php';
$ctx  = require __DIR__ . '/bootstrap.php';
$repo = $ctx['repo'];

$CDN = 'https://cdn.example/releases';
putenv('SG_CDN_BASE=' . $CDN);

$seen = [];

$manifest = function (string $ver, string $sha, string $base): string {
    return json_encode([
        'version' => $ver,
        'url'     => $base . '/dist/serverscrub-' . $ver . '.zip',
        'sha256'  => $sha,
        'notes'   => 'https://notes/' . $ver,
    ]);
};

$fetcher = function (array $fixtures) use (&$seen) {
    $seen = [];
    UpdateChecker::setFetcherForTests(
        function (string $url, array $headers) use ($fixtures, &$seen): ?string {
            $seen[] = $url;
            $bare = explode('?', $url)[0];
            return array_key_exists($bare, $fixtures) ? $fixtures[$bare] : null;
        }
    );
};

$resolve = function (array $fixtures) use ($fetcher): ?array {
    $fetcher($fixtures);
    $m = (function () {
        $r = new ReflectionMethod('UpdateChecker', 'fetchManifest');
        if (PHP_VERSION_ID < 80100) { $r->setAccessible(true); }
        return $r->invoke(null);
    })();
    UpdateChecker::setFetcherForTests(null);
    return $m;
};

$bare = function () use (&$seen): array {
    return array_map(function ($u) { return explode('?', $u)[0]; }, $seen);
};
$offHost = function () use (&$seen, $CDN): array {
    return array_values(array_filter($seen, function ($u) use ($CDN) {
        return strpos($u, $CDN . '/') !== 0;
    }));
};

// ── THE REPORTED INCIDENT, on the one channel left ──────────────────────────
//
// The manifest is a cached 4.37.7 while the extracted build already is 4.37.8.
$m = $resolve([
    $CDN . '/latest.json'         => $manifest('4.37.7', str_repeat('a', 64), $CDN),
    $CDN . '/latest/VERSION'      => "4.37.8\n",
    $CDN . '/v4.37.8/latest.json' => $manifest('4.37.8', str_repeat('d', 64), $CDN),
]);
t_eq('4.37.8', $m['version'] ?? null,
     'THE REPORTED INCIDENT: a manifest cached at 4.37.7 beside a deployed '
   . '4.37.8 tree resolves to 4.37.8, so the panel raises the notification '
   . 'instead of showing a clean dot');
t_eq(str_repeat('d', 64), $m['sha256'] ?? null,
     'and carries the checksum from the per-build manifest -- the cached '
   . 'manifest describes the 4.37.7 zip');
t_eq(true, !empty($m['_corroborated']),
     'and the answer is marked corroborated, which is what permits the panel '
   . 'to state a patch level as fact');
t_eq($CDN . '/v4.37.8/latest.json', (string)($m['_source'] ?? ''),
     'naming the url that confirmed it, so an operator can recheck by hand');

// ── SERV-250: NOTHING OFF serverscrub.com IS ASKED ─────────────────────────
t_eq([], $offHost(),
     'SERV-250: every request the update check makes is to the release host; '
   . 'a request to GitHub (raw or the tags api) here is a download channel '
   . 'that was supposed to be removed');
$m = $resolve([]);
t_eq([], $offHost(),
     'and that holds when the release host does not answer at all: there is '
   . 'no fallback host to quietly fall through to');
t_eq(null, $m,
     'NO CHANNEL REACHABLE: null, so checkForUpdates keeps its cached state '
   . 'instead of inventing one');

// ── NO IMMUTABLE SOURCE: labelled, not asserted ─────────────────────────────
$m = $resolve([
    $CDN . '/latest.json' => $manifest('4.37.7', str_repeat('a', 64), $CDN),
]);
t_eq('4.37.7', $m['version'] ?? null,
     'NO IMMUTABLE SOURCE: the manifest answer still stands -- a server with '
   . 'no latest/ tree to read must still get an answer');
t_eq(false, !empty($m['_corroborated']),
     'but it is NOT corroborated, so nothing may present it as a confirmed '
   . 'patch level');
t_ok(in_array($CDN . '/latest/VERSION', $bare(), true),
     'the latest/VERSION cross-check is attempted, and its 404 is not read '
   . 'as a cross-check that passed');

// ── THE TAUTOLOGY: a pinned manifest may not corroborate ITSELF ───────────
//
// Shakaal's blocker, 2026-11-23. v<X>/latest.json proves version X exists,
// never that it is the newest, and cdn-sync.sh retains old v<ver>/ folders --
// the mirror frozen at 4.37.0 served v4.37.0/latest.json perfectly well.
$m = $resolve([
    $CDN . '/latest.json'         => $manifest('4.37.0', str_repeat('b', 64), $CDN),
    $CDN . '/v4.37.0/latest.json' => $manifest('4.37.0', str_repeat('b', 64), $CDN),
]);
t_eq(false, !empty($m['_corroborated']),
     'THE TAUTOLOGY: the retained per-build manifest for the version in hand '
   . 'does not corroborate the answer; the frozen CDN served exactly this and '
   . 'was nine releases behind for a month');

// ── A deployed tree with no per-build manifest ──────────────────────────────
$m = $resolve([
    $CDN . '/latest.json'    => $manifest('4.37.7', str_repeat('a', 64), $CDN),
    $CDN . '/latest/VERSION' => "4.37.8\n",
]);
t_eq('4.37.8', $m['version'] ?? null,
     'A TREE AHEAD OF THE MANIFEST still moves the answer forward');
t_eq('', (string)($m['sha256'] ?? ''),
     'but with no checksum: the cached manifest\'s sha256 describes another '
   . 'build, and an unverified download must not look like a verified one');

// ── CONFIRMED CURRENT ───────────────────────────────────────────────────────
$m = $resolve([
    $CDN . '/latest.json'    => $manifest('4.37.9', str_repeat('e', 64), $CDN),
    $CDN . '/latest/VERSION' => "4.37.9\n",
]);
t_eq('4.37.9', $m['version'] ?? null, 'CONFIRMED CURRENT: the version does not move');
t_eq(true, !empty($m['_corroborated']),
     'and it is confirmed against latest/VERSION, read out of the build itself');

// ── THE THREE STATES, as the panel receives them ────────────────────────────
$check = function (array $fixtures) use ($fetcher) {
    $fetcher($fixtures);
    $r = UpdateChecker::checkForUpdates();
    UpdateChecker::setFetcherForTests(null);
    return $r;
};

$cur = defined('SG_VERSION') ? SG_VERSION : '0.0.0';

// 1. A newer version is available.
$s = $check([
    $CDN . '/latest.json'        => $manifest('99.0.0', str_repeat('a', 64), $CDN),
    $CDN . '/latest/VERSION'     => "99.0.0\n",
]);
t_eq(true, (bool)$s['update_available'], 'STATE 1: a newer version is available');
t_eq(true, (bool)$s['corroborated'], 'confirmed against the deployed tree');
t_eq('', (string)$s['uncorroborated_note'], 'so there is nothing to hedge');

// 2. Confirmed current.
$s = $check([
    $CDN . '/latest.json'    => $manifest($cur, str_repeat('a', 64), $CDN),
    $CDN . '/latest/VERSION' => $cur . "\n",
]);
t_eq(false, (bool)$s['update_available'], 'STATE 2: no newer version');
t_eq(true, (bool)$s['corroborated'],
     'and it is CONFIRMED, against a reading a cache cannot fake');
t_eq('', (string)$s['uncorroborated_note'], 'so the panel shows no notice');
t_eq('', (string)$s['check_error'], 'and no error');

// 3. Could not be corroborated.
$s = $check([
    $CDN . '/latest.json' => $manifest($cur, str_repeat('a', 64), $CDN),
]);
t_eq(false, (bool)$s['update_available'], 'STATE 3: no newer version seen');
t_eq(false, (bool)$s['corroborated'],
     'but the reading is not confirmed -- this is the state that was being '
   . 'rendered identically to state 2, which is how a server a version behind '
   . 'showed a clean dot');
t_ok(strpos($s['uncorroborated_note'], '5 minutes') !== false,
     'and the note says how stale the evidence can be, in minutes');
t_ok(strpos($s['uncorroborated_note'], $CDN) !== false,
     'naming the channel the answer came from');
t_eq('', (string)$s['check_error'],
     'check_error stays empty: the scheduler SKIPS the automatic update when '
   . 'that setting is non-empty, and an uncorroborated check is not a reason '
   . 'to stop applying an update that was found');

// ── And the tautology, all the way through to the panel ──────────────────
$s = $check([
    $CDN . '/latest.json'              => $manifest($cur, str_repeat('a', 64), $CDN),
    $CDN . '/v' . $cur . '/latest.json' => $manifest($cur, str_repeat('a', 64), $CDN),
]);
t_eq(false, (bool)$s['corroborated'],
     'THROUGH TO THE PANEL: a pinned manifest for the version the manifest '
   . 'already named leaves the check uncorroborated');
t_ok((string)$s['uncorroborated_note'] !== '',
     'and the note is NOT empty, so #dash-update-error shows rather than the '
   . 'dashboard collapsing back to two states in the one case the third was '
   . 'added for');

// ── The dashboard actually renders all of it ────────────────────────────────
//
// STRUCTURAL ON PURPOSE. app.js has set #dash-update-error since the
// unreachable-channel fix and NO ELEMENT WITH THAT ID EXISTED in index.html,
// so getElementById returned null, the branch did nothing, and a server that
// had not reached a release channel for weeks looked exactly like a patched
// one. A behavioural assertion cannot see that; the element either is in the
// markup or it is not.
$html = file_get_contents($repo . '/frontend/index.html');
t_contains($html, 'id="dash-update-error"',
     'THE MISSING ELEMENT: #dash-update-error exists in the dashboard markup. '
   . 'app.js has written to it for releases and it was never there');
t_contains($html, 'id="dash-mirror-lag"',
     'and #dash-mirror-lag exists for the release-mirror warning');

$js = t_js($repo . '/frontend/js/app.js');
$fn = t_fn_body($js, 'checkForUpdates');
t_contains($fn, 'uncorroborated_note',
     'the dashboard shows the uncorroborated note, so state 3 is visible');
t_contains($fn, 'mirror_lag',
     'and the mirror-lag warning, so a release that was never mirrored is '
   . 'visible to a human');
t_contains($fn, "d.corroborated === false",
     'and it tests corroborated explicitly against false rather than for '
   . 'truthiness, so an older backend that sends neither key cannot be read '
   . 'as "uncorroborated" and start hedging every check');
