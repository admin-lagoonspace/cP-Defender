#!/usr/bin/env python3
"""The marketing site: one canonical https://www host, never at the CDN's expense.

What was wrong (2026-11-23):

  * The install command on index.html and install.html was
    bash <(curl -fsSL https://serverscrub.com/serverscrub/code/get.sh). On the
    CDN host /serverscrub/ is shadowed by the plugin's own global Alias, so
    that URL 404s: the site told every prospective customer to run a command
    that fails. The live bootstrap is /releases/get.sh.
  * deploy-site.sh chowned four pages by name and missed status.html, so the
    release dashboard stayed root-owned after every deploy.
  * features.html said "Fifteen modules" over sixteen cards, the index said
    "15+", and the WAF copy said "see what was blocked" about a WAF that can
    run in DetectionOnly -- the same false claim that once wrote
    action = 'block' on 148,551 events that were never blocked.
  * Nothing sent visitors to one canonical address. Adding that is the risky
    part: the same docroot is the update CDN, and UpdateChecker.php takes the
    status from the FIRST response line and accepts only 200. A 301 in front
    of /releases/latest.json makes every installed panel report the manifest
    unreadable and silently stop seeing updates.

So the redirect rules live in a marked .htaccess block that exempts /releases/
on both schemes and hosts, and the merge that installs it must never clobber
cPanel's own rules. The merge is executed for real here against temporary
files; the Apache behaviour of the rules themselves needs a real httpd and is
Shakaal's docker check, not something this file can claim.

Run by tests/run.php alongside the PHP suite.
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
SITE = os.path.join(REPO, 'website')
DEPLOY = os.path.join(REPO, 'scripts', 'deploy-site.sh')
CHECK = os.path.join(SITE, 'check-site.py')
PAGES = ['index.html', 'features.html', 'pricing.html', 'install.html', 'status.html',
         'replacing-cxs-and-osm.html']

_passed = 0
_failed = 0


def ok(cond, what):
    global _passed, _failed
    if cond:
        _passed += 1
        print('PASS ' + what)
    else:
        _failed += 1
        print('FAIL ' + what)


def eq(expected, actual, what):
    ok(expected == actual, what + ('' if expected == actual
                                   else '  (expected %r, got %r)' % (expected, actual)))


def read(path, mode='r'):
    if 'b' in mode:
        with open(path, 'rb') as fh:
            return fh.read()
    with open(path, encoding='utf-8') as fh:
        return fh.read()


HTML = {p: read(os.path.join(SITE, p)) for p in PAGES}
DEP = read(DEPLOY)
HT = read(os.path.join(SITE, 'htaccess.site'))

# ── 1. The validator passes the real site ─────────────────────────────────────
r = subprocess.run([sys.executable, CHECK], stdout=subprocess.PIPE,
                   stderr=subprocess.STDOUT, universal_newlines=True)
eq(0, r.returncode, 'check-site.py passes the site as shipped')
if r.returncode:
    print(r.stdout)

# ── 2. ...and fails on each seeded defect, one at a time ──────────────────────
#
# A validator that passes everything proves nothing. Each defect below is one
# the redesign rules exist to stop, applied to a throwaway copy.


def seeded(label, page, mutate, target='page', expect=None):
    # `expect` is the message the defect must produce. Any edit to site.css also
    # makes every page's ?v= stale, so a css seed without it would fail for that
    # reason and prove nothing about the rule it was written for.
    assert target != 'css' or expect, 'a css seed must name its message: ' + label
    d = tempfile.mkdtemp(prefix='ss-site-')
    try:
        w = os.path.join(d, 'website')
        shutil.copytree(SITE, w)
        dep = os.path.join(d, 'deploy-site.sh')
        shutil.copy(DEPLOY, dep)
        path = {'page': os.path.join(w, page or ''), 'deploy': dep,
                'css': os.path.join(w, 'assets', 'css', 'site.css'),
                'ht': os.path.join(w, 'htaccess.site')}[target]
        src = read(path)
        new = mutate(src)
        assert new != src, 'seed for "%s" did not change anything' % label
        with open(path, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(new)
        env = dict(os.environ, SS_DEPLOY_SCRIPT=dep)
        rr = subprocess.run([sys.executable, os.path.join(w, 'check-site.py')],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True, env=env)
        ok(rr.returncode != 0 and (expect is None or expect in rr.stdout),
           'check-site.py FAILS on: ' + label + ('' if expect is None else ', saying why'))
    finally:
        shutil.rmtree(d, ignore_errors=True)


seeded('a page with its canonical link removed', 'pricing.html',
       lambda s: re.sub(r'<link rel="canonical"[^>]*>\n', '', s))
seeded('a canonical on the apex instead of www', 'install.html',
       lambda s: s.replace('href="https://www.serverscrub.com/install.html"',
                           'href="https://serverscrub.com/install.html"', 1))
seeded('a style="x" attribute', 'index.html',
       lambda s: s.replace('<main id="main">', '<main id="main" style="x">'))
seeded('a Google Fonts stylesheet', 'features.html',
       lambda s: s.replace('</head>', '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">\n</head>'))
seeded('a reference to logo.png', 'index.html',
       lambda s: s.replace('/assets/img/logo.svg', '/assets/img/logo.png', 1))
seeded('the dead /serverscrub/code/ install URL', 'install.html',
       lambda s: s.replace('https://serverscrub.com/releases/get.sh',
                           'https://serverscrub.com/serverscrub/code/get.sh', 1))
seeded('a second <h1>', 'pricing.html',
       lambda s: s.replace('<h2>Included</h2>', '<h1>Included</h1>'))
seeded('a skipped heading level (h1 -> h3)', 'install.html',
       lambda s: s.replace('<h2>Before you start</h2>', '<h3>Before you start</h3>'))
seeded('an asset removed from the deploy ASSETS array', None,
       lambda s: s.replace('  assets/img/logo.svg\n', ''), target='deploy')
seeded('a hex colour outside the :root tokens', None,
       lambda s: s + '\n.x { color: #ff0000; }\n', target='css',
       expect='hex colour #ff0000 outside the :root tokens')
for lbl, rule in (('mint as text', '.x { color: var(--mint); }'),
                  ('mint as a status', '.st-ok { background: var( --mint-2 ); }'),
                  ('mint as button text', '.btn-signal { color: var(--mint); }'),
                  ('mint on part of a button', '.btn-signal span { background: var(--mint); }'),
                  ('mint on a selector listed beside the button', '.x, .btn-signal { background: var(--mint); }'),
                  ('mint inside a media query', '@media (min-width: 1px) { .x { background: var(--mint); } }'),
                  ('mint under another token name', ':root { --y: var(--mint); }')):
    seeded(lbl, None, lambda s, rule=rule: s + '\n' + rule + '\n', target='css',
           expect='mint outside the .btn-signal fill')
VERSIONED = ('assets/css/site.css', 'assets/img/favicon.svg', 'assets/img/favicon.png',
             'assets/img/icon-180.png', 'assets/img/logo.svg')
for a in VERSIONED:
    seeded('no ?v= on ' + a, 'index.html',
           lambda s, a=a: re.sub(re.escape(a) + r'\?v=\w+', a, s, 1),
           expect='/%s has no version' % a)
    seeded('a stale ?v= on ' + a, 'status.html',
           lambda s, a=a: re.sub(re.escape(a) + r'\?v=\w+', a + '?v=00000000', s, 1),
           expect='/%s?v=00000000 has a stale version' % a)
seeded('one byte of site.css changed without its ?v=', None,
       lambda s: s.replace('max-width: 15ch', 'max-width: 16ch'), target='css',
       expect='has a stale version')
seeded('a redirect rule without the /releases exemption', None,
       lambda s: s.replace('RewriteCond %{REQUEST_URI} !^/(releases|serverscrub)(/|$) [NC]\n'
                           'RewriteCond %{REQUEST_URI} !^/\\.well-known/ [NC]\n'
                           'RewriteCond %{HTTP_HOST} ^serverscrub', 'RewriteCond %{HTTP_HOST} ^serverscrub', 1),
       target='ht')
seeded('htaccess.site without its END marker', None,
       lambda s: s.replace('# END ServerScrub site\n', ''), target='ht')

# ── 3. The copy tells customers the truth ─────────────────────────────────────
allsite = ''.join(HTML.values())
ok('/serverscrub/code/' not in allsite,
   'THE LIVE DEFECT: no page tells a customer to run the 404ing /serverscrub/code/ installer')
for p in ('index.html', 'install.html'):
    ok('bash &lt;(curl -fsSL https://serverscrub.com/releases/get.sh)' in HTML[p],
       p + ' gives the live bootstrap URL, on the apex CDN host')
ok('bash &lt;(wget -qO- https://serverscrub.com/releases/get.sh)' in HTML['install.html'],
   'install.html also gives the wget form for servers without curl')
ok('see what was blocked' not in HTML['features.html'],
   'the WAF copy no longer claims blocks a DetectionOnly WAF never made')
ok('"Watching only"' in HTML['features.html'] and 'blocking is your switch' in HTML['features.html'],
   'it says which mode the WAF is in, and that blocking is a switch')
for claim in ('Fifteen', '15+', 'Sixteen', 'about a minute'):
    ok(claim not in allsite,
       'no "%s": a module count that disagreed with the cards, or an unbacked timing' % claim)
for p in PAGES:
    ok('cart.php?a=add&amp;pid=29' in HTML[p], p + ' keeps the real order link')

# ── 3b. Claims disproved against the code must not come back ──────────────────
#
# Each of these was published, or drafted as the correction of one that was, and
# is false of 4.37.12. Compared as plain text -- tags dropped, whitespace
# collapsed -- so a line wrap or an added <code> cannot hide one.
#
#   cPHulk      ExternalDefence reads only whether it is enabled; nothing
#               reconciles with it, and BruteForce overlaps it.
#   backups     scan_pause_on_backup is '0': only the real-time monitor pauses.
#               Its cap does not hold -- poll() resumes at the cap and suspends
#               again on the next poll; 10.00 h paused out of 10 h with rsync
#               running. An earlier version of this guard REQUIRED "four
#               hours", so the false claim could not be removed. No duration.
#   namespace   with CSF, every block is a plain csf.deny line. The table/chain
#               exists only without CSF.
#   uninstall   /home/malscan_quarantine is not where quarantine is kept, and the
#               database that can restore the quarantine is deleted.
#   quarantine  no number of days is a rule, "up to 7 days" included. Since
#               4.40.3 the sweep deletes by a deadline recorded at quarantine
#               time that depends on settings, not by file age. And a
#               file still on disk may not be restorable: the sweep retires a
#               button-quarantined row without deleting its file.
#   lfd/CSF     only exact addresses in csf.deny / csf.allow are matched: not
#               temporary lfd bans, not ranges, and our own block is shown first.
#   upgrade     an upgrade leaves the quarantine; the daily sweep does not, so
#               "evidence ... never removed" reads as kept.
#   fallback    on cPanel without CSF the installer adds cpanel-csf in TESTING.


def plain(html):
    t = re.sub(r'<(script|style)\b.*?</\1>', ' ', html, flags=re.S)
    t = re.sub(r'<[^>]+>', '', t)
    t = t.replace('&lt;', '<').replace('&gt;', '>').replace('&amp;', '&')
    return re.sub(r'\s+', ' ', t)


def blocks(html):
    # Paragraphs, list items, headings. A claim can span sentences ("It pauses.
    # It resumes after four hours."), but not these.
    html = re.sub(r'<(script|style)\b.*?</\1>', ' ', html, flags=re.S)
    out = [plain(b).strip() for b in
           re.split(r'</(?:p|li|h[1-6]|pre|title|td|th|div|dd|dt|figcaption)>', html)]
    metas = re.findall(r'<meta[^>]+content="([^"]*)"', html)
    # A visitor reads the blocks; a search result shows the metas.
    return [b for b in out + [re.sub(r'\s+', ' ', m) for m in metas] if b]


def sentences(block):
    return [x for x in re.split(r'(?<=[.!?])\s+(?=[A-Z])', block) if x]


REMOVAL = ('Remove', 'How do I remove it?')


def feature_copy(html):
    # Everything but the uninstall sections, which talk about restore to say
    # that it is lost.
    for h in REMOVAL:
        html = re.sub(r'<h3>%s</h3>.*?</div>' % re.escape(h), '', html, flags=re.S)
    return html


AMOUNT = r'(?:\d+|an?|one|two|three|four|five|six|seven|eight|nine|ten|twelve|several|few)'
# Since 4.40.3 the clean-up goes by a deadline recorded at quarantine time
# (Quarantine::deadline()); the file's age is not used. The earlier permitted
# period, "last changed more than a week ago", is now false and no longer exempt.
CLEANUP = ('before the daily clean-up removes it',
           "not on the file's age",
           'may be unable to restore',
           'still on disk')


# Read against the code one by one and true, but worded so that a rule above
# would match ("does not pause", a restore it warns against). Exempt only as
# exact whole blocks: change a word and the rules apply again.
REVIEWED = (
    'Backups. The real-time monitor pauses while JetBackup or rsync is running. The scheduled '
    'scan does not pause for backups by default.',
    "Quarantine is not long-term storage. A daily clean-up removes quarantined files once their "
    "time is up. Don't count on restoring a file after that.",
)


def false_claims(pages):
    """(page, why, text) for every disproved claim found in {page: html}."""
    bad = []
    for page in sorted(pages):
        def hit(why, text):
            bad.append((page, why, text))

        for b in blocks(pages[page]):
            if b in REVIEWED:
                continue
            lb = b.lower()
            monitor = re.search(r'backup|rsync', lb) and re.search(r'\bpaus|\bsuspend', lb)
            if monitor and re.search(
                    r'\b%s (?:seconds?|minutes?|hours?|days?)\b|\bat most\b|\bup to\b|\bmaximum\b'
                    r'|\bno (?:longer|more) than\b|\bcapp?(?:ed)?\b|\blimit|\bresum' % AMOUNT, lb):
                hit('the monitor pause has no cap that holds (finding 1)', b)
            quarantine = re.search(r'quarantin|false positive', lb)
            if quarantine and re.search(
                    r'can (?:always |still |then )?(?:be )?(?:restore|recover|undo|undone|put back)'
                    r'|still there|get it back|\brestorable\b', lb):
                hit('being in quarantine does not mean restorable (finding 2)', b)
            if quarantine and re.search(
                    r'\b%s[ -](?:hours?|days?|weeks?)\b|\bsame day\b|less for some|some files'
                    % AMOUNT, lb):
                hit('no keeping time is a rule (finding 3)', b)
            if quarantine and re.search(r'\bolder files?\b|\blast changed\b|\bfirst one\b', lb):
                hit('the clean-up goes by a recorded deadline, not by file age (4.40.3)', b)
            # 4.40.3 puts back the recorded mode, owner and group; where none was
            # recorded it uses 644 or 600. Saying "as it was" or "always" overclaims.
            if quarantine and re.search(
                    r'\bas it was\b|\bexactly as\b|\balways\b[^.]*\b(?:owner|permissions|mode)\b', lb):
                hit('a restore puts back the recorded owner and mode, not always the original', b)
            if any(re.search(r'auto\w*[- ]quarantine', s.lower()) and 'aside' in s.lower()
                   for s in sentences(b)):
                hit('auto-quarantine deletes high and critical findings', b)
            # Scanner: a delete decision becomes quarantine unless confirmedMalware().
            if re.search(r'keeps? no copy|deletes? (?:all )?high and critical', lb):
                hit('auto-quarantine deletes only exact copies of confirmed malware (4.40.3)', b)
            # cpu_limit_percent 50 is half of ONE core, a floor; not a cap of the machine.
            if re.search(r'\bcpu\b[^.]*\b50 ?%', lb):
                hit('50 is half of one core, not a machine-wide CPU cap (4.40.3)', b)
            # Only the scan engine (own clamd, Nice=19) is at the lowest priority;
            # the scan worker runs at getCpuNice(), nice 10 at the default 50.
            if re.search(r'\b(?:always|everything|whole scan|all of it)\b[^.]*\blowest priority', lb) \
                    or (re.search(r'\bscan(?:s|ning)?\b[^.]*\b(?:at|run at) the lowest priority', lb)
                        and 'scan engine runs at the lowest priority' not in lb):
                hit('only the scan engine runs at the lowest priority, the worker at nice 10', b)
            if 'quarantin' in lb and 'evidence' in lb and 'never' in lb:
                hit('the daily clean-up removes quarantined files (finding 5, W5)', b)

            for s in sentences(b):
                low = s.lower()
                if 'cphulk' in low and re.search(r'reconcil|duplicat', low):
                    hit('cPHulk is never reconciled with', s)
                if re.search(r'stands? aside|refuses? to run|never competes?', low):
                    hit('nothing stands aside for a backup; the monitor only pauses', s)
                if 'scan' in low and re.search(r'backup|rsync', low) and re.search(
                        r'\bpaus|\bwaits?\b|\bholds? off|\bstops?\b|\byields?\b', low):
                    hit('the malware scan does not stop for a backup by default', s)
                # "our own rules" of a malware scanner are signatures, not a chain.
                if (re.search(r'namespac|\bown (?:chain|table)|own serverscrub nftables', low)
                        or (re.search(r'\bown rules\b', low)
                            and re.search(r'chain|table|nftables|iptables|firewall', low))) \
                        and 'without csf' not in low:
                    hit('its own table/chain exists only without CSF', s)
                if 'malscan_quarantine' in low:
                    hit('not where quarantine is kept', s)
                if 'recoverable' in low:
                    hit('quarantine is cleared, and not all of it can be restored (finding 2)', s)
                if re.search(r'falls? back to nftables|if not, it manages nftables', low):
                    hit('on cPanel without CSF the installer adds cpanel-csf', s)
                if re.search(r'\b(?:lfd|csf)\b', low) and re.search(
                        r'\bunblocked\b|panel says so|already (?:blocks?|blocked|allows?|allowed)\b'
                        r'|(?:never|always) (?:shown|shows|lists?|listed|reports?|reported)', low):
                    hit('only listed individual addresses are matched (finding 4)', s)
                if 'to keep that ability' in low:
                    hit('a backup does not guarantee a restore (W4)', s)

        for b in blocks(feature_copy(pages[page])):
            if b in REVIEWED:
                continue
            lb = b.lower()
            if 'restor' in lb and re.search(r'quarantin|false positive', lb):
                for need in CLEANUP:
                    if need not in lb:
                        hit('mentions restore without "%s" (W2c, W2d)' % need, b)
    return bad


found = false_claims(HTML)
ok(not found, 'no page makes a claim the code disproves'
   + ''.join('\n      %s: %s -- "%s"' % f for f in found))

# Every wording that was published or drafted and is false, and a paraphrase of
# the newer ones. A guard that cannot see the defect it was written for proves
# nothing.
RESTORE_OK = ('<li>The Quarantine button moves a file aside rather than deleting it. Restore a '
              'false positive before the daily clean-up removes it. When that happens depends on '
              "your settings, not on the file's age, and afterwards ServerScrub may be unable to "
              'restore a file even if it is still on disk</li>')
OLD_RESTORE = ('<li>The Quarantine button moves a file aside rather than deleting it. Restore a '
               'false positive before the next daily clean-up: a file last changed more than a '
               'week ago is normally removed then, and afterwards ServerScrub may be unable to '
               'restore a file even if it is still on disk</li>')
MUTANTS = (
    ('cPHulk reconciliation (pricing)',
     '<p>It reconciles with cPHulk\n  rather than duplicating it.</p>', 'cPHulk'),
    ('cPHulk reconciliation (features)',
     "<p>It reconciles with CSF's own lfd and with cPHulk.</p>", 'cPHulk'),
    ('standing aside for backups',
     '<p>It stands aside while JetBackup or another backup\n  is running.</p>', 'stands aside'),
    ('standing aside, without naming a backup', '<p>It stands aside when busy.</p>', 'stands aside'),
    ('scans refusing to run during a backup',
     '<li>Scans are bounded and refuse to run while a backup is using the same disks</li>',
     'stands aside'),
    ('the monitor never competing with a backup',
     '<p>It stands aside while backups run, so it never competes with them.</p>', 'stands aside'),
    ('never competing, on its own', '<p>The monitor never competes for the disks.</p>', 'stands aside'),
    ('a scan that pauses for a backup',
     '<p>The nightly scan pauses while a backup is running.</p>', 'malware scan'),
    ('the four-hour cap (dd352ed features)',
     '<p>It pauses while a JetBackup or rsync job is\n  running, for up to four hours by default.</p>',
     'finding 1'),
    ('the four-hour cap (dd352ed pricing)',
     '<p>The real-time monitor pauses while a JetBackup or rsync job is running, for up to '
     'four hours by default.</p>', 'finding 1'),
    ('a cap, paraphrased',
     '<p>It pauses during a JetBackup job. It resumes after 240 minutes at most.</p>', 'finding 1'),
    ('a promise to resume',
     '<p>It is suspended while rsync runs and then resumes by itself.</p>', 'finding 1'),
    ('the namespaced chain', '<p>It keeps its own rules\n  in a namespaced chain.</p>', 'without CSF'),
    ('the wrong quarantine path',
     '<p>Remove <code>/home/malscan_quarantine</code>.</p>', 'not where'),
    ('always recoverable', '<li>So a false positive is always recoverable</li>', 'finding 2'),
    ('recoverable without a limit',
     '<p>Keeps the original so a false positive is recoverable.</p>', 'finding 2'),
    ('restore while still there (dd352ed features)',
     '<li>Quarantine keeps the original file for up to 7 days by default, less for some\n files, '
     'so a false positive can be restored while it is still there</li>', 'finding 2'),
    ('up to 7 days (dd352ed features)',
     '<li>Quarantine keeps the original file for up to 7 days by default, less for some\n files, '
     'so a false positive can be restored while it is still there</li>', 'finding 3'),
    ('restore while still there (dd352ed index)',
     '<p>with quarantine that keeps the original for up to 7 days by default, less for some\n files, '
     'so a false positive can be restored while it is still there.</p>', 'finding 2'),
    ('restorability, paraphrased',
     '<p>As long as a file is in quarantine you can still restore it.</p>', 'finding 2'),
    ('7 days for every file',
     '<li>Quarantine keeps the original file for 7 days by default</li>', 'finding 3'),
    ('a keeping time, paraphrased',
     '<p>Quarantined files are held for a week.</p>', 'finding 3'),
    ('"same day" instead of "before the next clean-up"',
     '<p>Restore a quarantined file the same day.</p>', 'finding 3'),
    ('restore offered with no limit', '<p>Restore a false positive from quarantine.</p>', 'W2c'),
    ('restore promised as it was',
     '<p>Restore from quarantine puts the file back as it was.</p>', 'recorded owner'),
    ('owner always put back',
     '<p>A file restored from quarantine always gets its owner and permissions back.</p>',
     'recorded owner'),
    ('the file-age clean-up (4.40.2 features)', OLD_RESTORE, 'not by file age'),
    ('the file-age clean-up (4.40.2 replacing-cxs-and-osm)',
     "<p>Quarantine is not long-term storage. A daily clean-up removes quarantined files, and an "
     "older file can go at the first one. Don't count on restoring a file after that.</p>",
     'not by file age'),
    ('auto-quarantine moving a file aside',
     '<p>Auto-quarantine moves a file aside.</p>', 'auto-quarantine'),
    ('lfd outcome (dd352ed pricing)',
     '<p>It checks CSF and lfd\'s deny and allow lists, so an address lfd already blocks is not '
     'reported as\n unblocked.</p>', 'finding 4'),
    ('lfd outcome (dd352ed features)',
     '<p>It checks CSF and lfd\'s own deny and allow lists, so when CSF already blocks or\n allows '
     'an address the panel says so.</p>', 'finding 4'),
    ('lfd outcome, paraphrased',
     '<p>An address dropped by lfd is never shown as open.</p>', 'finding 4'),
    ('CSF outcome, paraphrased',
     '<p>If CSF has already blocked an address, the row tells you.</p>', 'finding 4'),
    ('evidence never removed by an upgrade (dd352ed pricing)',
     '<p>Quarantined files are\n evidence, and they are never removed by an upgrade.</p>', 'W5'),
    ('evidence, paraphrased',
     '<p>Everything in quarantine is evidence. An upgrade never touches it.</p>', 'W5'),
    ('the backup that promises a restore (dd352ed install)',
     '<p>To keep that ability, copy the database before you uninstall.</p>', 'W4'),
    ('the nftables fallback (features)',
     '<li>Falls back to nftables, firewalld or iptables on servers without CSF</li>', 'cpanel-csf'),
    ('the nftables fallback (pricing)',
     '<p>If CSF is installed, it is used; if not, it manages\n  nftables itself.</p>', 'cpanel-csf'),
    ('delete with no copy (4.40.2 replacing-cxs-and-osm)',
     '<p>Switched on, it deletes high and critical findings by default and keeps no\n copy of '
     'them.</p>', 'confirmed malware'),
    ('CPU cap of 50% (4.40.2 replacing-cxs-and-osm)',
     '<li><strong>Load.</strong> Scan CPU is set to 50% by default.</li>', 'half of one core'),
    ('the whole scan at lowest priority (be6c2b1 replacing-cxs-and-osm)',
     '<li><strong>Load.</strong> A scan starts at half of one CPU core by default and, while the '
     'server is quiet, may use half of what is spare, up to a quarter of the cores, always at the '
     'lowest priority.</li>', 'only the scan engine'),
    ('lowest priority, paraphrased',
     '<p>Scans run at the lowest priority.</p>', 'only the scan engine'),
    ('a false claim in a meta description',
     '<meta name="description" content="Reconciles with cPHulk.">', 'cPHulk'),
) + tuple(('the clean-up limit with "%s" missing' % c, RESTORE_OK.replace(c, '...'), 'W2c')
          for c in CLEANUP)
for label, old, why in MUTANTS:
    got = [f[1] for f in false_claims({'x.html': old})]
    if why == 'stands aside':
        ok(any('stands aside' in g for g in got), 'the claim guard catches: ' + label)
    else:
        ok(any(why in g for g in got),
           'the claim guard catches, for the right reason: ' + label
           + ('' if any(why in g for g in got) else '  (got %r)' % got))

# ...and accepts what is true. A guard that refuses the correct sentence is how
# the four-hour claim came to be mandatory.
for label, good in (
    ('the uncapped monitor pause',
     '<p>The real-time monitor pauses while a JetBackup job is running.</p>'),
    ('the pause, as published', '<p>It pauses while a JetBackup or rsync job is running.</p>'),
    ('restore with its whole limit', RESTORE_OK),
    ('only the scan engine at lowest priority (own clamd Nice=19)',
     '<p>A scan starts at half of one CPU core by default, and its scan engine runs at the '
     'lowest priority.</p>'),
    ('the owner is recorded (true since 4.40.3)',
     '<p>Quarantine records the owner of each file.</p>'),
    ('the button, with restore left out', '<p>A Quarantine button that moves a file aside.</p>'),
    ('what is compared with CSF',
     '<p>It checks offending addresses against the individual addresses listed in '
     '<code>csf.deny</code> and <code>csf.allow</code>; it does not read temporary lfd bans or '
     'match address ranges.</p>'),
    ('the upgrade sentence',
     "<p>An upgrade does not clear the quarantine, but ServerScrub's own daily clean-up still "
     'removes files from it.</p>'),
):
    got = false_claims({'x.html': good})
    ok(not got, 'the claim guard accepts: ' + label + ('' if not got else '  (%r)' % got))

# index.html only says that blocks go through CSF where it runs; the pages
# that describe the no-CSF case must say what happens on cPanel.
for p in ('features.html', 'pricing.html'):
    t = plain(HTML[p])
    ok('cpanel-csf' in t and 'TESTING mode' in t and re.search(r'not enforc|are not enforced', t)
       and '--no-csf' in t,
       p + ' says cPanel without CSF gets cpanel-csf, not enforced until switched '
       'live, and how to decline it')
for p in ('features.html', 'pricing.html'):
    t = plain(HTML[p])
    ok(re.search(r'(?i)pauses while (?:a )?JetBackup or rsync (?:job is running|runs)', t),
       p + ' says when the monitor pauses, and stops there (W1)')
# Only features.html compares with CSF's lists; it must say what is not matched.
t = plain(HTML['features.html'])
ok('csf.deny and csf.allow' in t and 'not ranges or lfd bans' in t,
   'features.html says what is compared with CSF and what is not (W3)')
for p in ('features.html', 'index.html'):
    ok('Quarantine button that moves a file aside' in plain(HTML[p])
       or 'The Quarantine button moves a file aside' in plain(HTML[p])
       or 'Quarantine moves a file aside' in plain(HTML[p])
       or 'Quarantine button: moves a file aside' in plain(HTML[p]),
       p + ' says what the Quarantine button does, and nothing about how long (W2)')
m = re.search(r'<h3>What does an update keep\?</h3>(.*?)</div>', HTML['pricing.html'], re.S)
u = plain(m.group(1)) if m else 'evidence never'
ok('evidence' not in u and 'never' not in u and 'daily clean-up' in u,
   'pricing.html upgrade answer: no "evidence", no "never", and it names the clean-up (W5)')
for p, sect in (('install.html', 'Remove'), ('pricing.html', 'How do I remove it?')):
    m = re.search(r'<h3>%s</h3>(.*?)</div>' % re.escape(sect), HTML[p], re.S)
    u = plain(m.group(1)) if m else ''
    # Since 4.41.0 uninstall keeps the quarantine unless told to delete it, and
    # writes where each file came from before the database goes (FACTS #22).
    ok('quarantine' in u.lower() and 'unless' in u and 'delete' in u,
       p + ' removal: the quarantine stays unless you say delete (R11a)')
    ok('database' in u and 'can no longer restore' in u,
       p + ' removal: the database goes, and restore with it (R11b)')
    ok('where each' in u and 'came from' in u,
       p + ' removal: it writes where each quarantined file came from (R11c)')
    ok('csf.deny' in u, p + ' removal: the csf.deny entries stay')
    ok('sed -i' not in u, p + ' removal: offers no bulk edit of a live csf.deny')

# ── 3c. Scope, WAF and firewall claims, and the trial ─────────────────────────
#
# Published until 2026-11-30 and false: scanning covers scan_paths ("/home" by
# default), not every account on the server; no OWASP rule is on until somebody
# enables it; a deadline is acted on by the brute force task, not when it passes;
# and auto_quarantine is 0, so it does not simply "act on what it finds". The
# install page also asked for a key "from your order" when a first install runs
# for 3 days without one.
WITHDRAWN = (
    'Scans every account on the server, on a schedule you set or on demand.',
    'scans every account for malware,',
    'detection across every account',
    'One agent, every account',
    'Every account on the server is covered, however many there are.',
    'If it runs on the server, it is covered.',
    'installed and configured for you',
    'Blocks carry a deadline and are lifted when it passes',
    'and acts on what it finds',
    'A licence key from your order',
)


def withdrawn(pages):
    """(page, phrase) for every withdrawn phrase in plain text or meta content."""
    return [(p, w) for p in sorted(pages) for w in WITHDRAWN
            if any(w.lower() in b.lower() for b in blocks(pages[p]))]


got = withdrawn(HTML)
ok(not got, 'no page says again what was withdrawn on 2026-11-30'
   + ''.join('\n      %s: "%s"' % g for g in got))
for p, seed, w in (
        ('features.html', '<p>Scans every account on the server, on a\n  schedule you set or on '
                          'demand.</p>', WITHDRAWN[0]),
        ('install.html', '<li class="row">A licence key from your <b>order</b></li>', WITHDRAWN[-1]),
        ('index.html', '<meta name="description" content="One agent, every account, $10.">',
         WITHDRAWN[3])):
    ok((p, w) in withdrawn({p: HTML[p].replace('</main>', seed + '</main>')}),
       'the guard FAILS on "%s" put back on %s' % (w, p))
# The trial is 14 days since 4.41.3 (License::TRIAL_DAYS, FACTS #2).
TRIAL = re.compile(r'14-day trial|14 days')
for p in ('index.html', 'pricing.html', 'install.html'):
    ok(any(TRIAL.search(b) for b in blocks(HTML[p])),
       p + ' says a first install has a 14-day trial')
ok(not re.search(r'\b3[- ]days?\b', allsite), 'no page still gives the old 3-day trial')

# ── 3d. The page about replacing cxs and OSM ──────────────────────────────────
cxs = HTML['replacing-cxs-and-osm.html']
# The page's own wording since the 2026-12-27 rewrite. It needs no exemption.
for b in ('Backups: the real-time monitor pauses for JetBackup or rsync. The scheduled scan does not',
          'Quarantine is not storage. A daily clean-up removes files when their time is up.'):
    ok(b in blocks(cxs), 'the page says it as reviewed: "%s..."' % b[:40])
for b in REVIEWED:
    ok(not false_claims({'x': '<p>%s</p>' % b}) and
       false_claims({'x': '<p>%s Really.</p>' % b}),
       'and the exemption covers exactly that wording, not a changed one')
for draft in ('<!--', '[CLAIM', 'needs Dang', 'Notes for Dang', 'Alternatives:', 'TRIAL'):
    ok(draft not in cxs, 'no draft material is published on it: ' + draft)
ok(any(TRIAL.search(b) for b in blocks(cxs)), 'it shows the trial')
ok('its scan engine runs at the lowest priority' in plain(cxs)
   and 'always at the lowest priority' not in plain(cxs),
   'the Load item says only the scan engine is at the lowest priority (worker is nice 10)')
ok('replacing-cxs-and-osm.html' in read(os.path.join(SITE, 'sitemap.xml')),
   'and is in the sitemap')
for p in PAGES:
    eq(1, HTML[p].count('<a href="/replacing-cxs-and-osm.html">'), p + ' links to it once, in the footer')

# ── 3e. Every price names its currency ────────────────────────────────────────
#
# The store charges in CAD (its default currency; it also offers INR). Until
# 2026-12-03 every page but one said "$10", which a visitor in the US reads as
# USD. Checked in visible text and in meta/og content alike.
BARE = re.compile(r'\$\s*\d+(?:\.\d+)?(?![0-9.])(?!\s*CAD\b)')


def bare_prices(pages):
    return [(p, b) for p in sorted(pages) for b in blocks(pages[p]) if BARE.search(b)]


got = bare_prices(HTML)
ok(not got, 'every price on every page says CAD'
   + ''.join('\n      %s: "%s"' % g for g in got))
for label, seed in (('in a heading', '<h2>$10 a month, per server</h2>'),
                    ('in a meta description', '<meta name="description" content="Only $10 per server.">'),
                    ('with another amount', '<p>Now $12.50 per server.</p>'),
                    ('beside a CAD one', '<p>$10 CAD here, $10 there.</p>')):
    ok(bare_prices({'x': '<main>%s</main>' % seed}), 'the price guard FAILS on a bare price ' + label)
ok(not bare_prices({'x': '<p>$10 CAD per server, and $10&nbsp;CAD.</p>'.replace('&nbsp;', ' ')}),
   'and accepts "$10 CAD"')
for p in PAGES:
    ok('$10 CAD' in HTML[p], p + ' states the price in CAD')
ok('<p class="price">$10 CAD</p>' in HTML['pricing.html'], 'the pricing plate itself says CAD')

# ── 4. One header, one footer, one canonical per page ─────────────────────────


def chrome(src, a, b):
    i, j = src.index(a), src.index(b)
    return re.sub(r' aria-current="page"', '', src[i:j])


hdr = {p: chrome(HTML[p], '<header class="masthead">', '</header>') for p in PAGES}
ftr = {p: chrome(HTML[p], '<footer class="foot">', '</footer>') for p in PAGES}
eq(1, len(set(hdr.values())), 'every page carries the same header')
eq(1, len(set(ftr.values())), 'and the same footer')
for p in PAGES:
    want = 'https://www.serverscrub.com/' + ('' if p == 'index.html' else p)
    ok('<link rel="canonical" href="%s">' % want in HTML[p], p + ' names ' + want + ' as canonical')
    ok('<meta property="og:url" content="%s">' % want in HTML[p], 'and og:url agrees')
    ok(re.search(r'<link rel="icon" href="/assets/img/favicon\.svg(\?v=[0-9a-f]{8})?" type="image/svg\+xml">', HTML[p])
       and re.search(r'href="/assets/img/icon-180\.png(\?v=[0-9a-f]{8})?"', HTML[p]),
       p + ' has the SVG icon and the touch icon')
    ok('class="skip" href="#main"' in HTML[p] and 'id="main"' in HTML[p],
       p + ' has a working skip link')
ok('<meta name="robots" content="noindex">' in HTML['status.html'], 'status.html stays noindex')
ok('status.html' not in read(os.path.join(SITE, 'sitemap.xml')), 'and stays out of the sitemap')

# ── 5. status.html reads what the servers read ────────────────────────────────
st = HTML['status.html']
ok("var CDN  = 'https://serverscrub.com/releases';" in st,
   'status.html reads the CDN at the APEX url the servers use, not a relative '
   '/releases that would resolve on www and hit a different proxy-cache key')
ok('.style.' not in st, 'the verdict colour comes from stylesheet tokens, not inline styles')
ok('Could not tell.' in st and 'if (!cdnBusted && !cdnPlain)' in st,
   'an unreadable CDN is "could not tell" -- it used to fall through to "the '
   'manifest is current but the archive is missing", a verdict made from no reading')
ok(st.index('if (!cdnBusted && !cdnPlain)') < st.index('if (cdnBusted && cdnPlain && cdnBusted !== cdnPlain)'),
   'and that check runs before any verdict that assumes a reading exists')
for i in ('v-published', 'v-cdn', 'v-zip', 'n-zip', 'v-mirror', 'readings', 'cmd', 'checked', 'verdict'):
    ok('id="%s"' % i in st, 'element #%s the script writes to still exists' % i)
ok("tree || 'not published'" not in st,
   'latest/VERSION is not "not published" when it could not be read -- with the '
   'CDN read CORS-blocked (status 0) it claimed something it never saw (Shakaal, finding 2)')
ok("treeR.status === 404 ? 'not published' : unread(treeR)" in st,
   'only a real 404 says "not published"; a failed read says "could not tell" like the other rows')

# ── 5b. Mobile hero command (Shakaal, finding 4) ──────────────────────────────
CSS = read(os.path.join(SITE, 'assets', 'css', 'site.css'))
ls = re.search(r'\.label-strip code \{([^}]*)\}', CSS)
ok(ls and 'overflow-wrap: anywhere' not in ls.group(1) and 'overflow-x: auto' in ls.group(1)
   and 'white-space: pre' in ls.group(1),
   'the hero install command scrolls sideways instead of breaking mid-URL at 375px '
   '("https://serverscrub.com/releases/ge" / "t.sh" read like a typo)')
ok('<code tabindex="0">bash &lt;(curl' in HTML['index.html'],
   'and the scrollable command can be reached with the keyboard')

# ── 6. The logo and icons ─────────────────────────────────────────────────────
IMG = os.path.join(SITE, 'assets', 'img')
ok(not os.path.exists(os.path.join(IMG, 'logo.png')), 'logo.png is no longer shipped from the repo')
ok(os.path.getsize(os.path.join(IMG, 'logo.svg')) <= 8192, 'logo.svg is within 8 KB')
ok('<text' not in read(os.path.join(IMG, 'logo.svg')),
   'the wordmark is paths, so it renders the same without any font installed')
ok('viewBox="0 0 32 32"' in read(os.path.join(IMG, 'mark.svg')), 'mark.svg is square')
LOGO = read(os.path.join(IMG, 'logo.svg'))
vb = re.search(r'viewBox="0 0 ([\d.]+) 32"', LOGO)
ok(vb is not None, 'logo.svg is 32 units tall')


# "Switch S": filled shapes whose knobs are cut out. A painted knob is the wrong
# colour on the footer and in any browser tab. Only favicon.svg may follow the
# colour scheme: in an <img> the rule follows the visitor's OS, and the wordmark
# would turn lavender on the pale page (under 2:1).
def svg_problems(name, src, scheme):
    bad = []
    if 'stroke' in src:
        bad.append('a stroke')
    if '<circle' in src or 'fill-rule="evenodd"' not in src:
        bad.append('knobs that are not cut-outs')
    if set(re.findall(r'fill="([^"]*)"', src)) != {'#3a1fd1', '#00c08b'}:
        bad.append('fills other than indigo and mint')
    if ('prefers-color-scheme' in src) != scheme:
        bad.append('a colour-scheme rule' if not scheme else 'no colour-scheme rule')
    if not scheme and ('<style' in src or re.search(r'#[0-9a-fA-F]{3,8}\b', re.sub(r'fill="#(3a1fd1|00c08b)"', '', src))):
        bad.append('another colour')
    return bad


for name, scheme in (('logo.svg', False), ('mark.svg', False), ('favicon.svg', True)):
    src = read(os.path.join(IMG, name))
    eq([], svg_problems(name, src, scheme), name + ' is two flat fills with cut-out knobs')
    for what, mutated in (
            ('a stroke', src.replace('<path', '<path stroke="#3a1fd1"', 1)),
            ('knobs that are not cut-outs', src.replace('</svg>', '<circle r="1"/></svg>')),
            ('fills other than indigo and mint', src.replace('#3a1fd1', '#1b2430')),
            ('no colour-scheme rule' if scheme else 'a colour-scheme rule',
             src.replace('prefers-color-scheme', 'min-width') if scheme
             else src.replace('</title>', '</title><style>@media (prefers-color-scheme: dark){}</style>'))):
        assert mutated != src, what
        ok(what in svg_problems(name, mutated, scheme), '%s with %s is caught' % (name, what))

# The old pattern ended logo\.svg" and would have matched nothing once ?v= was
# added, passing without looking. It must find exactly the header and the footer.
LOGO_IMG = re.compile(r'<img src="/assets/img/logo\.svg(?:\?v=[0-9a-f]{8})?"[^>]*width="(\d+)" height="(\d+)"')
CSS_SIZE = [tuple(re.search(r'^\.%s img \{ width: (\d+)px; height: (\d+)px;' % c, CSS, re.M).groups())
            for c in ('brand', 'foot-brand')]


def logo_size_problems(html, ratio):
    found = LOGO_IMG.findall(html)
    bad = [] if len(found) == 2 else ['%d logos found, expected the header and the footer' % len(found)]
    bad += ['squeezed %sx%s' % f for f in found if abs(int(f[0]) / int(f[1]) - ratio) >= 0.05]
    if len(found) == 2 and found != CSS_SIZE:
        bad.append('attributes %r disagree with site.css %r' % (found, CSS_SIZE))
    return bad


if vb:
    ratio = float(vb.group(1)) / 32
    for p in PAGES:
        eq([], logo_size_problems(HTML[p], ratio),
           p + ': both logos are shown at their own aspect ratio and the stylesheet\'s size')
    ix = HTML['index.html']
    ok(any('squeezed' in b for b in logo_size_problems(ix.replace('width="205"', 'width="222"'), ratio)),
       'a squeezed logo is caught')
    ok(any('expected the header' in b for b in logo_size_problems(re.sub(r'logo\.svg\?v=\w+', 'logo.svg?w=1', ix), ratio)),
       'and a pattern that stops matching the logos is a failure, not a pass')


# ── 6b. The palette is readable ───────────────────────────────────────────────
# WCAG 2.x, computed from site.css, so a later token edit that breaks a pair
# fails here instead of on a visitor's screen.
def lum(rgb):
    f = [(v / 255 / 12.92 if v / 255 <= 0.03928 else ((v / 255 + 0.055) / 1.055) ** 2.4) for v in rgb]
    return 0.2126 * f[0] + 0.7152 * f[1] + 0.0722 * f[2]


def ratio_of(a, b):
    x, y = sorted((lum(a), lum(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


# (text tokens, ground tokens, minimum)
CONTRAST = [
    ('ink ink-2 signal', 'alu alu-2 plate', 4.5),
    ('signal-2', 'alu alu-2', 4.5),
    ('on-ink on-ink-2 led', 'ink vent screw BANDCMD', 4.5),
    ('ink', 'led', 4.5),
    ('on-mint', 'mint mint-2', 4.5),
    ('ok', 'plate ok-bg', 4.5),
    ('warn', 'plate warn-bg', 4.5),
    ('bad', 'plate bad-bg', 4.5),
    ('ink ink-2', 'ok-bg warn-bg bad-bg', 4.5),
    ('signal', 'alu', 3), ('led', 'ink', 3),          # focus rings
    ('mint-edge', 'alu alu-2 plate', 3),              # the button's edge on light
    ('mint mint-2', 'ink', 3),                        # the button's fill on the plate
]


def contrast_failures(css):
    css = re.sub(r'/\*.*?\*/', '', css, flags=re.S)
    root = re.search(r':root\s*\{([^}]*)\}', css).group(1)
    tok = {k: tuple(int(v[i:i + 2], 16) for i in (0, 2, 4))
           for k, v in re.findall(r'--([a-z0-9-]+):\s*#([0-9a-fA-F]{6})\b', root)}
    shade = re.search(r'\.band \.cmd \{ background: rgba\(0, 0, 0, ([.\d]+)\)', css)
    if shade:
        tok['BANDCMD'] = tuple(round(v * (1 - float(shade.group(1)))) for v in tok['ink'])
    bad, seen = [], 0
    for texts, grounds, need in CONTRAST:
        for a in texts.split():
            for b in grounds.split():
                seen += 1
                if a not in tok or b not in tok:
                    bad.append('%s on %s: no such token' % (a, b))
                elif ratio_of(tok[a], tok[b]) < need:
                    bad.append('%s on %s is %.2f, needs %s' % (a, b, ratio_of(tok[a], tok[b]), need))
    return bad, seen


cbad, cseen = contrast_failures(CSS)
eq([], cbad, 'every text, focus and button-edge pair in the palette is readable')
eq(45, cseen, 'and that was all 45 pairs')
eq('15.93 6.87 4.79', '%.2f %.2f %.2f' % (
    ratio_of((0x16, 0x10, 0x3f), (0xf2, 0xf1, 0xff)), ratio_of((3, 0x26, 0x1c), (0, 0xc0, 0x8b)),
    ratio_of((0, 0x7a, 0x59), (0xf2, 0xf1, 0xff))), 'the arithmetic reproduces the published ratios')
for token, value, says in (('ink-2', '#9a96b8', 'ink-2 on alu is'), ('signal', '#8f80e8', 'signal on alu is'),
                           ('led', '#3a1fd1', 'led on BANDCMD is'), ('on-mint', '#ffffff', 'on-mint on mint is'),
                           ('mint-edge', '#00c08b', 'mint-edge on alu is'), ('ok', '#5fae3a', 'ok on ok-bg is'),
                           ('mint-2', '#0a3a2c', 'mint-2 on ink is'), ('warn-bg', '#8a5300', 'warn on warn-bg is')):
    seedcss, n = re.subn(r'(--%s:\s*)#[0-9a-f]{6}' % token, r'\g<1>' + value, CSS, 1)
    assert n == 1, token
    ok(any(b.startswith(says) for b in contrast_failures(seedcss)[0]), '--%s: %s fails it' % (token, value))
ok('on alu: no such token' in ' '.join(contrast_failures(CSS.replace('--signal:', '--sgnl:'))[0]),
   'and a renamed token is a failure, not a skipped pair')
for want in ('.btn-signal { background: var(--mint); color: var(--on-mint); border-color: var(--mint-edge); }',
             '.btn-signal:hover { background: var(--mint-2); color: var(--on-mint); }',
             '.plate .btn-signal { background: var(--mint-2); border-color: transparent; }',
             '.plate .btn-signal:hover { background: var(--mint); }'):
    ok(want in CSS, 'the button uses the checked pairs: ' + want)


def png_info(path):
    b = read(path, 'rb')
    assert b[:8] == b'\x89PNG\r\n\x1a\n', path + ' is not a PNG'
    w, h, depth, ctype = struct.unpack('>IIBB', b[16:26])
    return w, h, ctype, len(b)


for name, size, opaque in (('favicon.png', 32, False), ('mark-64.png', 64, False), ('icon-180.png', 180, True)):
    w, h, ctype, n = png_info(os.path.join(IMG, name))
    eq((size, size), (w, h), name + ' is %dx%d' % (size, size))
    ok(n <= 20480, name + ' is within 20 KB (%d bytes)' % n)
    if opaque:
        ok(ctype in (0, 2), 'icon-180.png has no alpha channel: iOS fills transparency with black')
ico = read(os.path.join(SITE, 'favicon.ico'), 'rb')
count = struct.unpack('<HHH', ico[:6])[2]
sizes = sorted((ico[6 + 16 * i] or 256) for i in range(count))
eq([16, 32], sizes, 'favicon.ico at the docroot carries 16 and 32, ending the default-request 404s')

# ── 7. htaccess.site: what the rules say ─────────────────────────────────────
ok(HT.startswith('# BEGIN ServerScrub site\n') and HT.endswith('# END ServerScrub site\n'),
   'the block opens and closes with its markers')
rules = re.findall(r'((?:^RewriteCond[^\n]*\n)+)^RewriteRule ([^\n]*)$', HT, re.M)
ok(len(rules) == 2, 'two redirect rules: http->https and apex->www')
for conds, rule in rules:
    ok(conds.startswith('RewriteCond %{ENV:REDIRECT_STATUS} ^$\n'),
       'EVERY redirect fires on the client\'s own request only; without this the 403/404 of an '
       'exempt path leaves as a 301 to www/404.shtml (live until 2026-11-29): ' + rule)
    ok('RewriteCond %{REQUEST_URI} !^/(releases|serverscrub)(/|$) [NC]' in conds
       and 'RewriteCond %{REQUEST_URI} !^/\\.well-known/ [NC]' in conds,
       'EVERY redirect exempts /releases, /serverscrub and /.well-known: ' + rule)
    ok('^(www\\.)?serverscrub\\.com' in conds or '^serverscrub\\.com' in conds,
       'and only fires for our own hosts, never a cPanel proxy subdomain or the IP')
    ok('[R=301,L]' in rule, 'and is a 301')
http_conds = rules[0][0]
ok('%{HTTPS} !=on' in http_conds and '%{HTTP:X-Forwarded-Proto} !=https' in http_conds,
   'HTTPS is %{HTTPS} OR X-Forwarded-Proto, so it cannot loop behind ea-nginx')
ok(HT.index('<IfModule mod_rewrite.c>') < HT.index('RewriteEngine On') < HT.index('</IfModule>'),
   'the rewrite rules degrade to "no redirect" without mod_rewrite, not a 500')
hsts = [l for l in HT.splitlines() if 'Strict-Transport-Security' in l and l.startswith('Header')]
eq(1, len(hsts), 'one HSTS header line')
ok('max-age=31536000' in hsts[0] and 'includeSubDomains' not in hsts[0] and 'preload' not in hsts[0],
   'HSTS is a year, without includeSubDomains (cPanel owns those certificates) or preload')
ok("%{HTTPS} == 'on'" in hsts[0], 'and is sent only on HTTPS responses')
ok(re.search(r'Header always set Access-Control-Allow-Origin "\*" "expr=%\{REQUEST_URI\} =~ m#\^/releases', HT),
   'CORS is opened on /releases/ only, so status.html on www can read the apex CDN')
cors = [l for l in HT.splitlines() if 'Access-Control-Allow-Origin' in l and l.startswith('Header')]
eq(1, len(cors), 'one CORS header line')
ok('%{REQUEST_URI} =~ m#^/releases(/|$)#' in cors[0]
   and '%{THE_REQUEST} =~ m#^[A-Z]+ /releases(/|[ ?])#' in cors[0],
   'and it survives the ErrorDocument request, so status.html can read a /releases/ 403 '
   'when 403.shtml exists')
ok(HT.index('<IfModule mod_headers.c>') < HT.index('Header always set'), 'headers are wrapped in IfModule too')

# ── 8. deploy-site.sh: manifest and ownership ─────────────────────────────────
for f in ('assets/img/logo.svg', 'assets/img/mark.svg', 'assets/img/favicon.svg', 'favicon.ico',
          'robots.txt', 'sitemap.xml'):
    ok(re.search(r'^  %s$' % re.escape(f), DEP, re.M), 'deploy-site.sh publishes ' + f)
ok(re.search(r'^  assets/img/(logo\.png|hero\.svg)$', DEP, re.M) is None,
   'and no longer lists logo.png or hero.svg')
ok('STAGE_ONLY=(htaccess.site)' in DEP, 'htaccess.site is staged but kept out of the publish loop')
ok('for f in "${PAGES[@]}" "${ASSETS[@]}"; do\n  chown "${CP_USER}:${CP_USER}" "${DOCROOT}/${f}"' in DEP,
   'THE OWNERSHIP FIX: chown walks the manifest itself, so status.html (missed by '
   'the old hand-written list) and the docroot files are owned by the account')
ok('--max-redirs 0' in DEP and 'releases/latest.json' in DEP,
   'the post-deploy check reads /releases/latest.json without following redirects')
i_broken = DEP.index('if [[ $BROKEN -ne 0 ]]; then')
ok('rollback' in DEP[i_broken:i_broken + 80], 'and a failed check restores the backup')
ok('https://www.${DOMAIN}/robots.txt' in DEP and '--max-time 15' in DEP,
   'www is probed, with certificate verification, before the apex is pointed at it')

# ── 9. The merge, executed ────────────────────────────────────────────────────
sys.path.insert(0, HERE)
from _bash import find_bash  # skips WSL's stub; see tests/_bash.py


BASH, why = find_bash()
if BASH is None:
    print('SKIP the .htaccess merge and the exempt-path probes were NOT exercised: ' + why)
else:
    CPANEL = ('# php -- BEGIN cPanel-generated handler, do not edit\n'
              '# Set the "ea-php81" package as the default "PHP" programming language.\n'
              '<IfModule mime_module>\n'
              '  AddHandler application/x-httpd-ea-php81 .php .php8 .phtml\n'
              '</IfModule>\n'
              '# php -- END cPanel-generated handler, do not edit')   # no final newline, as cPanel writes it

    def sh(*args):
        return subprocess.run([BASH, DEPLOY] + list(args), stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT)

    def files(d):
        return sorted(os.listdir(d))

    d = tempfile.mkdtemp(prefix='ss-ht-')
    try:
        site = os.path.join(SITE, 'htaccess.site')
        b1, b0 = os.path.join(d, 'block1'), os.path.join(d, 'block0')
        with open(b1, 'wb') as fh:
            fh.write(sh('render-block', '1', site).stdout)
        with open(b0, 'wb') as fh:
            fh.write(sh('render-block', '0', site).stdout)
        eq(read(site, 'rb'), read(b1, 'rb'), 'www enabled: the block is htaccess.site verbatim')
        blk0 = read(b0)
        ok('ss:www-begin' not in blk0 and 'https://www.serverscrub.com%{REQUEST_URI}' not in blk0,
           'www disabled: the apex->www rule is gone and nothing targets www')
        ok('RewriteRule ^ https://serverscrub.com%{REQUEST_URI} [R=301,L]' in blk0,
           'and plain HTTP still goes to HTTPS, on the apex')

        hd = os.path.join(d, 'docroot')
        os.makedirs(hd)
        ht = os.path.join(hd, '.htaccess')
        with open(ht, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(CPANEL)

        r1 = sh('merge-htaccess', ht, b1)
        eq(0, r1.returncode, 'merge into a cPanel-generated .htaccess succeeds')
        got = read(ht, 'rb')
        ok(got.startswith(read(b1, 'rb')), 'the block is PREPENDED, so the redirects run first')
        eq(CPANEL.encode(), got[len(read(b1, 'rb')) + 1:],
           "cPanel's section is byte-identical afterwards, missing final newline and all")
        baks = [f for f in files(hd) if f.startswith('.htaccess.ss-bak-')]
        eq(1, len(baks), 'one backup was written')
        eq(CPANEL.encode(), read(os.path.join(hd, baks[0]), 'rb'), 'and it holds the original bytes')

        r2 = sh('merge-htaccess', ht, b1)
        eq(0, r2.returncode, 'a second run succeeds')
        eq(got, read(ht, 'rb'), 'IDEMPOTENT: the second run leaves a byte-identical file')
        eq(baks, [f for f in files(hd) if f.startswith('.htaccess.ss-bak-')],
           'and writes no backup when nothing changed')

        r3 = sh('merge-htaccess', ht, b0)
        eq(0, r3.returncode, 'switching www off rewrites the block')
        now = read(ht, 'rb')
        eq(read(b0, 'rb') + b'\n' + CPANEL.encode(), now,
           'only the text between the markers changed')
        ok(not any(f.startswith('.htaccess.ss-tmp') for f in files(hd)), 'no temp file is left behind')

        # Backups are capped at five, and only our own files are touched.
        for n in range(6):
            with open(os.path.join(hd, '.htaccess.ss-bak-10%d' % n), 'w') as fh:
                fh.write('old')
        with open(os.path.join(hd, 'unrelated.bak'), 'w') as fh:
            fh.write('mine')
        sh('merge-htaccess', ht, b1)
        baks = [f for f in files(hd) if f.startswith('.htaccess.ss-bak-')]
        eq(5, len(baks), 'only the newest five backups are kept')
        ok('.htaccess.ss-bak-100' not in baks, 'the oldest are the ones removed')
        ok(os.path.exists(os.path.join(hd, 'unrelated.bak')), 'and nothing else in the docroot is touched')

        # Malformed markers: refuse, change nothing.
        for label, body in (
            ('BEGIN without END', 'a\n# BEGIN ServerScrub site\nb\n'),
            ('two BEGINs', '# BEGIN ServerScrub site\nx\n# BEGIN ServerScrub site\ny\n# END ServerScrub site\n'),
            ('END before BEGIN', '# END ServerScrub site\nx\n# BEGIN ServerScrub site\n'),
        ):
            bad = os.path.join(hd, 'bad.htaccess')
            with open(bad, 'w', encoding='utf-8', newline='\n') as fh:
                fh.write(body)
            rb = sh('merge-htaccess', bad, b1)
            ok(rb.returncode != 0, 'MALFORMED (%s): the merge refuses' % label)
            eq(body.encode(), read(bad, 'rb'), 'and the file is unchanged')
            ok(b'line(s)' in rb.stdout, 'and the message names the marker line numbers')
            for f in files(hd):
                if f.startswith('bad.htaccess.ss-'):
                    os.remove(os.path.join(hd, f))

        # A CRLF file keeps its markers recognised rather than gaining a second block.
        crlf = os.path.join(hd, 'crlf.htaccess')
        with open(crlf, 'wb') as fh:
            fh.write(b'x\r\n# BEGIN ServerScrub site\r\nold\r\n# END ServerScrub site\r\ny\r\n')
        eq(0, sh('merge-htaccess', crlf, b1).returncode, 'a CRLF .htaccess with markers merges')
        c = read(crlf, 'rb')
        ok(c.startswith(b'x\r\n') and c.endswith(b'y\r\n') and b'old' not in c and c.count(b'# BEGIN ServerScrub site') == 1,
           'replacing its block, not adding a second one, and keeping its own line endings')

        # No .htaccess at all: created with the block alone.
        fresh = os.path.join(hd, 'new.htaccess')
        eq(0, sh('merge-htaccess', fresh, b1).returncode, 'a missing .htaccess is created')
        eq(read(b1, 'rb'), read(fresh, 'rb'), 'containing the block and nothing else')
        if hasattr(os, 'geteuid'):
            eq(0o644, os.stat(fresh).st_mode & 0o777, 'with mode 644')

        # A block that lost its markers must never be merged: a later run
        # could not find it again.
        broken = os.path.join(d, 'broken')
        with open(broken, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(read(b1).replace('# END ServerScrub site\n', ''))
        before = read(ht, 'rb')
        ok(sh('merge-htaccess', ht, broken).returncode != 0, 'a block without its END marker is refused')
        eq(before, read(ht, 'rb'), 'and the live file is untouched')

        # Backup names had one-second resolution: a second changing merge in
        # the same second wrote the same .ss-bak-<epoch> and cp overwrote it,
        # so the original bytes were gone. Every name the script could pick in
        # the next few seconds is taken here; none may be overwritten.
        cd = os.path.join(d, 'collide')
        os.makedirs(cd)
        cht = os.path.join(cd, '.htaccess')
        with open(cht, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(CPANEL)
        now = int(time.time())
        taken = ['.htaccess.ss-bak-%d' % t for t in range(now, now + 4)]
        for f in taken:
            with open(os.path.join(cd, f), 'w') as fh:
                fh.write('earlier backup')
        eq(0, sh('merge-htaccess', cht, b1).returncode, 'a merge with its backup names already taken succeeds')
        survivors = [f for f in taken if os.path.exists(os.path.join(cd, f))]
        ok(all(read(os.path.join(cd, f)) == 'earlier backup' for f in survivors),
           'BACKUP COLLISION: no earlier backup was overwritten by this run')
        newb = [f for f in files(cd) if f.startswith('.htaccess.ss-bak-') and f not in taken]
        eq(1, len(newb), 'the run wrote its backup under a fresh name')
        ok(newb and read(os.path.join(cd, newb[0]), 'rb') == CPANEL.encode(),
           'and that backup holds the original .htaccess, so a rollback restores it')

        # Stepping to the first FREE name (the first collision fix) let a fast
        # merge reuse a name pruning had just freed: it sorted oldest and was
        # deleted at once, so BACKUP= named a file that was gone and rollback
        # had nothing to restore (Shakaal R1: seven merges in ~1 s, the newest
        # backup missing). Eight changing merges back to back, alternating
        # blocks; after each one its own backup must exist, hold the bytes
        # that were live before it, and be the newest of at most five.
        fd = os.path.join(d, 'fast')
        os.makedirs(fd)
        fht = os.path.join(fd, '.htaccess')
        with open(fht, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(CPANEL)
        # Five backups already ahead of the clock (what a burst of fast runs
        # leaves behind), so the outcome does not depend on how many runs fit
        # in one second on this machine.
        t0 = int(time.time()) + 100
        for k in range(5):
            with open(os.path.join(fd, '.htaccess.ss-bak-%d' % (t0 + k)), 'w') as fh:
                fh.write('earlier backup')
        lost = []
        for n in range(8):
            before = read(fht, 'rb')
            rr = sh('merge-htaccess', fht, b1 if n % 2 == 0 else b0)
            bline = [l for l in rr.stdout.decode('utf-8', 'replace').splitlines() if l.startswith('BACKUP=')]
            name = os.path.basename(bline[-1][7:]) if bline else ''
            baks = sorted((f for f in files(fd) if f.startswith('.htaccess.ss-bak-')),
                          key=lambda f: int(f.rsplit('-', 1)[1]))
            p = os.path.join(fd, name)
            if rr.returncode != 0 or not name or not os.path.exists(p) or read(p, 'rb') != before \
                    or baks[-1] != name or len(baks) > 5:
                lost.append(n)
        eq([], lost, 'FAST MERGES: every run keeps its own backup as the newest of at most five '
                     '(runs listed here lost it, so their rollback would restore nothing)')

        # ── The post-write check, against a fake host ─────────────────────────
        # R20 used to probe only https://<apex>/releases/latest.json. A block
        # whose plain-HTTP rule lost the /releases exemption was verified "OK"
        # and left live (Shakaal, 2026-11-26): http://serverscrub.com/releases/
        # latest.json answered 301 to www and the deploy exited 0. A fake curl
        # stands in for the live host so each break can be produced on demand.
        fb = os.path.join(d, 'fakebin')
        os.makedirs(fb)
        with open(os.path.join(fb, 'curl'), 'w', encoding='utf-8', newline='\n') as fh:
            fh.write('#!/bin/sh\n'
                     'for a; do url="$a"; done\n'
                     'path="/${url#*://*/}"\n'
                     'redir() { printf \'HTTP/1.1 301 Moved Permanently\\r\\n'
                     'Location: https://www.serverscrub.com%s\\r\\n\\r\\n\' "$path"; exit 0; }\n'
                     'case "$FAKE_BREAK:$url" in\n'
                     '  http-releases:http://*/releases/*) redir ;;\n'
                     '  https-releases:https://*/releases/*) redir ;;\n'
                     '  well-known:http://*/.well-known/*) redir ;;\n'
                     '  plugin:https://serverscrub.com/serverscrub/*) redir ;;\n'
                     'esac\n'
                     'case "$path" in\n'
                     '  /releases/*) printf \'HTTP/1.1 200 OK\\r\\n\\r\\n\' ;;\n'
                     '  *) printf \'HTTP/1.1 404 Not Found\\r\\n\\r\\n\' ;;\n'
                     'esac\n')
        os.chmod(os.path.join(fb, 'curl'), 0o755)

        def verify(brk, www='1'):
            # PATH is set inside bash, not in env: Git for Windows' bin\bash.exe
            # launcher prepends mingw64/bin, which would put the REAL curl
            # first and probe the live site instead of the fake.
            env = dict(os.environ, FAKE_BREAK=brk, SG_DOMAIN='serverscrub.com', SS_FAKEBIN=fb)
            boot = ('fb="$(cygpath -u "$SS_FAKEBIN" 2>/dev/null || printf %s "$SS_FAKEBIN")"; '
                    'export PATH="$fb:$PATH"; exec bash "$0" "$@"')
            return subprocess.run([BASH, '-c', boot, DEPLOY, 'verify-exempt', www, '1'], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        probe = subprocess.run([BASH, '-c', 'fb="$(cygpath -u "$SS_FAKEBIN" 2>/dev/null || printf %s "$SS_FAKEBIN")"; '
                                'export PATH="$fb:$PATH"; command -v curl'],
                               env=dict(os.environ, SS_FAKEBIN=fb), stdout=subprocess.PIPE)
        ok(b'fakebin' in probe.stdout, 'the probes run against the fake host, never the live site')
        good = verify('none')
        eq(0, good.returncode, 'a correct block passes the exempt-path check: ' + good.stdout.decode('utf-8', 'replace')[-300:])
        for u in (b'https://serverscrub.com/releases/latest.json', b'http://serverscrub.com/releases/latest.json',
                  b'http://www.serverscrub.com/releases/latest.json', b'http://serverscrub.com/.well-known/'):
            ok(u in good.stdout, 'the check probes ' + u.decode())
        for brk, what in (('http-releases', 'a block that 301s /releases/ on plain HTTP (finding 1)'),
                          ('https-releases', 'a block that 301s /releases/ on HTTPS'),
                          ('well-known', 'a block that redirects /.well-known/ (AutoSSL validation)'),
                          ('plugin', 'a block that redirects the plugin\'s /serverscrub/ alias')):
            rv = verify(brk)
            ok(rv.returncode != 0, 'CAUGHT: %s fails verification, so the deploy rolls back' % what)
        ok(verify('http-releases', '0').returncode != 0,
           'and the plain-HTTP /releases/ redirect is caught with www disabled too')
        i_v = DEP.index('info "Verifying the rules against the live host')
        ok('verify_exempt "$WWW" "$HAVE_MANIFEST" || BROKEN=1' in DEP[i_v:i_v + 400],
           'the real deploy run uses this same check, and a failure sets BROKEN (-> rollback)')
    finally:
        shutil.rmtree(d, ignore_errors=True)

print()
print('%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
