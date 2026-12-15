# ServerScrub 4.40.3

[4.40.3] - 2026-12-14

### Before you update

- **A server on 4.40.2 or older should be updated while no scan is running.** The
  updater already installed there cannot replace the scan engine while it runs:
  an update during a scan fails with "Text file busy" and rolls back cleanly, so
  the old version keeps working. If a scan has to go on, use `upgrade.sh`, which
  fetches the new updater first. From this version on, an update during a scan
  works.

### Fixed

- **Security fixes.** Update soon.
- **Bulk actions say what was really done.** More than 500 findings at a time are
  refused, with the number; before, the rest was left out without a word.
- **Automatic handling deleted files for good, genuine ones too.** "Critical" meant
  "delete": a login page whose owner had added a captcha check was named by an old
  rule and deleted without a copy, with wordpress.org reachable or not. Now
  everything taken away automatically is kept in quarantine and can be put back,
  whatever the severity, the rule or the "delete" setting says, and also when it
  returns. The one exception is a file that is, at that moment, an exact copy of
  malware an administrator confirmed or that ships with the product. A test tries
  every rule.
- **Older rules took genuine login, backup and cache plugins apart** when
  wordpress.org could not be asked. Ten rules that describe what such plugins do as
  well (reading session tokens, signing a user in from a link, writing a file from
  a setting, and so on) now need a second sign of another kind inside a plugin, a
  theme or a WordPress file; elsewhere they act as before. A block list that names a
  web shell's folder is no longer taken for the shell (WP Fastest Cache).
- **The sign-in files are protected whichever rule names them,** not only by the new
  rule: the official file is put back where that is possible, `user.php` and
  `pluggable.php` are never moved, and the finding says what to do.
- **A link in malware took genuine plugin files away.** When a web shell was
  confirmed, every web address in it was learned, and the next file with one of
  them was quarantined. One shell full of links taught t.me, gitlab.com and the
  sample text "site.com"; during a plugin update a genuine file was taken for the
  last of these, deleted when the update brought it back, and the site went down.
  Comparing with wordpress.org hid this only while it could be reached, and never
  for paid plugins. Now a learned address only reports, in a scan, in real time
  and for findings already on the list; another rule, or an exact copy of known
  malware, has to speak against the file as well. Addresses everybody uses and
  placeholders (`backend/data/common-hosts.json`) are neither learned nor matched.
  The update removes them from `learned-signatures.json`, writes them in the log,
  and keeps the fingerprints of the malware itself. Files an older version
  quarantined for an address alone are marked for review and no longer expire.
  "Not malware" on a file with such an address no longer forgets the malware.
- **Encoding alone never takes a file of a plugin or theme,** in its own folder or
  in WordPress's update folders, with wordpress.org or without: it is reported.
  A file that also runs what it decodes is taken there as before: eval, assert or
  include of the decoded text, or a call by a name written in character codes or
  given by the visitor (`HiddenRun.php`).
- **"Came back" is no longer a reason to delete.** A finding on a file that was
  removed before became critical, and so was deleted. It is now quarantined with
  a copy, unless the file is an exact copy of malware we shipped a fingerprint for
  or an administrator taught.
- **The panel says when a WordPress core file is gone, and asks before one is taken
  away.** The same holds for `wp-config.php` and for bulk actions; one click puts
  the official file back.
- **A failing preflight names the step.** Its output was held back until the end,
  so a run that was stopped from outside left rc 1 and an empty log.
- **A login page that keeps every password was missed.** Two changed wp-login.php,
  one adding each user name and password to a hidden file, one mailing them, hide
  nothing and encode nothing, so no rule spoke; only the comparison with
  wordpress.org did, where it could be reached. `login_password_stealer` follows
  the submitted password: in WordPress's own sign-in files, writing it to a file,
  mailing or sending it is critical; elsewhere, writing or mailing both fields of
  the WordPress login form is. Sending them to another server from a plugin is
  also how sign-on services work, so that is only reported. The same in a scan, in
  real time, and without wordpress.org. It also follows the password through
  `filter_input()`, a function, method or constructor of the file itself, and a
  theme's or must-use plugin's function that WordPress hands the password to
  (`authenticate`, `wp_authenticate`, `wp_authenticate_user`, `check_password`).
  With "Stop reinfection automatically" on, the official file is put back from the
  same verified download the core check uses, and the changed one is kept. Where
  that fails, wp-login.php is quarantined and the finding says that nobody can
  sign in until it is back, and which file to put there. `user.php` and
  `pluggable.php` stay and are reported: without them the site does not load. The
  finding also says to change the passwords of everybody who signed in.
- **A file restored from quarantine came back with mode 600**, so pictures and style
  sheets answered 403. It now has the mode, owner and group it had, whichever way it
  is restored; where none was recorded, 644 in a web folder and 600 for a file with
  passwords or outside a web folder.
- **Restore works for a file that was edited after it was detected, and for a site
  behind a symbolic link.** An older record of an edited file asks first
  (`--accept-changed`). A copy whose restore was refused has no deadline any more,
  and the finding says why it was refused.
- **The product quarantined its own files.** `ToolkitFolder.php` named the toolkit
  it looks for, and so matched the rule for it. With 4.40.2 running and the new
  package unpacked in /home, the file was gone within 25 seconds; `install.sh`
  copied the rest, reported success, and no command started any more. A full scan
  of /usr/local/serverscrub did the same to a running installation, and 4.40.2 did
  it to its own `Heuristics.php`. Now no shipped file matches any rule, of this
  version or of 4.40.2, and a test runs all of them over all files. Each package
  carries the sha256 of its files: an intact one is never a finding, wherever it
  lies, a changed one in the installation is reported (`product_file_changed`) and
  left, and anything else dropped into that folder is taken away as before.
  Quarantine and Delete in the panel refuse a product file too, whatever the
  finding is called, and say how to put the original back.
  Fingerprints 4.40.2 learned from its own files are forgotten at the update.
- **An install of an incomplete package reported success.** `install.sh` now checks
  every file before it changes anything, again when the monitor is stopped, and
  once more after copying. `update.sh` checks too and rolls back, and the final
  test starts the command line. A package without its file list is refused.
- **Every update during a scan was rolled back** with "Text file busy". The backup of
  `database/` was copied back over the program the scan daemon was running. That
  program is no longer part of the backup, and the database, which an update does
  not touch, is not written over either. The step runs in the updater that is
  already installed, so **updating FROM 4.40.2 or older with `update.sh` still needs
  a moment without a scan, or `upgrade.sh`, which fetches the new updater first**.

- **Scans used a sixteenth of the server.** `cpu_limit_percent` 50 was given to
  the kernel as half of one core. On an 8-core server our own clamd stood at
  47.6 % of a core while a third to a half of the machine was idle, every scan
  ran at 13 to 23 files/s, and 1.8 million files would have taken over a day.
  That limit is now where a scan starts and what it falls back to. While the
  server is quiet the daemon may use half of what is spare, up to a quarter of
  the cores (new setting `scan_cpu_share_max`, 25; 0 switches it off). It looks
  every few seconds, goes up in steps and comes down at once, and it always runs
  at the lowest priority. A batch is sent over up to four connections when more
  than one core is allowed, because clamd reads one file at a time on each. There
  is still one daemon, one copy of the signatures and the same 2.5 GB limit.
  In our tests the same files were read several times faster, with the same
  findings. What a server gains depends on its cores, its disks and what it has
  spare; a busy one may gain little. Scans on
  clamscan keep the old limit: one clamscan cannot use a second core.

- **WordPress's own files were removed, and stayed on the wanted list.** 4.39.2
  took WordPress 7.2's genuine `wp-includes/user.php` and `ms-functions.php`.
  Sites went down, and five days later the quarantine copies were deleted. The
  fingerprint learned from `user.php` outlived the corrected rule, so the monitor
  went on removing the official file wherever it lay outside a WordPress folder;
  Contact Form 7's `stripe/api.php` went the same way in a renamed plugins
  folder. Every update now forgets what this server learned by itself from a
  file wordpress.org publishes (`serverscrub learned withdraw-official`), and
  such a file is not learned again. What an operator taught stays.
- **Quarantine no longer deletes a file a site needs.** An official file, or the
  only copy of a file a live WordPress or plugin lacks, is kept past its
  deadline, marked for review and reported once. When wordpress.org cannot be asked,
  the file waits for the next clean-up.
- New: `serverscrub quarantine missing` lists official WordPress and plugin files
  that are gone from the sites, with the version to take them from and the
  quarantine copy if there is one. It restores nothing. It also runs at the end
  of an update.
- **Paid, encoded shop extensions stay where they are.** The new rule for packed
  shells took any file made of one encoded block that lay in no folder it knew.
  It did not know OpenCart's `catalog/` and `system/library/`, Laravel's `app/`
  or a script's own `core/` and `inc/`, and in a test it quarantined 54 of 104
  such files that 4.40.2 only reported. The folder alone is no sign any more.
- **A scan now finds a toolkit folder under any name.** Only the monitor did, and
  only for a folder that changed while it ran, so one that was there before the
  update stayed silent. Both now ask the same question, whichever of the two
  files came last, and a folder seen twice is one finding and one alert.
- New finding `htaccess_opens_scripts`: an `.htaccess` under wp-content, uploads or
  a picture folder that lets visitors run PHP together with Perl or shell
  scripts. 19 copies of one were found on one server, known by their exact
  bytes only. It is reported and stays in place.
- 42 more fingerprints of malware found since the last release.
- **One slow file cost a scan 200 files and four fifths of its speed.** When a
  batch passed its time limit, the whole rest of the job moved to clamscan, our
  own daemon stopped, and the batch was dropped. Now the answers given so far
  are kept, the file the engine was busy with is tried alone, the others go on,
  and the next batch uses the fast engine again. Only a file that fails alone,
  twice, is left out, and it is named in the scan log.
- A daemon that dies, freezes, or answers and finishes nothing is started again,
  up to three times an hour. clamscan fills in and a daemon is tried again later.
  A shared ClamAV service is never touched.
- A batch ends at 256 MB as well as at 200 files.
- The panel shows the engine of a running scan, its speed, and a warning when it
  is much slower than it was, with the reason if it is known.
- A file with a line break in its name was never read and counted as clean.
- **A login of its own no longer hides a file manager or upload page with a
  second bad sign** (it runs what it is sent, hides code, or has the name of a
  WordPress file). Without one it is still only reported.
- A call right after `>` was taken for a method and not seen by any rule.
- Code run through a made-up function name was missed when its base64 was broken
  into lines, the name was copied, or the result was saved and included.
- The one-time administrator is now known however the file names itself. One
  that stays, and an installer that loads a database dump first, are reported
  and not moved.
- **Encoded billing modules without their seller's mark were quarantined.** In a
  billing system's module folders this is a report now.
- PHP in `wp-admin/js` is reported like PHP in the other asset folders.
- One edited line in `version.php` switched the check of WordPress's own files
  off without a word. The daily report now says which site is not checked.
- **Two attacker control panels stayed on a site for 4 and 9 days.** One ran
  code behind the attacker's own login page, and a password check counted as
  proof that a file is its owner's. It no longer does when the same file runs
  what it is sent, downloads or decodes; such a file is quarantined
  (`shell_behind_login`). So is a file that is one block of encoded data and
  the code that runs it, when something else speaks against it: hidden function
  names, a WordPress file's name, or a folder no software keeps its code in
  (`packed_loader`).
- **Nothing ever looked at links.** A link to `/` in a web folder lets one hacked
  site read every customer's settings. The scan and the monitor now report a
  link that leads to `/`, to the homes, to another customer or to a system
  folder. It is read, never followed, and never removed automatically; one
  click removes the link alone, and Restore puts it back.
- Permissions were changed through a link: a finding on a link to a folder could
  have locked that folder. Links are left out now.
- The toolkit folder `RIMURU`, and any folder with command scripts the web
  server is told to run, are reported like `ALFA_DATA`.
- **A plugin could be lost in the middle of its own installation.** 4.40.2 took
  WooCommerce's genuine `class-wc-admin-menus.php` while 11.1.3 and 11.3.2 were
  being unpacked. The check against wordpress.org needs the plugin's version,
  the version is in the main file, and that file was not there yet. A finding
  inside a package now waits until the package has been quiet for 30 seconds
  and says what it is, ten minutes at most, in the monitor and in a scan.
- **A file wordpress.org publishes is never moved, deleted or learned from**,
  wherever it lies and whatever matched it. In its own place it is no finding;
  elsewhere it is reported. A fingerprint that matches one is reported to the
  administrator as wrong, and our release gate refuses to ship such a one.
- In a package wordpress.org has no list for (a paid plugin, a theme), one sign
  is reported and two independent ones are acted on.
- A script that only deletes itself is reported: installers and the sign-on
  files of hosting panels do that. It is acted on when it also runs supplied or
  hidden code, or creates an administrator or a key to sign in as one.
- Genuine files an earlier version took are listed at the next update and marked
  in the panel. Restore puts one back where the plugin misses it and is still
  the same version; otherwise it says to reinstall the plugin.
- **A file could be written so that reading it took a minute.** 2 MB of one
  word repeated took one old rule 35 seconds (in 4.40.2 as well: 90 of 144 such
  test files took it over a second, 20 minutes in all), and 1 MB of tiny
  functions took a new one 47. A few such files hold up a nightly scan for
  hours, and the live monitor reads nothing else meanwhile. Rules that look for
  one thing near another now read each part of the file once. The same 144
  files take 18 seconds in all in a scan, and no single rule takes over a
  second on 2 MB in the scan or the monitor. Verdicts on 32,926 genuine plugin
  and WordPress files are the same as before, in both engines.
- **One 1 MB file could still end a whole scan.** A few ordinary words and a
  short assignment repeated 170,000 times took PHP past its 128 MB, because
  every match was collected before any limit was asked about. No file after it
  was read, and on PHP 7.4 the scan stayed "running". Matches are now read one
  at a time up to a fixed number. A rule that stops early, or whose pattern
  fails, is listed as not having judged that file, and the scan goes on.
- **A dangerous call straight after a colon was not seen.** `case 'd':unlink(`
  and `a:eval(` without a space hid a file manager, an upload page or a decoded
  payload from both engines, because the rules refused any colon where they
  meant the `::` of a class method. Only `::` is refused now.
- **Working pages of a site's owner were quarantined.** A file manager whose
  login used `$_SESSION['uid']`, `!$_SESSION`, a login class or a cookie looked
  up in the database, and an upload form limited by a plain comparison of the
  file type or by a fixed ending such as `.pdf`, were taken for open ones. Both
  engines now only report them. One that asks nobody is still removed.
- **One crafted file could end a scan, and the job said "running" for ever
  (SERV-72).** A 400 KB file built for it used up PHP's memory in the rule
  checks; the worker died, nothing after that file was read, and the job never
  closed. The checks now have limits and stay under 40 MB on the same files. A
  file that goes over one is counted and named in the job's result, which then
  reads incomplete, not clean. If a worker dies all the same, the job is closed
  as an error that names the file it was reading.
- **With ClamAV installed, a scan skipped 26 of its own rules (SERV-73).** Only
  the web-shell-kit rules ran beside ClamAV, so a downloader scrambled with
  `goto` was left in place on every such server, and files ending in `.php0`,
  `.php8` or `.pht` were never opened by anything. All rules now run in every
  kind of scan, and the monitor, which lacked eight of them, has them all. The
  `goto` rule acts and recognises more spellings; the other newly running rules
  report only for now. A file that decodes hidden code and runs it is reported
  wherever it is, and quarantined in a folder nested three times inside itself
  (images/images/images), where a web-shell kit put its copies.
- **An upload page with no login was not found (SERV-74).** Any visitor could
  save a file under any name on the site. Both engines now find a page that
  prints an upload form, saves the file under the visitor's name for it and
  asks nobody who they are, in any folder, and quarantine it. A check in a
  comment does not count as one. A page that loads other code first, limits the
  file type, or cannot be followed is only reported.
- **PHP hidden in a .gif, .ico, .js, .css or .ttf file was not found
  (SERV-75).** No rule opened those names. The first 512 bytes are read now, and
  the rest only of a file that starts as PHP. The finding says that another
  file probably loads this one and has to be found too. A stylesheet built by
  PHP and an ordinary `index.php.bak` are left alone.
- **The ALFA hacker toolkit's folder was walked past (SERV-76).** It holds
  command scripts, links to the rest of the server and copies of other sites'
  settings files with their database passwords. The folder is one finding and
  stays; the scripts and the copied settings are quarantined, and the
  administrator gets one alert with how many passwords to change. Links are
  counted and never followed. Nothing outside the folder is touched, no
  password is written to a log or a row, and a customer's own page does not
  show the other accounts the files are named after.
- **A plugin was taken apart during its own update (SERV-77).** WordPress keeps
  the old version of a plugin in a backup folder until the new one works. Its
  genuine files matched one text pattern and were quarantined, and the rollback
  went with them. Both engines now recognise wordpress.org's own files there.
  For a premium plugin or a theme, one pattern alone only reports; the rules and
  fingerprints act there as anywhere.
- **An unfinished WordPress update was pushed back by our core repair
  (SERV-84).** On two sites an automatic update from 7.0 to 7.2 replaced one
  core file and stopped; the core check then put the 7.0 copy of that file back,
  and the same thing repeated about every 12 hours. A core file that is
  wordpress.org's own content of another release is no longer restored,
  quarantined or learned from; the product now ships the checksums of every
  release from 5.0 on to know. If a site is still a mix of two releases an hour
  after the update began, it is reported once a day, with what the update left
  behind. Content that belongs to no release is still repaired, also during an
  update, so a fake update folder does not switch the repair off. This does not
  make a failing update finish: in our test WordPress itself stopped, because
  one core file could not be written by the account. The report says so when
  that is the case.
- **A scan could take genuine encoded billing modules out of a live site
  (SERV-83).** On a server without ClamAV, with auto-quarantine on, the oldest
  pattern (`base64_decode_exec`: a decode and an `eval()` on one line) was
  enough to quarantine a file, and that is how such modules are sold. It now
  reports and says why. When a rule, a fingerprint or another pattern also
  matches, the file is still moved.
- **Hidden file managers were not found (SERV-82).** One-file managers, plain
  or scrambled with `goto`, sat as `index.php` or `about.php` in made-up folders;
  one was used to put a defaced home page back. The new `standalone_file_manager`
  rule, in every kind of scan and in the monitor, looks at what the request can
  make the file do: list, upload, delete, rename, write and chmod. It
  quarantines a file that asks nobody for a login, is scrambled, or lies in a
  folder only WordPress writes to. One with its own login, or a check by the site's software, is
  reported, since the owner may have installed it. Plugins, WP File Manager, phpMyAdmin
  and Tiny File Manager are not moved. Two more kinds found beside them are
  covered too: a long encoded string run through functions with made-up names,
  which is reported only when it has the marks of software sold encoded; and a
  working PHP script in a WordPress folder for stylesheets, pictures or scripts,
  at a path that no release has. And files that open the database with a
  password written into them, add an administrator and then delete themselves
  are now quarantined by the scan and the monitor; with ClamAV the scan did not
  report them at all. 29 more fingerprints ship.
- **Wordfence's own data files became "critical, returning malware"
  (SERV-85).** On one site the monitor quarantined a genuine file of
  `wp-content/wflogs` three times in 40 seconds: first for a run of encoded
  characters, then as critical because Wordfence had written it again, then by
  the fingerprint it had just learned from it. Data after an unconditional
  `exit` and `__halt_compiler()` at the top of a file cannot run, and is no longer
  judged as code. A finding that rests only on "something here is encoded" never
  becomes critical and is never learned from; after two quarantines in a day the
  file stays and you get one alert. A real shell that comes back is still
  critical, learned from and removed. The update forgets what was learned this
  way and marks the files already in quarantine for you to check; it restores
  none.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
