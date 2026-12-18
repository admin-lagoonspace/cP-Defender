# ServerScrub 4.41.2

[4.41.2] - 2026-12-18

### Added

- **"Not malware" can be undone in bulk.** 143 verdicts given in one go had
  to be withdrawn one click at a time. The verdict list now has a tick per row,
  "tick all" and **Undo selected** (up to 500 at once). Each verdict it could
  not withdraw is reported.
- **An attacker's entry registry, and every shell it lists, are taken out.**
  Prod, 17 Dec: `image/g_entry_registry.json` listed the shells planted at
  `<site>/<2-6 random chars>/index.php`. Beside it were `app.php`, `app.php.bak`,
  `.b26_sed_bak/` and a `log.txt`; nothing named any of them.
  - The registry is recognised by its JSON structure, whatever its name.
  - Each PHP file it lists as created is quarantined with a copy kept, as long as it is inside the
    account and not in the site root, wp-admin or wp-includes. A listed file that fails those checks
    is reported only.
  - The loader and backups beside the registry are quarantined. The print_r log is reported.
  - The monitor does the same.
- **A shell stash in a top-level folder is quarantined, no longer only reported.**
  Hex-named PHP files of 40-330 KB that ran eval on base64/rot13-decoded `$_POST`, plus a
  17 KB uploader, were listed as "suspected" (`eval_decoded_payload`) for three days.
  - `shell_stash_dir` (critical) acts on such a file in a folder one level below a site root,
    never a `wp-*` folder.
  - It acts on the `index.php` uploader only when two such files sit beside it.
  - At most 8 neighbours are read, 512 KB each.
- WP-Optimize's `uploads/wpo/server-signature/{on,off}/test.php` is no longer reported as
  PHP in uploads. Only the exact tester passes: one line more and it is reported again.
- **The "vault" attack kit in WordPress uploads is found and quarantined.** On
  one production site an attacker kept a hidden folder in uploads with a
  manifest of the site files it had changed, a history, and read-only PHP
  blobs named as images and backups. The payload was a "font" in a hidden
  .static folder and site snapshots sat four hidden hex folders deep. None of
  these names is a file the scan read, so nothing was reported. The manifest
  is now recognised by its structure, and with it every file in its folder,
  the fake font and the snapshots. All are quarantined with a copy kept and
  never learned from. The site files the manifest says it changed, if they
  still carry the kit's checksum, are listed for review and left in place.
  A second site had the same kit elsewhere: the manifest in var/cache/, the
  backups in runtime/cache/ and uploads/.static/vendor/, the payload at
  cache/.sys.ttc, and PHP under .woff2/.webp/.png names in nested hidden hex
  folders. Nothing depends on fixed paths any more: a manifest is
  recognised in any hidden folder, the backups by what it names, any hidden
  "font" that is not a font is the payload, and two or more hidden 6-hex
  folders in a row anywhere are the nest.
- **PHP moved into a copy-named folder in WordPress core is acted on.** PHP
  files with old dates were moved into new folders named like their parent
  (wp-admin/css/colors/ocean/ocean/, wp-includes/js/jcrop/jcrop/) under
  media names. No WordPress release has such a folder. PHP code in one inside
  wp-admin or wp-includes is now high and quarantined with a copy kept, even
  when the code shows nothing harmful. Plugins' own folders are never judged
  by this rule.
- **Three back doors the scan missed on that site are caught, and the
  probe for them is refused.** Each was an index.php in a copy-named folder
  inside a genuine plugin or theme (wpforms-lite/includes/includes/,
  twentytwentyfive/twentytwentyfive/, one-click-demo-import/assets/assets/).
  PHP in such a folder is now high and quarantined when the official file
  list of the installed version does not have it. Plugins do ship such
  folders (guzzle/guzzle, phpseclib/phpseclib), and those are left alone.
  Without a list (premium plugins, most themes) it is only reported. Both
  disguises are rules of their own: several evals decoding base64, hex and
  rot13 on one long line, and code built from one variable used hundreds
  of times that runs what it builds. Neither fired on 72,099 PHP files from
  63 popular plugins and WordPress core. The WAF refuses requests for
  cache.php in a copy-named folder (images/images/cache.php and the like),
  which public scanners use to look for this family.

### Fixed

- **"Cleared by" said "unknown" on every verdict.** The API read a user name
  the session does not carry. Verdicts, undo and prevent now record who did it.
- **Scanner blocking: fewer real visitors refused, and script probes
  disguised as static files are now counted.** Several people behind one
  office or carrier address following one dead link, and SEO crawlers
  re-checking dead links, are no longer refused.
- **firewalld: an operator's unsaved rules are kept.** Every ServerScrub
  firewalld change ended in a reload, which drops rules added without
  `--permanent`. Blocks, unblocks and uninstall now change the saved and
  running rules directly. The one reload the ipset needs is refused while
  unsaved rules exist, and a block then says why it could not be made
  (it used to give firewalld's bare "INVALID_IPSET").
- **A gate stamp must be signed.** A stamp listing every row as PASS could be
  written by hand. run.sh now signs it (HMAC-SHA256, with a key kept outside
  the repository), and check-gate refuses a stamp that is unsigned, edited,
  or signed with another key. Anyone who can read the key can still sign.
- **The self-check no longer reports a healthy install as broken.**
  - It takes a PHP that can open the database (CLI with pdo_sqlite).
  - A database it cannot read is one FAIL with the reason, not seven
    "Table missing".
  - Its first lines name the test.sh that ran, so a report after an update
    shows whether it was the new one.
- **An operator's incident-response folder was quarantined.** The daily
  scan took 21,621 files from it, including ServerScrub's own quarantine
  backups, although it was excluded: the ClamAV walk ignored exclusions
  (fixed below). A root-owned folder outside every account that holds a root-owned file
  named `.serverscrub-noscan` is now never scanned by any engine. The marker
  is ignored in an account's home or web root, and wherever anyone but root
  can write to it or to a folder above it. The panel's exclusions
  card says so and lists it among the automatic exclusions.
- **A restored file was taken again by the next antivirus scan.** A file put
  back with `quarantine restore --apply`, which marks it not malware, was
  quarantined again by the daily ClamAV scan an hour later. Marking a file
  not malware read the whole file, so a large one could run out of memory
  before the verdict was written. It now reads content only up to 4 MB. The
  quarantine step also checks the verdict itself, for every engine, so a
  finding recorded before the verdict cannot act on cleared bytes. We did
  not reproduce the production case; this closes the two ways we found.
- **Logs and statistics were quarantined.** The daily scan took
  logs/modsec2_*.gz, tmp/awstats/*.txt and tmp/analog/*/cache from accounts.
  They contain attack strings because they record attacks. An account's
  logs, access-logs and its awstats, analog and webalizer folders are now
  excluded by default. The file walk that feeds ClamAV had ignored every
  exclusion, including the operator's own; it now honours them.
- **Whole cPanel backups were quarantined for one hit inside.** An antivirus
  match on an archive (backup-*.tar.gz, .zip, .tar and the like) is now
  reported for a person to decide, and the archive stays where it is.
  ServerScrub's own rules that judge an archive by what it is, such as the
  vault kit's snapshots, still act.
- **A file cleared as not malware was reported again on the next site.**
  GoDaddy's sign-in mu-plugin was marked not malware on three sites and
  flagged on a fourth with the same bytes, because a verdict covered one
  full path. It now covers the same bytes at the same place in any site on
  the server: the same path from wp-content, wp-admin or wp-includes, or
  from the account's home. The same bytes anywhere else are still judged
  again.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
