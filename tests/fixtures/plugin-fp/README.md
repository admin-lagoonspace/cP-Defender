# Plugin false-positive corpus

Real files from real WordPress plugins that the `self_healing_dropper` rule
matched in v4.39.2, in both `Heuristics::evaluate()` and the monitor's
`heuristic()`. The monitor quarantines a critical match the moment the file is
written, so every one of these would have been moved out of a customer's site
on the next install or update of the plugin, and the plugin would have fatalled
on the next request.

The first correction of the rule still matched seven more files, in plugins
production runs widely: Sucuri Security, UpdraftPlus (20 sites), WPvivid (10),
WP File Manager (5) and NinjaFirewall. Those are here too (Shakaal, round 2),
with two Really Simple Security files that v4.39.2 also matched and the
round-2 rework briefly matched again.

Two files here were never matched by a shipped version. Hyper Cache's main
`plugin.php`, which builds its `advanced-cache.php` drop-in from the template
in its own directory with its settings filled in. The round-3 rework flagged
it (Shakaal, round 3), and with auto-quarantine on that is the plugin's main
file gone on install. It is marked `unreleased` in `MANIFEST.tsv`, and it is
not on the withdrawal list: no shipped version learned anything from it.
WP Time Capsule's `Pro/Staging/init.php` is the same case (Shakaal, round 4):
it reads a staging site's `index.php` from a path held in a setting and writes
it back in place, which rounds 3 and 4 flagged.

`tests/test_self_healing_dropper.php` and `tests/test_self_healing_dropper.py`
hand each file to the engines at
`/home/acct/public_html/wp-content/plugins/<slug>/<relative path>` and assert
that `self_healing_dropper` does not fire. They do not assert "no finding at
all": other rules fire on some of these files, and that is a separate ticket.

## Why the files are gzipped

The 24 files total 1,739,513 bytes uncompressed, over the 1 MB budget for
committed fixtures; `wordfenceClass.php` alone is 419 KB. Compressed they are
378,972 bytes. The content is byte-for-byte the file from the wordpress.org zip:
`gzip -9 -n`, nothing else. The tests decompress each one and check its sha256
against `MANIFEST.tsv` before using it, so an edited fixture fails rather than
quietly testing something else. Do not edit them; replace them from the zip.

A fixture listed in `MANIFEST.tsv` and missing from disk is a test failure,
not a skip.

## Source

All from `https://downloads.wordpress.org/plugin/<slug>.<version>.zip`,
downloaded 2026-12-05, except WP File Manager: wordpress.org keeps no versioned
zip of 8.0.7, so it came from `wp-file-manager.zip`, which was 8.0.7 that day.

| Plugin | Version | Licence | Files here |
|---|---|---|---|
| Elementor (`elementor`) | 4.4.2 (current) | GPLv3 | `core/files/uploads-manager.php`, `includes/template-library/sources/local.php` |
| Elementor | 3.25.11 | GPLv3 | the same two |
| Elementor | 3.5.6 | GPLv3 | the same two |
| Elementor | 2.9.14 | GPLv3 | `includes/template-library/sources/local.php` |
| WooCommerce (`woocommerce`) | 11.3.1 (current) | GPLv3 | `includes/admin/class-wc-admin-settings.php`, `includes/emails/class-wc-email.php` |
| Wordfence (`wordfence`) | 9.2.0 (current) | GPLv3 | `lib/wfConfig.php`, `lib/wfUtils.php`, `lib/wordfenceClass.php`, `waf/bootstrap.php` |
| Yoast SEO (`wordpress-seo`) | 29.0 (current) | GPLv3 | none: no file matched |
| Jetpack (`jetpack`) | 16.4 (current) | GPLv2 or later | none: no file matched |
| WPForms Lite (`wpforms-lite`) | 2.0.5.3 (current) | GPLv2 or later | none: no file matched |
| Sucuri Security (`sucuri-scanner`) | 2.8.2 | GPLv2 or later | `src/option.lib.php` |
| UpdraftPlus (`updraftplus`) | 1.26.16 | GPLv3 or later | `central/modules/posts.php` |
| WP File Manager (`wp-file-manager`) | 8.0.7 | GPLv2 or later | `lib/php/elFinder.class.php` |
| WPvivid Backup (`wpvivid-backuprestore`) | 0.9.140 | GPLv3 or later | `includes/customclass/class-wpvivid-one-drive.php`, `includes/customclass/class-wpvivid-send-to-site.php` |
| NinjaFirewall (`ninjafirewall`) | 4.11 | GPLv3 or later | `lib/class-import-export.php`, `lib/settings_security_rules_update.php` |
| Really Simple Security (`really-simple-ssl`) | 9.8.5 | GPLv2 | `functions.php`, `security/firewall-manager.php` |
| Hyper Cache (`hyper-cache`) | 3.4.4 (current) | GPLv2 or later | `plugin.php` (downloaded 2026-12-10) |
| WP Time Capsule (`wp-time-capsule`) | 1.22.30 (current) | GPLv2 or later | `Pro/Staging/init.php` (downloaded 2026-12-11) |

The sha256 and size of each file are in `MANIFEST.tsv`. The files are
redistributed unmodified under their own licences, which permit verbatim
copies; they are test data and are never packaged.

The full corpus (every `.php` file in the zips above, plus the Elementor
versions production runs and Really Simple Security) is checked by
`tests/shakaal/self_healing_dropper_corpus.sh`, which needs the network and so
is not part of `tests/run.php`.
