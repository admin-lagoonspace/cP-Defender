# Plugin false-positive corpus

Real files from real WordPress plugins that the `self_healing_dropper` rule
matched in v4.39.2, in both `Heuristics::evaluate()` and the monitor's
`heuristic()`. The monitor quarantines a critical match the moment the file is
written, so every one of these would have been moved out of a customer's site
on the next install or update of the plugin, and the plugin would have fatalled
on the next request.

`tests/test_self_healing_dropper.php` and `tests/test_self_healing_dropper.py`
hand each file to the engines at
`/home/acct/public_html/wp-content/plugins/<slug>/<relative path>` and assert
that `self_healing_dropper` does not fire. They do not assert "no finding at
all": other rules fire on some of these files, and that is a separate ticket.

## Why the files are gzipped

The 13 files total 1,114,217 bytes uncompressed, over the 1 MB budget for
committed fixtures; `wordfenceClass.php` alone is 419 KB. Compressed they are
about 255 KB. The content is byte-for-byte the file from the wordpress.org zip:
`gzip -9 -n`, nothing else. The tests decompress each one and check its sha256
against `MANIFEST.tsv` before using it, so an edited fixture fails rather than
quietly testing something else. Do not edit them; replace them from the zip.

A fixture listed in `MANIFEST.tsv` and missing from disk is a test failure,
not a skip.

## Source

All from `https://downloads.wordpress.org/plugin/<slug>.<version>.zip`,
downloaded 2026-12-05.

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

The sha256 and size of each file are in `MANIFEST.tsv`. The files are
redistributed unmodified under their own licences, which permit verbatim
copies; they are test data and are never packaged.

The full corpus (16,120 `.php` files across the nine zips above) is checked by
`tests/shakaal/self_healing_dropper_corpus.sh`, which needs the network and so
is not part of `tests/run.php`.
