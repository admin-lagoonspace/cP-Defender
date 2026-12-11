# Plugin gate (SERV-45 R6)

130 of 174 production WordPress sites run Elementor. A December rule that
fires on Elementor, WooCommerce or a backup plugin quarantines live customer
code with nobody watching, so every SERV-45 rule must be silent on the
plugins those sites run, and on WordPress core, before it ships.

## What runs

`python scripts/plugin_gate.py` (also step 2c-gate of `scripts/preflight.py`):

1. Downloads every zip in `plugin-gate.tsv` into a local cache
   (`%LOCALAPPDATA%/serverscrub-gate`, or `SG_GATE_CACHE`), once.
2. Checks each zip against its pinned sha256. A mismatch is a failure.
3. Runs both engines on every file: the scanner's rule set (`gate_php.php`,
   `Heuristics::evaluate`, full and ClamAV-walk modes) and the live monitor's
   (`gate_monitor.py`, `heuristic()` and `prevent_hits()`).
4. Fails on any SERV-45 finding (an indicator or a report-only December
   rule), and on any finding from the eight older rules a production dry run
   caught on 1,392 official files (charmap_obfuscation, login_token_plant,
   auth_cookie_from_request, admin_creator, self_healing_dropper,
   self_deleting_script, session_cookie_harvest, upload_backdoor_gifmask;
   `GATED` in plugin_gate.py). Other findings are counted and printed as
   SERV-44 scope; they do not fail this gate.

The corpus is 50 pinned releases: 25 plugins (the Elementor-first set and
the slugs the dry run named), 5 themes, and WordPress core. The gate runs
the rules raw: the scanner's wordpress.org checksum suppression is not
applied, because offline it does not apply on a server either.

It fails closed: a download that cannot be made, a missing PHP, an engine
that crashes or reads fewer files than the other, is a failure, never a skip.

## Adding a release

Add a row with sha256 `-`, run `python scripts/plugin_gate.py --pin`, check
the pinned value against wordpress.org, commit the row.

wordpress.org serves only the current WP File Manager release under a
versioned URL that keeps working; that row uses the unversioned URL, so the
pin will fail when a new release ships. Re-pin it then, deliberately.

## What it does not cover

Elementor Pro is not on wordpress.org and its zip is licensed, so it is not
in the repo or the cache. Its coverage is a read-only dry run on production,
done by the operator outside the repo:

    php tests/gate/gate_php.php <an Elementor Pro plugin folder>

from a checkout of this branch, on several installs, with the result (the
summary line's SERV-45 count only, no paths) noted in the ticket. It uses
the test bootstrap's throwaway database: it reads the folder, writes no
finding to the product database and never quarantines. The product CLI has
no read-only scan mode; `serverscrub scan` applies policy and must not be
used for this.

Install-and-update behaviour (WordPress writing these files through the
monitor, with auto_prevent on) is exercised in docker, not here.

## Official files (SERV-46)

Gated-rule matches on a file that is byte-identical to wordpress.org's release are counted and printed. They do not fail the gate, because the product suppresses them by checksum and records fingerprints only (`OfficialChecksums`).

The scanner engine fetches the live checksum list, and the monitor engine reads the same cache. If the gate runs offline, nothing is suppressed and the gate fails. That matches the product, which also does not suppress when it is offline.

Use `--only slug,slug` while you are adding rows. The run that counts is the full one.
