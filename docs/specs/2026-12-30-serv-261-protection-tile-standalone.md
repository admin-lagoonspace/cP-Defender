# SERV-261: Protection tile says "Could not check" on plain-Linux installs

Status: ready-for-shakaal
Tier: major. Size: Z. Branch: bug-serv-261 (from v4.43.2).

## Symptom

On a standalone (non-cPanel) install the dashboard's Protection tile reads
"Could not check". cPanel installs are fine.

## Cause

`backend/daemon/panel_helper.py` forwards only the modules in `MODULES` to the
PHP router. `protection` (router `case 'protection':`, added for the tile) was
never added, so `GET protection/summary` got a 404; `api.js` treats a 404 as
quiet, and the tile shows "Could not check".

`tests/test_panel_helper.py` compares `MODULES` with the router's cases, but its
regex required `$response = route` right after the case label. The protection
case starts with an `Auth::requireRole` line, so the check never saw it.

## Acceptance

- Standalone: `protection/summary` answers 200, `success`, layers >= 1.
- Every router module and every module `frontend/js/api.js` calls is accepted
  by the helper.
- The regression test fails on v4.43.2.

## Hand-off (Wasooli, 2026-12-30)

Changed:
- `backend/daemon/panel_helper.py`: `protection` added to `MODULES`.
- `tests/test_panel_helper.py`: case regex is now `^\s*case '([a-z]+)':`
  (multiline). Test change disclosed: the old pattern was wrong, not the code it
  checked; it passed vacuously for any guarded route.
- `tests/test_serv261_protection_standalone.py` (new, major tier): helper
  accepts `protection/summary`, every api.js module, every router case.
  6 PASS here; 3 FAIL against the v4.43.2 helper.
- `docker/tiers/serv261-protection.sh` + `inner/serv261-summary.py`: standalone
  install, signed admin token, real `protection/summary` through the helper.

Comparison found router-only = `['protection']`, helper-only = none.

Linux smoke (testlinux, Python 3.6.8, PHP 8.2; tree copy as SG_ROOT, no
install): real helper + real router, signed admin token. This branch:
`protection/summary` 200, success, 6 layers; `dashboard/stats` 200. Same run
with the v4.43.2 helper: `protection/summary` 404, control 200.

Not run: the Docker tier script itself (Docker Desktop down) and a full
standalone `install.sh` on testlinux.

Shakaal, look hardest at: whether the token the inner script signs matches what
the real panel login issues (sub/role), so a 200 here means a 200 for a user.
