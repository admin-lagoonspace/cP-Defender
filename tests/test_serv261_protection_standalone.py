#!/usr/bin/env python3
"""SERV-261: the Protection tile said "Could not check" on every plain-Linux install.

On standalone installs the panel does not call the API router directly. The
root helper (backend/daemon/panel_helper.py) forwards only the modules in its
MODULES list, and 'protection' was not in it. GET protection/summary was
refused with 404 before the router ever saw it, the panel asks for that route
with quiet404, so the dashboard's Protection tile showed "Could not check: the
server did not report on its protection layers" on every Linux install, while
the same panel under cPanel showed the real verdict.

tests/test_panel_helper.py was meant to keep the two lists equal, but its
pattern only matched `case 'x': $response = routeX(...)`. 'protection' is
routed as `case 'protection':` followed by Auth::requireRole on the next line,
so the check passed with the module missing.

What is asserted, against the helper's real route check:
  1. protection/summary is accepted (it was refused with 404).
  2. every module the panel's api.js calls is accepted, so the next one the
     panel gains cannot go missing on Linux the same way.
  3. every case label in the router's dispatcher is accepted.
"""
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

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


spec = importlib.util.spec_from_file_location(
    'panel_helper', os.path.join(REPO, 'backend', 'daemon', 'panel_helper.py'))
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)


def accepted(route):
    """(True, '') when the helper forwards the route, else (False, reason)."""
    try:
        h._check_route(route)
        return True, ''
    except h.Refused as e:
        return False, '%s (%s)' % (e, getattr(e, 'code', '?'))


# ── 1. the reported route ────────────────────────────────────────────────────
good, why = accepted('protection/summary')
ok(good, 'THE REPORTED BUG: the standalone helper forwards protection/summary to the '
         'router, so the Protection tile gets the real verdict instead of "Could not '
         'check" (it was refused: %s)' % (why or 'n/a'))

with open(os.path.join(REPO, 'frontend', 'js', 'api.js'), encoding='utf-8') as fh:
    api_js = fh.read()
ok(re.search(r"protectionSummary:\s*\(\)\s*=>\s*req\('GET',\s*'protection/summary'", api_js) is not None,
   'and that is the route the panel actually asks for')

# ── 2. every module the panel calls ──────────────────────────────────────────
panel_mods = sorted(set(re.findall(r"req\(\s*'[A-Z]+'\s*,\s*[`']([a-z]+)/", api_js)))
missing = [m for m in panel_mods if m != h.OWNER_MODULE and not accepted(m + '/x')[0]]
ok(len(panel_mods) >= 20, 'the panel\'s routes were found in api.js (%d modules)' % len(panel_mods))
ok(missing == [],
   'PARITY: every module the panel calls is forwarded on Linux, so no tile or page '
   'can work under cPanel and silently fail on a standalone install; refused: %s' % missing)

# ── 3. every module the router dispatches ────────────────────────────────────
with open(os.path.join(REPO, 'backend', 'api', 'index.php'), encoding='utf-8') as fh:
    router = fh.read()
disp = router[router.index('// ── Route dispatcher'):]
disp = disp[:disp.index('default:')]
router_mods = sorted(set(re.findall(r"^\s*case '([a-z]+)':", disp, re.M)))
ok('protection' in router_mods, 'the router does dispatch protection (so the fix is the helper\'s list)')
not_fwd = [m for m in router_mods if not accepted(m + '/x')[0]]
ok(not_fwd == [], 'every module the router dispatches is forwarded by the helper; refused: %s' % not_fwd)

print('')
print('%d passed, %d failed' % (_passed, _failed))
sys.exit(1 if _failed else 0)
