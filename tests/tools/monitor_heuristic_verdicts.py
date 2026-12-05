"""Run the real-time monitor's heuristic() over a list of files.

DEVELOPMENT ONLY. Used by tests/test_self_healing_dropper.php and
tests/shakaal/self_healing_dropper_corpus.sh to compare the monitor's verdict
with Heuristics::evaluate() on the same bytes at the same path.

    python3 monitor_heuristic_verdicts.py <cases.json> [rule]

cases.json is a JSON list of [virtual_path, file_on_disk]. Prints a JSON list,
one entry per case: {"best": [rule, severity] or null, "rule": [...] or null}.

"best" is what the monitor would act on. "rule" is the verdict with the HEUR
table cut down to the named rule alone: heuristic() returns one winner, so a
second critical rule earlier in the table would otherwise hide whether the
named rule fired at all, and parity with Heuristics::evaluate()'s `also` list
could not be checked.

Python 3.6: the monitor runs on AlmaLinux 8's interpreter, and so must
anything that loads it.
"""
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DAEMON = os.path.join(os.path.dirname(os.path.dirname(HERE)), 'backend', 'daemon', 'monitor.py')


def main():
    with open(sys.argv[1], 'r') as fh:
        cases = json.load(fh)
    rule = sys.argv[2] if len(sys.argv) > 2 else 'self_healing_dropper'
    os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
    spec = importlib.util.spec_from_file_location('sg_monitor_verdicts', DAEMON)
    mon = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mon)
    full = list(mon.HEUR)
    only = [r for r in full if r[0] == rule]
    if not only:
        sys.stderr.write('no rule named %s in monitor.HEUR\n' % rule)
        sys.exit(2)
    out = []
    for vpath, real in cases:
        with open(real, 'rb') as fh:
            data = fh.read()
        mon.HEUR = full
        best = mon.heuristic(vpath, data)
        mon.HEUR = only
        one = mon.heuristic(vpath, data)
        out.append({'best': list(best) if best else None,
                    'rule': list(one) if one else None})
    mon.HEUR = full
    sys.stdout.write(json.dumps(out))


if __name__ == '__main__':
    main()
