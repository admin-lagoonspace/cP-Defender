#!/bin/bash
# self_healing_dropper over the full plugin corpus (SERV-43, R5).
#
# Downloads the pinned wordpress.org zips, runs BOTH engines over every
# .php file at /home/acct/public_html/wp-content/plugins/<slug>/<path>, and
# prints per plugin/version how many files were checked and how many matched
# self_healing_dropper. Any non-zero count is a failure (exit 1). Also prints
# scanner/monitor disagreements, preg_last_error() hits, and total time spent
# in Heuristics::evaluate() and monitor.heuristic().
#
# Needs the network, so it is NOT part of tests/run.php. Run it in docker:
#
#   docker compose -f docker/compose.yml run --rm --entrypoint bash test \
#       /opt/serverscrub-src/tests/shakaal/self_healing_dropper_corpus.sh
#
# Timing comparison: set BASELINE_DIR to a full checkout of v4.39.2 (e.g.
# `git worktree add /tmp/base v4.39.2`; Heuristics.php needs its sibling
# libs), and the same corpus is timed against it too. The resource bound is
# +10% on each engine.
#
#   REPO=<repo root>        default: two levels above this script
#   CORPUS=<dir>            default: /tmp/shd-corpus (zips are cached there)
set -euo pipefail

REPO="${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}"
CORPUS="${CORPUS:-/tmp/shd-corpus}"
# The nine from R5; then the Elementor versions production runs; then the
# plugins the first correction still flagged (Shakaal, round 2: UpdraftPlus on
# 20 production sites, WPvivid on 10, WP File Manager on 5, Sucuri on 1) and
# Really Simple Security, which the round-2 rework flagged in a 73-package run.
# wordpress.org does not keep WP File Manager 8.0.7 as a versioned zip, so it
# is fetched as <slug>.latest and its version printed; the 8.0.7 file that
# matched is committed under tests/fixtures/plugin-fp regardless.
PLUGINS="elementor.4.4.2 elementor.3.25.11 elementor.3.5.6 elementor.2.9.14
woocommerce.11.3.1 wordpress-seo.29.0 jetpack.16.4 wordfence.9.2.0 wpforms-lite.2.0.5.3
elementor.3.34.0 elementor.4.1.1 elementor.4.1.4 elementor.4.1.5 elementor.4.2.0 elementor.4.2.2
elementor.4.2.3 elementor.4.2.4 elementor.4.3.2
sucuri-scanner.2.8.2 updraftplus.1.26.16 wpvivid-backuprestore.0.9.140 ninjafirewall.4.11
really-simple-ssl.9.8.5 wp-file-manager.latest"

mkdir -p "$CORPUS/zips" "$CORPUS/x"
for pv in $PLUGINS; do
    z="$CORPUS/zips/$pv.zip"
    url="https://downloads.wordpress.org/plugin/$pv.zip"
    case "$pv" in *.latest) url="https://downloads.wordpress.org/plugin/${pv%.latest}.zip" ;; esac
    [ -s "$z" ] || curl -fsSL -o "$z" "$url"
    if [ ! -d "$CORPUS/x/$pv" ]; then
        mkdir -p "$CORPUS/x/$pv.tmp"
        unzip -qo "$z" -d "$CORPUS/x/$pv.tmp"
        mv "$CORPUS/x/$pv.tmp" "$CORPUS/x/$pv"
    fi
    case "$pv" in *.latest)
        echo "$pv is version $(grep -m1 -i '^Stable tag:' "$CORPUS/x/$pv"/*/readme.txt | sed 's/.*: *//')" ;;
    esac
done

WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT

cat > "$WORK/scan.php" <<'PHP'
<?php
// php scan.php <repo> <corpus/x> <cases.json out>
require $argv[1] . '/backend/lib/Heuristics.php';
$corp = rtrim($argv[2], '/');
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($corp, FilesystemIterator::SKIP_DOTS));
$cases = []; $t = 0.0; $perr = 0;
foreach ($it as $f) {
    $f = (string)$f;
    if (substr($f, -4) !== '.php') continue;
    $parts = explode('/', substr($f, strlen($corp) + 1));
    $tag = array_shift($parts);
    $v = '/home/acct/public_html/wp-content/plugins/' . implode('/', $parts);
    $c = file_get_contents($f);
    $s = microtime(true);
    $r = Heuristics::evaluate($v, $c);
    $t += microtime(true) - $s;
    if (preg_last_error() !== PREG_NO_ERROR) { $perr++; fwrite(STDERR, "PREG_ERROR " . preg_last_error() . " $tag " . implode('/', $parts) . "\n"); }
    if (method_exists('Heuristics', 'storedPayloadToFile')) {
        Heuristics::storedPayloadToFile($c);
        if (preg_last_error() !== PREG_NO_ERROR) { $perr++; fwrite(STDERR, "PREG_ERROR(flow) $tag " . implode('/', $parts) . "\n"); }
    }
    $hit = $r && ($r['name'] === 'self_healing_dropper' || in_array('self_healing_dropper', $r['also'], true));
    $cases[] = [$tag, $v, $f, $hit];
}
file_put_contents($argv[3], json_encode($cases));
printf("scanner  PHP %s  Heuristics::evaluate() total %.3fs  preg errors: %d\n", PHP_VERSION, $t, $perr);
exit($perr ? 3 : 0);
PHP

cat > "$WORK/scan.py" <<'PY'
# python3 scan.py <repo> <cases.json>  -- adds the monitor's verdict and time
import importlib.util, json, os, sys, tempfile, time
repo, cases_file = sys.argv[1], sys.argv[2]
os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
spec = importlib.util.spec_from_file_location('m', repo + '/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
full = list(m.HEUR); only = [r for r in full if r[0] == 'self_healing_dropper']
cases = json.load(open(cases_file))
t = 0.0
for c in cases:
    data = open(c[2], 'rb').read()
    m.HEUR = full
    s = time.time(); m.heuristic(c[1], data); t += time.time() - s
    m.HEUR = only
    c.append(m.heuristic(c[1], data) is not None)
json.dump(cases, open(cases_file, 'w'))
print('monitor  Python %s  monitor.heuristic() total %.3fs' % (sys.version.split()[0], t))
PY

run() {  # run <label> <dir holding backend/>
    echo "== $1"
    php "$WORK/scan.php" "$2" "$CORPUS/x" "$WORK/cases.json"
    python3 "$WORK/scan.py" "$2" "$WORK/cases.json"
}

[ -n "${BASELINE_DIR:-}" ] && run "baseline ($BASELINE_DIR)" "$BASELINE_DIR"
run "candidate ($REPO)" "$REPO"

python3 - "$WORK/cases.json" <<'PY'
import json, sys
cases = json.load(open(sys.argv[1]))
per = {}
bad = 0
for tag, vpath, real, php, py in cases:
    n, h = per.get(tag, (0, 0))
    per[tag] = (n + 1, h + (1 if (php or py) else 0))
    if php or py:
        print('MATCH  %-24s %s  scanner=%d monitor=%d' % (tag, vpath, php, py))
    if php != py:
        bad += 1
        print('DISAGREE %-22s %s  scanner=%d monitor=%d' % (tag, vpath, php, py))
print()
print('%-24s %7s %22s' % ('plugin.version', 'files', 'self_healing_dropper'))
for tag in sorted(per):
    n, h = per[tag]
    print('%-24s %7d %22d' % (tag, n, h))
    bad += h
print('%-24s %7d' % ('total', len(cases)))
print('RESULT: %s' % ('PASS' if bad == 0 else 'FAIL (%d)' % bad))
sys.exit(1 if bad else 0)
PY
