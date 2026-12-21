"""The front-end JavaScript must load: a statement inside an array literal is caught.

4.42.1 (SERV-135) put `loadWpLogin().catch(() => {});` inside the
Promise.all([...]) array of loadBruteForce(). Brackets balanced, so the only
JS check (a bracket counter; there is no Node on the build machine) passed,
and app.js threw a SyntaxError on load: every page of the panel was blank.

check-js-syntax.py now also refuses a ';' directly inside [ ] or ( ) (not a
for header), runs `node --check` on every file where Node exists, and says
"NOT a full parse" where it does not. preflight runs it on frontend/js/*.js.
"""
import os, subprocess, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHK = os.path.join(REPO, 'scripts', 'check-js-syntax.py')
fails = 0


def ok(c, why):
    global fails
    print(('PASS ' if c else 'FAIL ') + why)
    if not c:
        fails += 1


def run(src):
    d = tempfile.mkdtemp()
    p = os.path.join(d, 'x.js')
    with open(p, 'w') as f:
        f.write(src)
    r = subprocess.run([sys.executable, CHK, p], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    return r.returncode, r.stdout


bad = ("async function loadBruteForce() {\n  const [a, b] = await Promise.all([\n    API.bfStats().catch(() => null),\n"
       "  loadWpLogin().catch(() => {});\n  ]);\n}\n")
rc, out = run(bad)
ok(rc != 0, 'THE 4.42.1 BLANK PANEL: a statement inside the Promise.all array is refused')
ok('inside an array literal' in out, 'and named for what it is')
good = bad.replace("  loadWpLogin().catch(() => {});\n  ]);", "  ]);\n  loadWpLogin().catch(() => {});")
ok(run(good)[0] == 0, 'the fixed shape passes')
ok(run("for (let i = 0; i < 3; i++) { f([1, 2]); }\nfor (;;) { break; }\n")[0] == 0, 'a for header may hold ";"')
ok(run("g(a; b);\n")[0] != 0, 'a ";" inside a call\'s parentheses is refused')
ok(run("const s = `a;[${[1, 2].map(x => x).join(';')}]`; // ; [\nconst r = /[;]/;\n")[0] == 0,
   'a ";" in a string, template, regex or comment is not code')

r = subprocess.run([sys.executable, CHK], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
ok(r.returncode == 0, 'every shipped frontend/js file passes: ' + (r.stdout.strip().splitlines() or [''])[-1])
ok('node --check' in r.stdout or 'NOT a full parse' in r.stdout, 'and says whether it was a full parse')

pf = open(os.path.join(REPO, 'scripts', 'preflight.py'), encoding='utf-8').read()
ok('check-js-syntax.py' in pf, 'preflight runs it')
sys.exit(1 if fails else 0)
