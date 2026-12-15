#!/usr/bin/env python3
"""
Text from outside is shown as text, everywhere in the panel.

Found while testing 4.40.3. A file can be named `<img src=x onerror=...>.php`
and so can a mail attachment. Such a name came back inside an error message,
toast() wrote the message with innerHTML, and the script ran in the panel of
root. About 130 other places put a value into the page unescaped; most of them
hold names that strangers choose.

The check is scripts/check-js-escape.py. This proves that it finds each kind of
such a place, since a check that finds nothing looks exactly like a clean file.
"""
import importlib.util
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(REPO, 'scripts', 'check-js-escape.py')
spec = importlib.util.spec_from_file_location('check_js_escape', SCRIPT)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
failed = 0


def ok(cond, what):
    global failed
    if cond:
        print('PASS ' + what)
    else:
        failed += 1
        print('FAIL ' + what)


HELPERS = ('function esc(v) { return String(v); }\n'
           'function jsArg(v) { return esc(JSON.stringify(String(v))); }\n'
           'function cell(v) { return "<td>" + v + "</td>"; }\n')

BAD = {
    'a file name in an error message': 'el.innerHTML = `<span>${msg}</span>`;',
    'an answer of the server, as it is': 'el.innerHTML = res.error;',
    'a mail subject, joined with +': "el.innerHTML = '<b>' + m.subject + '</b>';",
    'an attachment name in title': 'el.innerHTML = `<b title="${a.filename}">x</b>`;',
    'an account name in onclick, escaped the wrong way': "el.innerHTML = `<b onclick=\"f('${esc(a.user)}')\">x</b>`;",
    'the same with +': "el.innerHTML = '<b onclick=\"f(\\'' + esc(a.user) + '\\')\">x</b>';",
    'a list of log lines': "el.innerHTML = lines.map(l => '<div>' + l.text + '</div>').join('');",
    'a log line kept in a variable first': "const x = r.line; el.innerHTML = '<i>' + x + '</i>';",
    'text collected in a loop': "let h = ''; rows.forEach(r => { h += r.line; }); el.innerHTML = h;",
    'a value given to a function that writes a cell': 'el.innerHTML = cell(r.name);',
    'that function given to map()': "el.innerHTML = rows.map(cell).join('');",
    'one branch of a choice': "el.innerHTML = `<i>${r.n ? r.name : ''}</i>`;",
    'a fallback': "el.innerHTML = `<i>${r.name || 'x'}</i>`;",
    'an unknown status through a table': "const [a] = M[r.s] || [r.s]; el.innerHTML = `<i>${a}</i>`;",
    'insertAdjacentHTML': "el.insertAdjacentHTML('beforeend', r.line);",
    'outerHTML': 'el.outerHTML = r.line;',
    'the text of a dialog': "uiConfirm({ title: 'a', body: 'Delete ' + f.file });",
    'a dialog nobody can check': 'uiConfirm(o);',
    'an address in href': 'el.innerHTML = `<a href="${esc(r.url)}">x</a>`;',
    'an address given to .href': 'a.href = r.url;',
    'an address given to setAttribute': "a.setAttribute('href', r.url);",
    'a script given to setAttribute': "a.setAttribute('onclick', r.x);",
    'a count that is whatever the answer says': 'el.innerHTML = `<i>${r.count}</i>`;',
    'innerHTML by another way': "el['innerHTML'] = r.x;",
}
GOOD = {
    'escaped': 'el.innerHTML = `<b title="${esc(r.name)}">${esc(r.name)}</b>`;',
    'jsArg in onclick': 'el.innerHTML = `<b onclick="f(${jsArg(r.name)})">x</b>`;',
    'the number of a row in onclick': "el.innerHTML = rows.map((r, i) => `<b onclick=\"f(${i})\">${esc(r)}</b>`).join('');",
    'a number': "el.innerHTML = '<b>' + Number(r.n) + '</b>';",
    'textContent': 'el.textContent = r.name;',
    'a colour chosen here': "const c = r.ok ? 'red' : 'green'; el.innerHTML = `<b class=\"${c}\">x</b>`;",
    'a cell of something escaped': 'el.innerHTML = cell(esc(r.name));',
}
for what, src in BAD.items():
    ok(c.check_source(HELPERS + src), 'found: ' + what)
for what, src in GOOD.items():
    ok(not c.check_source(HELPERS + src), 'left alone: ' + what)

r = subprocess.run([sys.executable, SCRIPT], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
ok(r.returncode == 0, 'the panel has no such place: ' + r.stdout.decode('utf-8', 'replace').strip()[-400:])

# One that is added tomorrow is found where it is added.
for name, spot, add in (
        ('app.js', 'function noAccess(username) {\n', "  document.body.insertAdjacentHTML('beforeend', '<b>' + username + '</b>');\n"),
        ('app.js', 'function fmtNum(n) {\n', '  g("x").innerHTML = n;\n'),
        ('charts.js', '${esc(label)}</text>', '${label}')):
    with open(os.path.join(REPO, 'frontend', 'js', name), encoding='utf-8') as fh:
        src = fh.read()
    ok(src.count(spot) == 1, 'the place to add one in %s is there' % name)
    ok(c.check_source(src.replace(spot, spot + add)), 'one added to %s is found' % name)

with open(os.path.join(REPO, 'frontend', 'js', 'app.js'), encoding='utf-8') as fh:
    app = fh.read()
toast = app[app.index('function toast('):app.index('\n}', app.index('function toast('))]
ok('innerHTML' not in toast and 'text.textContent = ' in toast, 'toast() writes text, whatever its callers do')
with open(os.path.join(REPO, 'scripts', 'preflight.py'), encoding='utf-8') as fh:
    ok('check-js-escape.py' in fh.read(), 'and every release is checked')

sys.exit(1 if failed else 0)
