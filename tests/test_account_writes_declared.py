#!/usr/bin/env python3
"""Every call that changes a file or directory is declared.

A new call that opens, writes, renames, removes or changes permissions has to
be a decision, so adding one fails here until it is listed. Counts are per
function, so a second call in a listed function fails too.

Comments and strings are not counted as calls where that can be told. Shell
commands are, where the command is written out.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

PHP = re.compile(r'(?<![\w>:$])(file_put_contents|fopen|mkdir|rmdir|unlink|rename|copy|chmod|chown|chgrp|'
                 r'lchown|lchgrp|touch|symlink|link|tempnam|move_uploaded_file|ftruncate|gzopen|extractTo)\s*\(')
SHELL = re.compile(r'(?<![\w>:$])(exec|shell_exec|passthru|system|popen|proc_open|call|run|check_call|check_output|Popen)'
                   r'\s*\([^;\n]*\b(?:rm|mv|cp|ln|chown|chmod|chgrp|tar|rsync|unzip|sed -i|touch|tee)\s')
PY = re.compile(r"\b(os\.(?:open|mkdir|makedirs|rename|replace|unlink|remove|rmdir|chmod|fchmod|chown|fchown|lchown|link|"
                r"symlink|truncate|utime)|shutil\.(?:move|copy\w*|rmtree|chown)|(?<![\w.])open)\s*\(")


def functions(text, lang):
    pat = (r'^[ \t]*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?(\w+)\s*\('
           if lang == 'php' else r'^[ \t]*def\s+(\w+)\s*\(')
    return [(m.start(), m.group(1)) for m in re.finditer(pat, text, re.M)]


def strip(text, lang):
    """Blank out comments (and Python docstrings) without moving anything."""
    def blank(m):
        return re.sub(r'[^\n]', ' ', m.group(0))
    if lang == 'php':
        text = re.sub(r'/\*.*?\*/', blank, text, flags=re.S)
        text = re.sub(r'(?m)(?<![:"\'\w])//[^\n]*', blank, text)
    else:
        text = re.sub(r'"""(?:.|\n)*?"""', blank, text)
        text = re.sub(r'(?m)^\s*#[^\n]*', blank, text)
    return text


def found():
    out = {}
    for base in ('backend', 'cpanel', 'whm'):
        for d, _, files in os.walk(os.path.join(REPO, base)):
            for f in files:
                lang = {'.php': 'php', '.py': 'py'}.get(os.path.splitext(f)[1])
                if not lang:
                    continue
                p = os.path.join(d, f)
                rel = os.path.relpath(p, REPO).replace('\\', '/')
                with open(p, encoding='utf-8', errors='replace') as fh:
                    text = strip(fh.read(), lang)
                fns = functions(text, lang)
                for m in (PHP if lang == 'php' else PY).finditer(text):
                    if text[max(0, m.start() - 9):m.start()].endswith('function '):
                        continue
                    name = ''
                    for at, n in fns:
                        if at < m.start():
                            name = n
                    out.setdefault(rel, {}).setdefault(name, []).append(m.group(1))
                for m in SHELL.finditer(text):
                    name = ''
                    for at, n in fns:
                        if at < m.start():
                            name = n
                    out.setdefault(rel, {}).setdefault(name, []).append(m.group(1) + ' (shell)')
    return out


if __name__ == '__main__':
    got = found()
    if '--print' in sys.argv:
        for rel in sorted(got):
            for fn in sorted(got[rel]):
                print('%s\t%s\t%d\t%s' % (rel, fn, len(got[rel][fn]), ','.join(sorted(set(got[rel][fn])))))
        sys.exit(0)
    table = {}
    with open(os.path.join(HERE, 'account_writes_declared.txt'), encoding='utf-8') as fh:
        for line in fh:
            if line.strip() and not line.startswith('#'):
                rel, fn, n = line.rstrip('\n').split('\t')
                table[(rel, fn)] = int(n)
    bad = 0
    for rel in sorted(got):
        for fn in sorted(got[rel]):
            n = len(got[rel][fn])
            want = table.get((rel, fn), 0)
            if n != want:
                bad += 1
                print('FAIL %s %s(): %d file-changing call(s) %r, %d declared. Is that intended? See '
                      'tests/account_writes_declared.txt' % (rel, fn, n, sorted(set(got[rel][fn])), want))
    for rel, fn in sorted(table):
        if fn not in got.get(rel, {}):
            bad += 1
            print('FAIL %s %s() is declared and has none' % (rel, fn))
    if any(rel == 'backend/lib/AccountFiles.php' for rel, _ in table):
        bad += 1
        print('FAIL AccountFiles.php has a file-changing call of its own')
    if not bad:
        print('PASS all %d functions that change files are declared' % len(table))
    sys.exit(1 if bad else 0)
