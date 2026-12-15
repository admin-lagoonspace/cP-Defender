#!/usr/bin/env python3
"""
Every value that goes into HTML must be escaped, or be something that cannot
hold markup.

THE BUG THIS EXISTS FOR
-----------------------
Text from outside came back inside an error message, toast() wrote the message
with innerHTML, and the browser read it as markup, in the panel of root. esc()
existed and was used in hundreds of places; it was missing in a few, and
nothing looked for those.

WHAT IT DOES
------------
Reads the JavaScript (no browser, no node) and looks at

  * every ${...} in a template that holds markup,
  * every value joined with + to a string that holds markup,
  * every value given to innerHTML, outerHTML or insertAdjacentHTML, and to the
    body of uiConfirm() and uiAlert(), which put it there,
  * every address given to .href or .src.

A value passes when it is shown to be harmless: esc(x), jsArg(x), a number, a
literal, a choice between such values, or a variable or function of the same
file that is only ever given such values. Everything else is reported. There
is no list of exceptions to add to: escape the value instead.

In an on* attribute esc() is NOT enough. The browser undoes it before it reads
the script, so `onclick="f('${esc(name)}')"` runs what is in name. Only
numbers and jsArg(x) pass there. An href or src must begin with fixed text or
pass through safeUrl(), or it could be a javascript: address.

Exit 0 clean, 1 on findings. Runs on Python 3.6.
"""
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ['frontend/js/api.js', 'frontend/js/charts.js', 'frontend/js/app.js', 'frontend/index.html']

DIALOGS = ('uiConfirm', 'uiAlert')
ESCAPES = {'esc', 'jsArg', 'safeUrl', 'encodeURIComponent'}
NUMBERS = {'Number', 'parseInt', 'parseFloat', 'isNaN', 'isFinite', 'Boolean'}
# Give a number, a yes or no, or a date, whatever they are given.
NUM_METHODS = {'toFixed', 'getTime', 'indexOf', 'includes', 'startsWith', 'endsWith', 'some', 'every', 'has',
               'test', 'toLocaleDateString', 'toLocaleTimeString', 'toISOString'}
# Give nothing that was not in what they were given.
KEEP_METHODS = {'trim', 'slice', 'toLowerCase', 'toUpperCase', 'reverse', 'filter', 'padStart', 'repeat', 'toString', 'sort', 'charAt'}
MARKUP = re.compile(r'<[a-zA-Z/!]')
PUNCT = ['===', '!==', '...', '**=', '>>>', '<<=', '>>=', '&&=', '||=', '??=', '=>', '==', '!=', '<=', '>=', '&&',
         '||', '??', '?.', '++', '--', '+=', '-=', '*=', '/=', '%=', '<<', '>>', '**']
STATEMENT = ('const', 'let', 'var', 'if', 'for', 'return', 'else')


class Tok(object):
    __slots__ = ('k', 'v', 'pos', 'parts')

    def __init__(self, k, v, pos, parts=None):
        self.k, self.v, self.pos, self.parts = k, v, pos, parts


def lex(s, i, stop):
    """Tokens from i up to an unmatched `stop`: (tokens, the position after it)."""
    out, n, depth = [], len(s), 0
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
        elif s.startswith('//', i):
            j = s.find('\n', i)
            i = n if j < 0 else j
        elif s.startswith('/*', i):
            j = s.find('*/', i + 2)
            i = n if j < 0 else j + 2
        elif c in '"\'':
            j = i + 1
            while j < n and s[j] != c:
                j += 2 if s[j] == '\\' else 1
            out.append(Tok('str', s[i + 1:j], i))
            i = j + 1
        elif c == '`':
            parts, j, lit = [], i + 1, i + 1
            while j < n and s[j] != '`':
                if s[j] == '\\':
                    j += 2
                elif s.startswith('${', j):
                    parts.append(s[lit:j])
                    toks, j = lex(s, j + 2, '}')
                    parts.append(toks)
                    lit = j
                else:
                    j += 1
            parts.append(s[lit:j])
            out.append(Tok('tpl', '', i, parts))
            i = j + 1
        elif c.isalpha() or c in '_$':
            j = i
            while j < n and (s[j].isalnum() or s[j] in '_$'):
                j += 1
            out.append(Tok('id', s[i:j], i))
            i = j
        elif c.isdigit():
            j = i
            while j < n and (s[j].isalnum() or s[j] == '.'):
                j += 1
            out.append(Tok('num', s[i:j], i))
            i = j
        elif c == '/' and (not out or (out[-1].k == 'p' and out[-1].v not in (')', ']', '}'))
                           or out[-1].v in ('return', 'typeof')):
            j, cls = i + 1, False
            while j < n and (s[j] != '/' or cls):
                if s[j] == '\\':
                    j += 1
                elif s[j] == '[':
                    cls = True
                elif s[j] == ']':
                    cls = False
                j += 1
            j += 1
            while j < n and s[j].isalpha():
                j += 1
            out.append(Tok('re', s[i:j], i))
            i = j
        else:
            p = next((x for x in PUNCT if s.startswith(x, i)), c)
            if p == '?.' and i + 2 < n and s[i + 2].isdigit():
                p = '?'
            if stop and p == stop and depth == 0:
                return out, i + 1
            depth += {'{': 1, '}': -1}.get(p, 0)
            out.append(Tok('p', p, i))
            i += len(p)
    return out, i


def is_p(t, *v):
    return t is not None and t.k == 'p' and t.v in v


def opens(t):
    return is_p(t, '(', '[', '{')


def closes(t):
    return is_p(t, ')', ']', '}')


def split(toks, *seps):
    """Split at top level."""
    out, cur, d = [], [], 0
    for t in toks:
        d += 1 if opens(t) else -1 if closes(t) else 0
        if d == 0 and t.k == 'p' and t.v in seps and (t.v not in '+-' or cur):
            out.append(cur)
            cur = []
        else:
            cur.append(t)
    return out + [cur]


def match(toks, i):
    """Index of the bracket that closes the one at i."""
    d = 0
    for j in range(i, len(toks)):
        d += 1 if opens(toks[j]) else -1 if closes(toks[j]) else 0
        if d == 0:
            return j
    return len(toks) - 1


def opening(toks):
    """Index of the bracket that is closed by the last token."""
    d = 0
    for j in range(len(toks) - 1, -1, -1):
        d += 1 if closes(toks[j]) else -1 if opens(toks[j]) else 0
        if d == 0:
            return j
    return 0


def bare(e):
    while e and is_p(e[0], '(') and match(e, 0) == len(e) - 1:
        e = e[1:-1]
    return e


def statement(t, i):
    """The expression that starts at i."""
    out, d = [], 0
    while i < len(t):
        x = t[i]
        if d == 0 and (closes(x) or is_p(x, ';', ',')
                       or (out and x.k == 'id' and x.v in STATEMENT and not is_p(out[-1], '.', '?.', '=>', '{'))):
            break
        d += 1 if opens(x) else -1 if closes(x) else 0
        out.append(x)
        i += 1
    return out


def arrow(toks):
    """(parameters, body) of an arrow function or function expression, or None."""
    if toks and toks[0].v == 'async':
        toks = toks[1:]
    if not toks:
        return None
    if toks[0].k == 'id' and toks[0].v == 'function':
        i = next((i for i, x in enumerate(toks) if is_p(x, '(')), None)
        if i is None:
            return None
        e = match(toks, i)
        return toks[i + 1:e], toks[e + 2:match(toks, e + 1)]
    if len(toks) > 2 and is_p(toks[1], '=>'):
        p, b = toks[:1], toks[2:]
    elif is_p(toks[0], '('):
        e = match(toks, 0)
        if e + 1 >= len(toks) or not is_p(toks[e + 1], '=>'):
            return None
        p, b = toks[1:e], toks[e + 2:]
    else:
        return None
    if b and is_p(b[0], '{') and match(b, 0) == len(b) - 1:
        b = b[1:-1]
    return p, b


def returns(body):
    """The returned expressions; those of a function inside it are left out."""
    if not any(x.k == 'id' and x.v == 'return' for x in body):
        return [body]
    out, i = [], 0
    while i < len(body):
        x = body[i]
        nxt = body[i + 1] if i + 1 < len(body) else None
        if is_p(x, '=>') and is_p(nxt, '{'):
            i = match(body, i + 1)
        elif x.k == 'id' and x.v == 'function':
            j = next((j for j in range(i, len(body)) if is_p(body[j], '{')), i)
            i = match(body, j)
        elif x.k == 'id' and x.v == 'return' and nxt is not None and not is_p(nxt, ';', '}'):
            out.append(statement(body, i + 1))
        i += 1
    return out


def params(toks):
    return {t.v for i, t in enumerate(toks) if t.k == 'id' and not (i and is_p(toks[i - 1], '=', '.'))}


class Scope(object):
    """One function: its tokens, its parameters, what they were given, and the function around it."""

    def __init__(self, toks, pars, up, given=None, name=''):
        self.toks, self.params, self.up, self.given, self.name = toks, pars, up, given or {}, name


def element_of(pars, obj, sc):
    """What map() and forEach() give a function: an element of the list, and its number."""
    given, ps = {}, split(pars, ',')
    for t in ps[0]:
        if t.k == 'id':
            given[t.v] = (obj, sc)
    if len(ps) > 1 and len(ps[1]) == 1:
        given[ps[1][0].v] = ([Tok('num', '0', ps[1][0].pos)], sc)
    return given


class Checker(object):
    def __init__(self, src, base=0):
        self.src, self.base = src, base
        self.found = {}
        self.busy = set()
        self.lenient = False
        self.toks = lex(src, 0, None)[0]
        self.top = Scope(self.toks, set(), None)

    # ── Is a value harmless? strict: in a script attribute, where esc() does not help ──
    def safe(self, e, sc, strict=False):
        e = bare(list(e))
        if not e:
            return True
        if e[0].k == 'id' and e[0].v == 'await':
            return self.safe(e[1:], sc, strict)
        if e[0].k == 'id' and e[0].v in ('typeof', 'void'):
            return True
        if len(split(e, ',')) > 1:
            return self.safe(split(e, ',')[-1], sc, strict)
        c = self.choice(e)
        if c:
            return self.safe(c[0], sc, strict) and self.safe(c[1], sc, strict)
        p = split(e, '||', '??')
        if len(p) > 1:
            return all(self.safe(x, sc, strict) for x in p)
        p = split(e, '&&')
        if len(p) > 1:
            return self.safe(p[-1], sc, strict)
        if len(split(e, '===', '!==', '==', '!=', '<', '>', '<=', '>=')) > 1 or is_p(e[0], '!', '-', '+', '++', '--'):
            return True
        p = split(e, '+')
        if len(p) > 1:
            return all(self.safe(x, sc, strict) for x in p)
        if len(split(e, '-', '*', '/', '%', '**')) > 1:
            return True
        return self.atom(e, sc, strict)

    @staticmethod
    def choice(e):
        """(a, b) of  condition ? a : b,  or None."""
        q = split(e, '?')
        if len(q) < 2:
            return None
        rest, d, inner = e[len(q[0]) + 1:], 0, 0
        for i, t in enumerate(rest):
            d += 1 if opens(t) else -1 if closes(t) else 0
            if d == 0 and is_p(t, '?'):
                inner += 1
            elif d == 0 and is_p(t, ':'):
                if inner == 0:
                    return rest[:i], rest[i + 1:]
                inner -= 1
        return None

    def atom(self, e, sc, strict):
        t, last = e[0], e[-1]
        if len(e) == 1:
            if t.k in ('num', 'str'):
                return True
            if t.k == 'tpl':
                return all(self.safe(x, sc, strict) for x in t.parts[1::2])
            return t.k == 'id' and (t.v in ('true', 'false', 'null', 'undefined') or self.name_safe(t.v, sc, strict))
        if last.k == 'id' and is_p(e[-2], '.', '?.'):
            return last.v in ('length', 'size', 'innerHTML') or self.table_safe(e[:-2], sc, strict)
        if is_p(last, ')'):
            i = opening(e)
            args, fn = e[i + 1:-1], e[:i]
            if len(fn) == 1 and fn[0].k == 'id':
                return self.call_safe(fn[0].v, args, sc, strict)
            if len(fn) > 2 and fn[-1].k == 'id' and is_p(fn[-2], '.', '?.'):
                return self.method_safe(fn[:-2], fn[-1].v, args, sc, strict)
            return False
        if is_p(t, '[') and match(e, 0) == len(e) - 1:
            return all(self.safe(x, sc, strict) for x in split(e[1:-1], ','))
        if is_p(last, ']'):
            return self.table_safe(e[:opening(e)], sc, strict)
        return False

    def method_safe(self, obj, m, args, sc, strict):
        if m in NUM_METHODS or (len(obj) == 1 and obj[0].v == 'Math'):
            return True
        if m == 'toLocaleString':
            return obj[0].v in ('new', 'Number') or self.safe(obj, sc, strict)
        if m in ('map', 'flatMap'):
            f = arrow(args)
            if f:
                inner = Scope(f[1], params(f[0]), sc, element_of(f[0], obj, sc))
                return all(self.safe(r, inner, strict) for r in returns(f[1]))
            return len(args) == 1 and args[0].k == 'id' and self.call_safe(args[0].v, None, sc, strict)
        if len(obj) == 1 and obj[0].v == 'Charts':
            return self.call_safe(m, args, sc, strict)
        if m == 'join' or m == 'concat':
            return self.safe(obj, sc, strict) and self.safe(args, sc, strict)
        if m == 'replace':
            a = split(args, ',')
            return not strict and self.safe(obj, sc) and len(a) == 2 and self.safe(a[1], sc)
        return m in KEEP_METHODS and self.safe(obj, sc, strict)

    def table_safe(self, e, sc, strict):
        """Is everything in this object or list harmless? Written out in this file, or it is not known."""
        e = bare(e)
        p = split(e, '||', '??')
        if len(p) > 1:
            return all(self.table_safe(x, sc, strict) for x in p)
        if not e:
            return False
        if is_p(e[0], '{', '[') and match(e, 0) == len(e) - 1:
            for x in split(e[1:-1], ','):
                if x and is_p(e[0], '{'):
                    k = split(x, ':')[0]
                    if len(k) == len(x):
                        return False
                    x = x[len(k) + 1:]
                if x and not (self.table_safe(x, sc, strict) if is_p(x[0], '{', '[') else self.safe(x, sc, strict)):
                    return False
            return True
        if len(e) == 1:
            return e[0].k == 'id' and self.name_safe(e[0].v, sc, strict, True)
        if e[-1].k == 'id' and is_p(e[-2], '.', '?.'):
            return self.table_safe(e[:-2], sc, strict)
        if is_p(e[-1], ']') and opening(e) > 0:
            return self.table_safe(e[:opening(e)], sc, strict)
        return False

    def call_safe(self, fn, args, sc, strict):
        """args None: called by map(), with values nobody knows."""
        if fn in NUMBERS or fn == 'jsArg':
            return True
        if fn in ESCAPES:
            return not strict
        if fn == 'String':
            return args is not None and self.safe(args, sc, strict)
        f = self.function(fn, sc)
        if not f:
            return False
        (pars, body), home = f
        key = (body[0].pos if body else 0, strict)
        if key in self.busy:
            return True
        self.busy.add(key)
        try:
            given = {}
            for p, a in zip(split(pars, ','), split(args, ',') if args is not None else []):
                if len(p) and p[0].k == 'id':
                    given[p[0].v] = (a, sc)
            return all(self.safe(r, Scope(body, params(pars), home, given), strict) for r in returns(body))
        finally:
            self.busy.discard(key)

    def function(self, fn, sc):
        """((parameters, body), the scope it is declared in)"""
        while sc is not None:
            t = sc.toks
            for i, x in enumerate(t):
                if x.k != 'id' or x.v != fn or not i:
                    continue
                if not is_p(t[i - 1], '.', '?.') and i + 1 < len(t) and is_p(t[i + 1], '('):
                    e = match(t, i + 1)
                    if t[i - 1].v != 'function' and (e + 1 >= len(t) or not is_p(t[e + 1], '{')):
                        continue
                    return (t[i + 2:e], t[e + 2:match(t, e + 1)]), sc
                if t[i - 1].v in ('const', 'let', 'var') and is_p(t[i + 1], '='):
                    f = arrow(statement(t, i + 2))
                    if f:
                        return f, sc
            sc = sc.up
        return None

    def name_safe(self, name, sc, strict, table=False):
        """Is every value this variable is ever given harmless?"""
        while sc is not None:
            vals = self.values(name, sc)
            if vals is False:
                return False
            if vals:
                break
            if name in sc.params:
                g = sc.given.get(name)
                if g is None:
                    # Returned by a function with a name: judged where it is called, with what it is given there.
                    return self.lenient and bool(sc.name) and not strict
                return self.table_safe(g[0], g[1], strict) if table else self.safe(g[0], g[1], strict)
            sc = sc.up
        else:
            return False
        key = (name, sc.toks[0].pos, strict, table)
        if key in self.busy:
            return True           # x = x + ...: decided by its other values
        self.busy.add(key)
        try:
            return all(self.table_safe(v, sc, strict) if table and v and (is_p(v[0], '{', '[') or len(v) == 1 and v[0].k == 'id')
                       else self.safe(v, sc, strict) for v in vals)
        finally:
            self.busy.discard(key)

    def values(self, name, sc):
        """The expressions given to a name in this function; [] when it is not declared here, False when not followed."""
        t, vals, declared = sc.toks, [], False
        for i, x in enumerate(t):
            if x.k != 'id' or x.v != name or (i and is_p(t[i - 1], '.', '?.')):
                continue
            prev, nxt = t[i - 1] if i else None, t[i + 1] if i + 1 < len(t) else None
            decl = prev is not None and prev.v in ('const', 'let', 'var')
            if decl and nxt is not None and nxt.v in ('of', 'in'):
                return False
            if is_p(nxt, '=', '+=', '||=', '??='):
                vals.append(statement(t, i + 2))
                declared = declared or decl or is_p(prev, ',')
            elif decl:
                declared = True
                vals.append([])
            elif is_p(nxt, '.') and t[i + 2].v in ('push', 'unshift') and is_p(t[i + 3], '('):
                vals += split(t[i + 4:match(t, i + 3)], ',')
            elif is_p(nxt, ']', '}', ',') and self.destructured(t, i):
                # const [a, b] = expression
                j = i
                while not is_p(t[j], ']', '}'):
                    j += 1
                src = statement(t, j + 2) if j + 1 < len(t) and is_p(t[j + 1], '=') else []
                if not src or not self.list_safe(src, sc):
                    return False
                vals.append([])
                declared = True
        return vals if declared else []

    def list_safe(self, e, sc):
        c = self.choice(bare(e))
        if c:
            return self.list_safe(c[0], sc) and self.list_safe(c[1], sc)
        return self.table_safe(e, sc, False)

    @staticmethod
    def destructured(t, i):
        d = 0
        for j in range(i - 1, max(-1, i - 40), -1):
            if d == 0 and opens(t[j]):
                return not is_p(t[j], '(') and j > 0 and t[j - 1].v in ('const', 'let', 'var')
            d += 1 if closes(t[j]) else -1 if opens(t[j]) else 0
        return False

    # ── Where values go into markup ──
    def report(self, toks, why):
        a = toks[0].pos
        text = re.sub(r'\s+', ' ', self.src[a:toks[-1].pos + 24]).strip()
        self.found[(self.src.count('\n', 0, a) + 1 + self.base, text[:90])] = why

    def check(self, toks, before, sc):
        if not toks:
            return
        tag = before[max(before.rfind('<'), 0):]
        m = re.search(r'''([\w:-]+)\s*=\s*(?:"([^"]*)|'([^']*))$''', tag)
        attr = m.group(1).lower() if m else ''
        if attr.startswith('on'):
            if not self.safe(toks, sc, True):
                self.report(toks, 'in a script attribute: use jsArg(), without quotes, or a number')
        elif attr in ('href', 'src', 'action', 'formaction') and not (m.group(2) or m.group(3)):
            if not (toks[0].v == 'safeUrl' and match(toks, 1) == len(toks) - 1) and not all(
                    len(v) == 1 and v[0].k == 'str' for v in [bare(toks)]):
                self.report(toks, 'an address: use safeUrl()')
        else:
            self.lenient = True
            if not self.safe(toks, sc):
                self.report(toks, 'not escaped: use esc()')
            self.lenient = False

    def walk(self, toks, sc):
        i, chained = 0, -1
        while i < len(toks):
            x = toks[i]
            f, name, given = None, '', {}
            if is_p(x, '=>'):
                j = opening(toks[:i]) if is_p(toks[i - 1], ')') else i - 1
                body = statement(toks, i + 1)
                if toks[j - 1].v == 'async':
                    j -= 1
                if j > 1 and is_p(toks[j - 1], '=') and toks[j - 3].v == 'const':
                    name = toks[j - 2].v
                elif j > 3 and is_p(toks[j - 1], '(') and toks[j - 2].v in ('map', 'forEach') and is_p(toks[j - 3], '.', '?.'):
                    given = element_of(arrow(toks[j:i + 1] + body)[0], self.receiver(toks, j - 3), sc)
                f, n = arrow(toks[j:i + 1] + body), i + 1 + len(body)
                if body and is_p(body[0], '{'):
                    n = i + 2 + match(body, 0)
                    f = f[0], body[1:match(body, 0)]
            elif x.k == 'id' and i and is_p(toks[i - 1], ',', '{') and i + 1 < len(toks) and is_p(toks[i + 1], '(') \
                    and x.v not in STATEMENT + ('while', 'switch', 'catch') and is_p((toks + [x])[match(toks, i + 1) + 1], '{'):
                # A function written as name(...) { } in an object.
                e = match(toks, i + 1)
                n = match(toks, e + 1) + 1
                f, name = (toks[i + 2:e], toks[e + 2:n - 1]), x.v
            elif x.k == 'id' and x.v == 'function' and not (i and is_p(toks[i - 1], '.')):
                j = next((j for j in range(i, len(toks)) if is_p(toks[j], '(')), None)
                e = match(toks, j) if j is not None else 0
                if e and e + 1 < len(toks) and is_p(toks[e + 1], '{'):
                    n = match(toks, e + 1)
                    f, n, name = (toks[j + 1:e], toks[e + 2:n]), n + 1, toks[i + 1].v if j == i + 2 else ''
            if f:
                self.walk(f[1], Scope(f[1], params(f[0]), sc, given, name))
                i = n
                continue
            if x.k == 'tpl':
                html, before = MARKUP.search('X'.join(x.parts[0::2])), ''
                for k, part in enumerate(x.parts):
                    if k % 2 == 0:
                        before += part
                        continue
                    if html:
                        self.check(part, before, sc)
                    self.walk(part, sc)
                    before += 'X'
            if i > chained and x.k in ('str', 'tpl'):
                s, chained = self.chain(toks, i)
                parts = split(toks[s:chained], '+')
                texts = [self.text(p) for p in parts]
                if len(parts) > 1 and any(MARKUP.search(q) for q in texts if q is not None):
                    before = ''
                    for p, q in zip(parts, texts):
                        if q is None:
                            self.check(p, before, sc)
                        before += 'X' if q is None else q
            nxt = toks[i + 1] if i + 1 < len(toks) else None
            v = None
            if x.k == 'id' and x.v in ('innerHTML', 'outerHTML') and is_p(nxt, '=', '+='):
                v = statement(toks, i + 2)
            elif x.k == 'id' and x.v in ('insertAdjacentHTML', 'write') and i and is_p(toks[i - 1], '.') and is_p(nxt, '('):
                v = split(toks[i + 2:match(toks, i + 1)], ',')[-1]
            elif x.k == 'id' and x.v in DIALOGS and is_p(nxt, '('):
                if not self.in_dialog(sc):
                    self.dialog(toks[i + 2:match(toks, i + 1)], sc)
            elif x.k == 'id' and x.v in ('href', 'src') and i and is_p(toks[i - 1], '.') and is_p(nxt, '='):
                u = statement(toks, i + 2)
                if not ''.join(t.v for t in u).startswith(('URL.createObjectURL(', 'window.location.href')) and u[0].v != 'webUrl' and u[0].k != 'str':
                    self.report(u, 'an address: use webUrl()')
            elif x.k == 'id' and x.v == 'setAttribute' and is_p(nxt, '(') and toks[i + 2].k == 'str' \
                    and re.match(r'on|href$|src$|srcdoc$|action$|formaction$', toks[i + 2].v, re.I):
                u = split(toks[i + 2:match(toks, i + 1)], ',')[-1]
                if u[0].k != 'str' and u[0].v != 'webUrl':
                    self.report(u, 'given to ' + toks[i + 2].v + ': not checked')
            elif x.k in ('str', 'id') and (x.v in ('setHTMLUnsafe', 'srcdoc', 'createContextualFragment', 'parseFromString')
                                           or x.v in ('innerHTML', 'outerHTML') and (x.k == 'str' or is_p(nxt, ':'))):
                self.report([x], 'HTML written in a way that is not checked: use innerHTML = ...')
            if v and self.in_dialog(sc):
                v = None              # every caller's body is checked instead
            if v and not self.safe(v, sc):
                self.report(v, 'given to ' + x.v + ': not escaped')
            i += 1

    @staticmethod
    def in_dialog(sc):
        while sc is not None and sc.name not in DIALOGS:
            sc = sc.up
        return sc is not None

    def dialog(self, args, sc):
        if not (args and is_p(args[0], '{')):
            return self.report(args, 'a dialog whose text cannot be checked: write { body: ... } here')
        for x in split(args[1:match(args, 0)], ','):
            if x and x[0].v == 'body' and not self.safe(x[2:], sc):
                self.report(x[2:] or x, 'given to a dialog as HTML: not escaped')
            elif x and is_p(x[0], '...'):
                self.report(x, 'a dialog whose text cannot be checked')

    @staticmethod
    def receiver(toks, i):
        """The expression before the . at i."""
        j = i
        while j > 0:
            t = toks[j - 1]
            if closes(t):
                j = opening(toks[:j])
            elif t.k == 'id' and t.v not in ('return',) or is_p(t, '.', '?.'):
                j -= 1
            else:
                break
        return toks[j:i]

    @staticmethod
    def text(p):
        """The fixed text of a chain member, None when it is a value."""
        if len(p) == 1 and p[0].k in ('str', 'tpl'):
            return p[0].v if p[0].k == 'str' else 'X'.join(p[0].parts[0::2])
        return None

    @staticmethod
    def chain(toks, i):
        """Start and end of the + chain that the token at i is a member of."""
        def ends(t):
            return (t.k == 'p' and t.v in ('=', '+=', ',', ';', '?', ':', '||', '&&', '??', '=>', '===', '!==', '==', '!=')
                    or t.k == 'id' and t.v in ('return', 'case'))
        s, d = i, 0
        while s > 0 and not (d == 0 and (opens(toks[s - 1]) or ends(toks[s - 1]))):
            s -= 1
            d += 1 if closes(toks[s]) else -1 if opens(toks[s]) else 0
        e, d = i, 0
        while e < len(toks) and not (d == 0 and (closes(toks[e]) or ends(toks[e]))):
            d += 1 if opens(toks[e]) else -1 if closes(toks[e]) else 0
            e += 1
        return s, e


def check_source(src, base=0):
    c = Checker(src, base)
    c.walk(c.toks, c.top)
    return sorted(c.found.items())


def check_files(paths):
    """[(file, line, text, why)]. The .js files are one program: one uses the functions of the other."""
    out, joined, starts = [], '', []
    for path in paths:
        with open(path, encoding='utf-8') as fh:
            src = fh.read()
        if path.endswith('.html'):
            out += [(path, line, text, why) for (line, text), why in check_html(src)]
        else:
            starts.append((joined.count('\n'), path))
            joined += src + '\n;\n'
    for (line, text), why in check_source(joined):
        first, path = [s for s in starts if s[0] < line][-1]
        out.append((path, line - first, text, why))
    return out


def check_html(src):
    out = []
    for m in re.finditer(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', src, re.S):
        out += check_source(m.group(1), src.count('\n', 0, m.start(1)))
    return out


def main(argv):
    sys.setrecursionlimit(5000)
    bad = 0
    for f, line, text, why in check_files(argv or [os.path.join(REPO, f) for f in FILES]):
        print('  \033[0;31m[x]\033[0m %s:%d  %s  -- %s' % (os.path.basename(f), line, text, why))
        bad += 1
    if bad:
        print('%d value(s) go into HTML without being escaped' % bad)
        return 1
    print('  \033[0;32m[+]\033[0m every value that goes into HTML is escaped')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
