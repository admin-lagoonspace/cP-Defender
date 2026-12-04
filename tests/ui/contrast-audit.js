// Contrast auditor for the UI pass. Paste into javascript_tool, then call
//   __audit('#page-firewall')   // or any selector; default is document.body
// It returns every visible text node below WCAG AA (4.5:1, or 3:1 for large text).
// The background is composited up the ancestor chain, and ancestor opacity is applied.
// Disabled controls at reduced opacity show up here and are exempt. Judge them by hand.
// SVG text uses `fill`, not `color`, so check chart labels separately.
window.__audit = function (rootSel) {
  const P = s => { const m = s.match(/rgba?\(([^)]+)\)/); if (!m) return null;
    const p = m[1].split(/[ ,\/]+/).filter(Boolean).map(Number);
    return { r: p[0], g: p[1], b: p[2], a: p.length > 3 ? p[3] : 1 }; };
  const L = c => { const f = v => { v /= 255; return v <= .03928 ? v / 12.92 : Math.pow((v + .055) / 1.055, 2.4); };
    return .2126 * f(c.r) + .7152 * f(c.g) + .0722 * f(c.b); };
  const over = (t, b) => ({ r: t.r * t.a + b.r * (1 - t.a), g: t.g * t.a + b.g * (1 - t.a), b: t.b * t.a + b.b * (1 - t.a), a: 1 });
  const bgOf = el => { const st = []; let e = el, img = false;
    while (e && e.nodeType === 1) { const cs = getComputedStyle(e);
      if (cs.backgroundImage !== 'none' && !/url\(/.test(cs.backgroundImage)) img = true;
      const c = P(cs.backgroundColor); if (c && c.a > 0) { st.push(c); if (c.a >= 1) break; } e = e.parentElement; }
    let base = { r: 255, g: 255, b: 255, a: 1 };
    if (!st.length || st[st.length - 1].a < 1) { const b = P(getComputedStyle(document.documentElement).backgroundColor) || P(getComputedStyle(document.body).backgroundColor); if (b && b.a > 0) base = b; }
    for (let i = st.length - 1; i >= 0; i--) base = over(st[i], base); return { c: base, img }; };
  const root = rootSel ? document.querySelector(rootSel) : document.body; if (!root) return [{ t: 'no root ' + rootSel }];
  const out = [], seen = new Set();
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, { acceptNode: n => n.nodeValue.trim().length > 1 ? 1 : 2 });
  let n; while ((n = w.nextNode())) { const el = n.parentElement; if (!el || seen.has(el)) continue; seen.add(el);
    if (['SCRIPT', 'STYLE', 'OPTION', 'TITLE'].includes(el.tagName)) continue;
    const r = el.getBoundingClientRect(); if (!r.width || !r.height) continue;
    const cs = getComputedStyle(el); if (cs.visibility === 'hidden') continue;
    let op = 1, e = el; while (e && e.nodeType === 1) { op *= parseFloat(getComputedStyle(e).opacity); e = e.parentElement; } if (op < .05) continue;
    const fg0 = P(cs.color); if (!fg0) { out.push({ t: n.nodeValue.trim().slice(0, 40), why: 'color ' + cs.color }); continue; }
    const { c: bg, img } = bgOf(el); const fg = over({ ...fg0, a: fg0.a * op }, bg);
    const l1 = L(fg), l2 = L(bg), ratio = (Math.max(l1, l2) + .05) / (Math.min(l1, l2) + .05);
    const size = parseFloat(cs.fontSize), bold = parseInt(cs.fontWeight) >= 700;
    const need = (size >= 24 || (size >= 18.66 && bold)) ? 3 : 4.5;
    if (ratio < need) out.push({ t: n.nodeValue.trim().slice(0, 40), ratio: +ratio.toFixed(2), need, fg: cs.color,
      bg: `rgb(${bg.r | 0},${bg.g | 0},${bg.b | 0})`, img, op: +op.toFixed(2), id: el.id || el.closest('[id]')?.id || '' });
  }
  return out;
};
