// SERV-248 UI test: switch the WAF mode and assert the banner, through the
// real app.js code (loadWAF, setWafEngineMode, renderWafHealth, wafModeLabel).
//
// On production 4.43.1 the engine card said "Blocking" after Apply Mode while
// the amber banner above it kept "WAF warning: The WAF is only watching, not
// blocking", from an hourly check made before the switch.
//
//   node waf_mode_banner.js <app.js> <dir with pre_stats/post_resp/post_stats.json> [--control]
//
// The JSON is what the real backend returned (tests/test_serv248_waf_mode_health.php
// with SERV248_DUMP). --control replays the OLD server (stale check, no health
// in the response) and must FAIL: it proves this test can see the defect.
'use strict';
const fs = require('fs');
const [, , appPath, dir, flag] = process.argv;
const control = flag === '--control';
const src = fs.readFileSync(appPath, 'utf8');
const load = n => JSON.parse(fs.readFileSync(dir + '/' + n + '.json', 'utf8'));
const pre = load('pre_stats'), postStats = load('post_stats'), postResp = load('post_resp');
if (control) { postStats.data.health = pre.data.health; delete postResp.data.health; }

// The real function text, cut where it first parses.
function extract(name) {
  const m = new RegExp('^(?:async\\s+)?function\\s+' + name + '\\s*\\(', 'm').exec(src);
  if (!m) throw new Error('app.js has no function ' + name);
  for (let i = src.indexOf('{', m.index); i !== -1; i = src.indexOf('}', i + 1)) {
    const cand = src.slice(m.index, i + 1);
    if (!cand.endsWith('}')) continue;
    try { new Function(cand); return cand; } catch (_) { /* keep growing */ }
  }
  throw new Error('could not cut ' + name);
}

// A small DOM: every static id exists; created elements exist once inserted.
const reg = new Map();
class El {
  constructor(id) { this.id = id || ''; this.textContent = ''; this.innerHTML = ''; this.style = {}; this.className = ''; this.value = ''; }
  closest() { return page; }
  get parentElement() { return page; }
  get firstChild() { return null; }
  insertBefore(el) { if (el.id) reg.set(el.id, el); return el; }
  appendChild(el) { return this.insertBefore(el); }
  remove() { reg.delete(this.id); }
  setAttribute() {} querySelectorAll() { return []; } querySelector() { return null; }
  addEventListener() {}
  get classList() { return { add() {}, remove() {}, toggle() {}, contains() { return false; } }; }
}
const page = new El('page-waf');
const created = new Set(['waf-health-banner']);
const document = {
  getElementById(id) { if (reg.has(id)) return reg.get(id); if (created.has(id)) return null; const e = new El(id); reg.set(id, e); return e; },
  createElement() { return new El(''); },
  querySelectorAll() { return []; }, querySelector() { return null; },
};

let serverMode = 'pre';
const calls = [];
const env = {
  document, console,
  Demo: { active: false },
  confirm: () => true,
  toast: (m, t) => calls.push('toast:' + t + ':' + m),
  API: {
    post: async (path, body) => { calls.push('POST ' + path + ' ' + JSON.stringify(body)); serverMode = 'post'; return postResp; },
    wafStats: async () => (serverMode === 'pre' ? pre : postStats),
    wafCats: async () => ({ success: true, data: [] }),
  },
};
const noop = () => Promise.resolve(undefined);
const proxy = new Proxy(env, {
  has: (t, k) => k !== Symbol.unscopables,
  get: (t, k) => (k in t ? t[k] : (k in globalThis ? globalThis[k] : noop)),
});
const names = ['esc', 'setText', 'fmtNum', 'wafModeLabel', 'renderWafHealth', 'loadWAF', 'setWafEngineMode'];
const code = 'with (env) {\n' + names.map(extract).join('\n') + '\nreturn { loadWAF, setWafEngineMode };\n}';
const fns = new Function('env', code)(proxy);

let pass = 0, fail = 0;
const t = (ok, what) => { if (ok) { pass++; console.log('PASS ' + what); } else { fail++; console.log('FAIL ' + what); } };
const banner = () => { const b = reg.get('waf-health-banner'); return b ? b.innerHTML : ''; };
const card = () => (reg.get('waf-stat-mode') || {}).textContent;

(async () => {
  await fns.loadWAF();
  t(card() === 'Watching only, not blocking', 'before: the card says watching only (' + card() + ')');
  t(/only watching, not blocking/.test(banner()), 'before: the amber banner says the WAF is only watching');
  await fns.setWafEngineMode('on');
  t(calls.some(c => c.startsWith('POST waf/engine-mode') && c.includes('"on"')), 'Apply Mode sent the switch to the server');
  t(card() === 'Blocking', 'after: the card says Blocking (' + card() + ')');
  t(!/only watching, not blocking/.test(banner()),
    'AFTER THE SWITCH THE BANNER NO LONGER SAYS "ONLY WATCHING" under a card that says Blocking'
    + (banner() ? ' (banner: ' + banner().replace(/<[^>]+>/g, ' ').slice(0, 160) + ')' : ' (no banner)'));
  console.log((control ? 'CONTROL ' : 'RESULT ') + 'pass ' + pass + ' fail ' + fail);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.log('FAIL harness: ' + (e && e.stack || e)); process.exit(2); });
