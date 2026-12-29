/**
 * ServerScrub — API Client
 * Thin fetch wrapper around the PHP REST API
 */

const API = (() => {
  // Where the API lives depends on how this page is being served, and that is
  // not knowable at build time:
  //
  //   • WHM plugin  — cpsrvd serves us from /cgi/serverscrub/, and the API is
  //                   a sibling CGI running as root in the same origin.
  //   • standalone  — the bundled router serves /backend/api directly.
  //   • Apache      — an aliased directory, which only executes PHP if the
  //                   server has a handler module claiming it. It may not.
  //
  // The previous hardcoded relative base assumed the Apache case and produced a
  // 501/404 HTML body everywhere else, which surfaced as "Server error" on every
  // panel at once. So the base is discovered instead of assumed: each candidate
  // is probed once, and the first that answers with JSON wins.
  const CANDIDATES = [
    window.SG_API_BASE || '',      // stamped by the installer when it knows
    './serverscrub.cgi',         // cpsrvd (WHM): the ONE AppConfig-registered
                                   // entry point. A second CGI in that directory
                                   // is refused by cpsrvd with a 403 HTML page.
    './api.cgi',                   // pre-3.19.5 layout, kept for a stale install
    './backend/api/index.php',     // Apache alias, explicit file: no rewrite needed
    './backend/api',               // Apache alias relying on DirectoryIndex+rewrite
  ].filter(Boolean);

  const CACHE_KEY = 'sg_api_base';
  let BASE = null;
  let resolving = null;

  // Routing travels in ?r= rather than as extra path segments. Path-based
  // routing needs either mod_rewrite or PATH_INFO, and neither is guaranteed —
  // a query parameter is understood by every server we run under.
  function buildUrl(base, path) {
    const clean = String(path).replace(/^\//, '');
    const qi    = clean.indexOf('?');
    const route = qi === -1 ? clean : clean.slice(0, qi);
    const extra = qi === -1 ? ''    : clean.slice(qi + 1);
    let url = base + (base.indexOf('?') === -1 ? '?' : '&') + 'r=' + encodeURIComponent(route);
    if (extra) url += '&' + extra;
    return url;
  }

  async function probe(base) {
    try {
      const r = await fetch(buildUrl(base, 'auth/status'), {
        headers: { 'Authorization': `Bearer ${token()}` },
      });
      const text = await r.text();
      JSON.parse(text);          // a JSON body is the proof, whatever the status
      return true;
    } catch (_) {
      return false;
    }
  }

  async function resolveBase() {
    if (BASE) return BASE;

    let cached = null;
    try { cached = sessionStorage.getItem(CACHE_KEY); } catch (_) {}
    if (cached) { BASE = cached; return BASE; }

    if (!resolving) {
      resolving = (async () => {
        for (const cand of CANDIDATES) {
          if (await probe(cand)) {
            BASE = cand;
            try { sessionStorage.setItem(CACHE_KEY, cand); } catch (_) {}
            console.info('ServerScrub API base:', cand);
            return cand;
          }
        }
        // Nothing answered. Fall back to the first candidate so calls still
        // produce a real error rather than throwing on a null base.
        BASE = CANDIDATES[0];
        console.error('ServerScrub: no API endpoint responded. Tried:', CANDIDATES);
        return BASE;
      })();
    }
    return resolving;
  }

  function token() {
    return localStorage.getItem('sg_token') || '';
  }

  // ── Busy overlay ─────────────────────────────────────────────────────────
  //
  // Counted rather than boolean: several requests can be in flight at once and
  // the overlay must survive until the last one finishes.
  //
  // Shown only for requests that CHANGE something. Every button that acts --
  // start, stop, save, block, delete -- is a POST, so this covers them without
  // a per-handler opt-in that someone would forget. Plain GETs are reads,
  // including the background polls, and an overlay that flashed on those would
  // be a permanent strobe on the monitor page.
  let _busy = 0;
  let _busyTimer = null;

  function busyShow(label) {
    const el = document.getElementById('sg-busy');
    if (!el) return;
    const t = document.getElementById('sg-busy-text');
    if (t && label) t.textContent = label;
    el.classList.add('on');
    el.setAttribute('aria-hidden', 'false');
  }

  function busyHide() {
    const el = document.getElementById('sg-busy');
    if (!el) return;
    el.classList.remove('on');
    el.setAttribute('aria-hidden', 'true');
  }

  function busyStart(label) {
    _busy++;
    if (_busy === 1) {
      // Delayed: a request that finishes in 80ms should not produce a flash of
      // overlay, which reads as a glitch rather than as feedback.
      clearTimeout(_busyTimer);
      _busyTimer = setTimeout(() => busyShow(label), 180);
    }
  }

  function busyEnd() {
    _busy = Math.max(0, _busy - 1);
    if (_busy === 0) {
      clearTimeout(_busyTimer);
      _busyTimer = null;
      busyHide();
    }
  }

  // For handlers that want the overlay around work that is not a single
  // mutating request -- a slow read, or several calls in sequence.
  async function withBusy(label, fn) {
    busyStart(label);
    try { return await fn(); }
    finally { busyEnd(); }
  }

  // The standalone panel refuses rather than queues above its limits (32
// connections, 8 root requests at once), answering 503 with busy:true before
// anything ran. A page that starts several loaders at once can meet that, so
// such an answer is asked again, twice, after a pause. Nothing else is retried.
async function fetchBusyRetry(url, opts) {
  let r = await fetch(url, opts);
  for (const wait of [400, 1200]) {
    if (r.status !== 503) break;
    let busy = false;
    try { busy = (await r.clone().json()).busy === true; } catch (_) { busy = false; }
    if (!busy) break;
    await new Promise(res => setTimeout(res, wait));
    r = await fetch(url, opts);
  }
  return r;
}

async function req(method, path, data = null, opts2 = {}) {
    const opts = {
      method,
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${token()}`,
      },
    };
    if (data && method !== 'GET') opts.body = JSON.stringify(data);

    const base = await resolveBase();
    const url  = buildUrl(base, path);

    // Mutations block; reads do not, unless the caller asks.
    const block = (method !== 'GET' && opts2.silent !== true) || opts2.busy === true;
    if (block) busyStart(opts2.label);

    try {
      const r = await fetchBusyRetry(url, opts);

      // Read as text first so a non-JSON body (PHP warnings, 500 pages) never
      // surfaces a raw parse-error string to the user.
      const text = await r.text();
      let json;
      try {
        json = JSON.parse(text);
      } catch (_) {
        console.error('Non-JSON response from', path, ':', text.slice(0, 300));
        return { success: false, error: 'Server error — please try again' };
      }

      // 401 on anything except a login attempt means the session expired.
      if (r.status === 401 && path !== 'auth/login') {
        Auth.logout();
      }

      // A new password is asked for first.
      if (r.status === 403 && json && json.must_change_password) {
        if (typeof mustChangePassword === 'function') mustChangePassword();
        return json;
      }

      // This session may not use the panel. One message instead of one per call.
      if (r.status === 403 && json && json.admin_only) {
        if (typeof noAccess === 'function') noAccess('');
        return json;
      }

      // A server-side failure must be visible. Callers overwhelmingly do
      // `if (!res?.success) return;`, which renders nothing and logs nothing, so
      // a failing endpoint is indistinguishable from a button that is not wired
      // up -- reported as "the refresh button does not work for any of these
      // modules". 401 and 402 are handled below and are not faults.
      if (r.status >= 400 && r.status !== 401 && r.status !== 402) {
        const why = (json && (json.detail || json.error)) || ('HTTP ' + r.status);
        console.error('API', path, r.status, why);
        // quiet404: a caller that shows its own "Not checked yet" state for an
        // endpoint an older backend does not have (protection/summary).
        if (typeof toast === 'function' && !(opts2.quiet404 && r.status === 404)) { toast(path + ': ' + why, 'error', 6000); }
      }

      // 402 = the license gate rejected this call. Surface it once, centrally,
      // so every page gets the same treatment instead of each rendering its own
      // "Server error". The session stays valid — this is not an auth failure,
      // and the user still needs the UI to enter a key.
      if (r.status === 402 && json && json.needs_license) {
        if (typeof onLicenseBlocked === 'function') onLicenseBlocked(json);
      }

      return json;
    } catch (e) {
      console.error('API fetch error:', e);
      return { success: false, error: 'Could not reach the server — please try again' };
    } finally {
      // finally, not after the return: a thrown fetch or an early return above
      // would otherwise leave the counter raised and the overlay stuck on,
      // locking the UI out of the very error it is trying to report.
      if (block) busyEnd();
    }
  }

  return {
    // Exposed so a handler can wrap a slow read, or a sequence of calls, in the
    // same overlay the mutating requests get.
    withBusy,
    resolveBase,
    baseUrl: () => BASE,

    get:    (path)        => req('GET',    path),
    post:   (path, data)  => req('POST',   path, data),
    put:    (path, data)  => req('PUT',    path, data),
    delete: (path)        => req('DELETE', path),

    // Auth
    login:          (username, password) => req('POST', 'auth/login',           { username, password }),
    autoLogin:      ()                   => req('GET',  'auth/auto-login'),
    status:         ()                   => req('GET',  'auth/status'),
    changePassword: (username, password) => req('POST', 'auth/change-password', { username, password }),

    // Update
    updateRun:      ()  => req('POST', 'update/run', {}),
    updateProgress:()  => req('GET',  'update/progress'),

    // License
    licenseStatus:   ()    => req('GET',  'license/status'),
    licenseActivate: (key) => req('POST', 'license/activate', { key }),
    licenseRefresh:  ()    => req('POST', 'license/refresh'),

    // Dashboard
    dashStats: ()  => req('GET', 'dashboard/stats'),
    dbRepair:  ()  => req('POST', 'dashboard/db-repair', {}),

    // Scanner
    startScan:        (path, type, accounts) =>
                          req('POST', 'scanner/start', { path, type, accounts }),
    scanAccounts:     ()            => req('GET',    'scanner/accounts'),
    sites:            ()            => req('GET',    'sites/list'),     // SERV-137 site inventory
    owners:           ()            => req('GET',    'owners/list'),    // SERV-142 site-owner logins
    ownersDo:         (act, body)   => req('POST',   `owners/${act}`, body),
    scanActive:       ()            => req('GET',    'scanner/active'),
    scanStatus:       (jobId)       => req('GET',    `scanner/status/${jobId}`),
    scanStats:        ()            => req('GET',    'scanner/stats'),
    sigSuppressions:  ()            => req('GET',    'scanner/suppressions'),
    sigSuppress:      (name, reason) => req('POST',  'scanner/suppress', { name, reason }),
    sigUnsuppress:    (id)          => req('POST',   'scanner/unsuppress', { id }),
    threats:          (status, limit, offset) => {
                        const p = new URLSearchParams();
                        if (status) p.set('status', status);
                        // 0 is a REAL value here -- it means "All" -- so the
                        // test is against undefined, never falsiness.
                        if (limit  !== undefined) p.set('limit',  String(limit));
                        if (offset !== undefined) p.set('offset', String(offset));
                        // Open first, worst first, across every page (SERV-173).
                        p.set('order', 'severity');
                        return req('GET', 'scanner/threats?' + p.toString());
                      },
    // confirmed: findings on files a site needs, which the operator was shown.
    quarantineThreat: (id, confirmed = []) => req('POST', `scanner/quarantine/${id}`, { confirm_core: confirmed }),
    restoreThreat:    (id, changed) => req('POST',   `scanner/restore/${id}`, changed ? { confirm_changed: true } : {}),
    deleteThreat:     (id, confirmed = []) => req('DELETE', `scanner/delete/${id}`
                        + (confirmed.length ? '?confirm_core=' + confirmed.join(',') : '')),
    officialFile:     (id)          => req('POST',   `scanner/official/${id}`, {}, { label: 'Putting the official file back…' }),
    updateSigs:       ()            => req('POST',   'scanner/update-sigs', {}),
    viewThreat:       (id)          => req('GET',    `scanner/view/${id}`),
    bulkThreats:      (ids, action, confirmed = []) => req('POST', 'scanner/bulk', { ids, action, confirm_core: confirmed }),

    // Firewall
    fwStats:      ()           => req('GET',  'firewall/stats'),
    // Paged and searchable. This used to return every rule, and on a live
    // server that was 343,000 of them.
    fwRules: (limit, offset, search) => req('GET', 'firewall/rules?limit='
                 + (limit || 100) + '&offset=' + (offset || 0)
                 + '&search=' + encodeURIComponent(search || '')),
    fwBlocked:    ()           => req('GET',  'firewall/blocked'),
    fwBlockIP:    (ip, reason, permanent) => req('POST', 'firewall/block', { ip, reason, permanent }),
    fwUnblockIP:  (ip)         => req('POST', 'firewall/unblock', { ip }),
    fwAllowIP:    (ip, comment)=> req('POST', 'firewall/allow', { ip, comment }),
    fwAddRule:    (rule)       => req('POST', 'firewall/add-rule', rule),
    fwToggleRule: (id, enabled)=> req('POST', 'firewall/toggle-rule', { id, enabled }),
    fwDeleteRule: (id)         => req('DELETE',`firewall/delete-rule/${id}`),
    fwReload:     ()           => req('POST', 'firewall/reload', {}),
    fwGeoGet:     ()           => req('GET',  'firewall/geo-block'),
    fwGeoBlock:   (countries, clearAll) =>
                    req('POST', 'firewall/geo-block',
                        { countries, clear_all: !!clearAll }),

    // WAF
    wafStatus:    ()           => req('GET',  'waf/status'),
    wafStats:     ()           => req('GET',  'waf/stats'),
    wafSiteCoverage: ()        => req('GET',  'waf/site-coverage'),
    wafSiteMeasure:  (site)    => req('GET',  'waf/site-measure?site=' + encodeURIComponent(site)),
    wafEvents:    (sev, limit, offset) => req('GET',
      'waf/events?limit=' + (limit || 100) + '&offset=' + (offset || 0)
      + (sev ? '&severity=' + encodeURIComponent(sev) : '')),
    wafCats:      ()           => req('GET',  'waf/categories'),
    wafSetMode:   (mode)       => req('POST', 'waf/set-mode', { mode }),
    overview:     (days)       => req('GET',  `overview/stats?days=${days || 30}`),
    protectionSummary: ()      => req('GET',  'protection/summary', null, { quiet404: true }),
    bfStats:      ()           => req('GET',  'bruteforce/stats'),
    bfWpLogin:    ()           => req('GET',  'bruteforce/wplogin'),
    bfTimeline:   (days)       => req('GET',  `bruteforce/timeline?days=${days || 14}`),
    bfOffenders:  ()           => req('GET',  'bruteforce/offenders'),
    bfTargets:    ()           => req('GET',  'bruteforce/targets'),
    bfScan:       ()           => req('POST', 'bruteforce/scan'),
    bfRelease:    (ip)         => req('POST', 'bruteforce/release', { ip }),
    wafIngest:    ()           => req('POST', 'waf/ingest-logs'),
    wafIngestStatus: ()        => req('GET',  'waf/ingest-status'),

    // IP Reputation
    ipCheck:      (ip)         => req('GET',  `iprep/check?ip=${encodeURIComponent(ip)}`),
    ipTopAttack:  ()           => req('GET',  'iprep/top-attackers'),

    // Events
    events:       (sev)        => req('GET',  `events/list${sev ? '?severity='+sev : ''}`),
    resolveEvent: (id)         => req('POST', `events/resolve?id=${id}`, {}),

    // Settings
    getSettings:  ()           => req('GET',  'settings/get'),
    saveSettings: (data)       => req('POST', 'settings/set', data),

    // Real-Time Monitor
    monitorStatus:        ()       => req('GET',  'monitor/status'),
    monitorStats:         ()       => req('GET',  'monitor/stats'),
    monitorStart:         ()       => req('POST', 'monitor/start',          {}),
    monitorStop:          ()       => req('POST', 'monitor/stop',           {}),
    monitorRestart:       ()       => req('POST', 'monitor/restart',        {}),
    monitorDetections:    (limit)  => req('GET',  `monitor/detections?limit=${limit||50}`),
    monitorLogs:          (lines)  => req('GET',  `monitor/logs?lines=${lines||100}`),
    monitorAddPath:       (path)   => req('POST', 'monitor/add-path',       { path }),
    monitorRemovePath:    (path)   => req('POST', 'monitor/remove-path',    { path }),
    monitorInstallService: ()        => req('POST', 'monitor/install-service', {}),
    monitorServiceStatus:  ()        => req('GET',  'monitor/service-status'),
    monitorEnableService:  ()        => req('POST', 'monitor/enable-service',  {}),
    monitorDisableService: ()        => req('POST', 'monitor/disable-service', {}),
    monitorServiceLogs:    (lines)   => req('GET',  `monitor/service-logs?lines=${lines||50}`),

    // Storage Management
    storageStats:        ()       => req('GET',  'storage/stats'),
    storagePrune:        ()       => req('POST', 'storage/prune',          {}),
    storageSaveSettings: (data)   => req('POST', 'storage/save-settings',  data),

    // Bot Shield
    botStats:           ()           => req('GET',  'botshield/stats'),
    // Paged. The response carries its own total so the table can say
    // "50 of 1,284" instead of showing fifty rows and implying that is all.
    botEvents:  (limit, offset) => req('GET', 'botshield/events?limit='
                                   + (limit || 50) + '&offset=' + (offset || 0)),
    botBlocked: (limit, offset) => req('GET', 'botshield/blocked?limit='
                                   + (limit || 50) + '&offset=' + (offset || 0)),
    botWhitelist:       ()           => req('GET',  'botshield/whitelist'),
    botAddWhitelist:    (p, note)    => req('POST', 'botshield/whitelist',        { pattern: p, note }),
    botRemoveWhitelist: (id)         => req('POST', 'botshield/remove-whitelist', { id }),
    botBlock:           (ip, ua, reason) => req('POST', 'botshield/block',        { ip, ua, reason }),
    botUnblock:         (ip)         => req('POST', 'botshield/unblock',          { ip }),
    botScan:            ()           => req('POST', 'botshield/scan',             {}),

    // CMS Guard
    cmsStats:    ()   => req('GET',  'cmsguard/stats'),

    // WordPress database scanner. 'sweep' is the only one of these that costs
    // anything: one connection and six queries per install.
    // Network guards. 'egressPreview' applies nothing -- see the route.
    // Outbound mail. No queue-clearing or suspend call exists by design.
    // Not-malware verdicts. Separate from exclusions on purpose: a verdict
    // keeps the file under scan and is keyed on its sha256, so it lapses the
    // moment the file changes. An exclusion is a permanent blind spot.
    verdictList:      ()            => req('GET',  'verdicts/list'),
    verdictClear:     (id, note)    => req('POST', 'verdicts/clear',
                                           { id: id, note: note || '' }),
    verdictClearMany: (ids, note)   => req('POST', 'verdicts/clear-many',
                                           { ids: ids, note: note || '' }),
    verdictRevoke:    (id)          => req('POST', 'verdicts/revoke', { id: id }),
    verdictRevokeMany:(ids)         => req('POST', 'verdicts/revoke-many', { ids: ids }),
    verdictPrune:     ()            => req('POST', 'verdicts/prune'),

    exclList: ()      => req('GET',  'exclusions/list'),
    exclSave: (raw)   => req('POST', 'exclusions/save', { raw: raw }),
    exclAdd:  (path)  => req('POST', 'exclusions/add',  { path: path }),
    exclAddMany: (paths) => req('POST', 'exclusions/add-many', { paths: paths }),
    exclTest: (path)  => req('GET',  'exclusions/test?path='
                             + encodeURIComponent(path)),

    mgStatus:   ()            => req('GET',  'mailguard/status'),
    mgSenders:  (h, l)        => req('GET',  'mailguard/senders?hours=' + (h || 24)
                                             + '&limit=' + (l || 25)),
    mgScan:     ()            => req('POST', 'mailguard/scan', {}),
    mgQueue:   (frozen, search) => req('GET', 'mailguard/queue?frozen='
                                  + (frozen ? 1 : 0) + '&limit=200&search='
                                  + encodeURIComponent(search || '')),
    mgMessage: (id)        => req('GET',  'mailguard/message?id='
                                  + encodeURIComponent(id)),
    mgDelete:  (ids)       => req('POST', 'mailguard/delete',
                                  { ids: ids, confirm: true }),
    // Force a delivery attempt (exim -M). Confirmed server-side too, because
    // this SENDS — and thaws anything frozen.
    mgDeliver: (ids)       => req('POST', 'mailguard/deliver',
                                  { ids: ids, confirm: true }),
    // One message in full. Admin only, and the view is logged.
    mgView:    (id)        => req('GET',  'mailguard/view?id='
                                  + encodeURIComponent(id)),
    mgFlagged: ()          => req('GET',  'mailguard/flagged'),

    // Mail Queue. Search runs against a server-side snapshot, so refining a
    // filter or paging does not re-run  on a large queue.
    // HTTP flood / scanner detection. analyse() is read-only; run() blocks.
    preventStatus: (page) => req('GET',  'prevent/status' + (page ? '?page=' + (+page) : '')),
    preventUndo:   (id)   => req('POST', 'prevent/undo', { id }),
    htClean:        ()     => req('GET',  'prevent/htclean'),
    htCleanHistory: (path) => req('GET',  'prevent/htclean-history?path=' + encodeURIComponent(path)),
    htCleanNow:     (path) => req('POST', 'prevent/htclean-now', { path }),
    htCleanStart:   (path) => req('POST', 'prevent/htclean-start', { path }),
    twinTaken:      ()     => req('GET',  'prevent/twin-taken'),
    appleDoubleTaken: ()   => req('GET',  'prevent/appledouble-taken'),
    encodedTaken:   ()     => req('GET',  'prevent/encoded-taken'),
    hfStatus:  ()      => req('GET',  'httpflood/status'),
    hfAnalyse: ()      => req('GET',  'httpflood/analyse'),
    hfOffenders: ()    => req('GET',  'httpflood/offenders'),
    hfRun:     ()      => req('POST', 'httpflood/run'),
    hfRelease: (ip)    => req('POST', 'httpflood/release', { ip }),
    hfSave:    (d)     => req('POST', 'httpflood/save', d),

    // Mail Shield (SERV-115). Release delivers and delete destroys: both are
    // confirmed server-side as well, and capped at 200 per action.
    msStatus:   ()        => req('GET',  'mailshield/status'),
    msSettings: ()        => req('GET',  'mailshield/settings'),
    msHolds:    ()        => req('GET',  'mailshield/holds'),
    msOutbound: ()        => req('GET',  'mailshield/outbound?days=7'),
    msQuarantine: (f)     => req('GET',  'mailshield/quarantine?'
                              + Object.keys(f).map(k => encodeURIComponent(k) + '='
                                  + encodeURIComponent(f[k])).join('&')),
    msMessage:  (id)      => req('GET',  'mailshield/message?id=' + encodeURIComponent(id)),
    msEnable:   ()        => req('POST', 'mailshield/enable', {}),
    msDisable:  ()        => req('POST', 'mailshield/disable', {}),
    msCheck:    ()        => req('POST', 'mailshield/check', {}),
    msJob:      ()        => req('GET',  'mailshield/job'),
    msSave:     (d)       => req('POST', 'mailshield/save-settings', d),
    msRelease:  (ids, allow) => req('POST', 'mailshield/release', { ids, allow_sender: !!allow, confirm: true }),
    msDelete:   (ids)     => req('POST', 'mailshield/delete', { ids, confirm: true }),
    msReleaseMailbox: (mailbox, exempt) => req('POST', 'mailshield/release-mailbox', { mailbox, exempt: !!exempt }),

    // Planted mailboxes (SERV-194). Lock/unlock are confirmed server-side too.
    mbwList:    (filter, q) => req('GET', 'mailboxes/list?filter=' + encodeURIComponent(filter || 'open')
                                + '&q=' + encodeURIComponent(q || '')),
    mbwLock:    (mailboxes) => req('POST', 'mailboxes/lock', { mailboxes, confirm: true }),
    mbwUnlock:  (mailboxes) => req('POST', 'mailboxes/unlock', { mailboxes, confirm: true }),
    mbwClear:   (mailboxes) => req('POST', 'mailboxes/clear', { mailboxes }),
    mbwAccept:  (batch)     => req('POST', 'mailboxes/accept-batch', { batch }),
    mbwReview:  ()          => req('POST', 'mailboxes/review-past', {}),

    mqSummary: ()      => req('GET', 'mailqueue/summary'),
    mqSearch:  (f)     => req('GET', 'mailqueue/search?'
                              + Object.keys(f).map(k =>
                                  encodeURIComponent(k) + '='
                                  + encodeURIComponent(f[k])).join('&')),
    mqLog:     (id)    => req('GET', 'mailqueue/log?id=' + encodeURIComponent(id)),
    mqDeliver: (ids)   => req('POST', 'mailqueue/deliver', { ids, confirm: true }),
    mqDelete:  (ids)   => req('POST', 'mailqueue/delete',  { ids, confirm: true }),
    mqHold:    (ids, release) => req('POST', release ? 'mailqueue/release' : 'mailqueue/hold', { ids }),
    mgFlagAttachment: (id, filename, sha256, content_type, bytes) =>
        req('POST', 'mailguard/flag-attachment',
            { id, filename, sha256, content_type, bytes }),
    mgUnflagAttachment: (id, filename) =>
        req('POST', 'mailguard/unflag-attachment', { id, filename }),
    mgSettings:     ()        => req('GET',  'mailguard/settings'),
    mgSaveSettings: (o)       => req('POST', 'mailguard/save-settings', o),
    mgThrottle: (acct, perHr) => req('POST', 'mailguard/throttle',
                                     { account: acct, per_hour: perHr }),

    ngStatus:         ()        => req('GET',  'netguard/status'),
    ngScan:           ()        => req('POST', 'netguard/scan', {}),
    ngEgressDefaults: ()        => req('GET',  'netguard/egress-defaults'),
    ngEgressPreview:  (ports)   => req('POST', 'netguard/egress-preview', { ports: ports }),
    ngEgressApply:    (ports)   => req('POST', 'netguard/egress-apply',
                                       { ports: ports, confirm: true }),
    ngEgressClear:    ()        => req('POST', 'netguard/egress-clear', {}),

    wpdbStats:    ()        => req('GET',  'wpscan/stats'),
    wpdbFindings: (limit, status) => req('GET', 'wpscan/findings?limit=' + (limit || 200) + (status === 'cleared' ? '&status=cleared' : '')),
    wpdbSweep:    (budget)  => req('POST', 'wpscan/sweep',   { budget: budget || 240 }),
    wpdbResolve:  (id, st)  => req('POST', 'wpscan/resolve', { id: id, status: st }),
    wpdbInstall:  (path)    => req('POST', 'wpscan/install', { path: path }),
    // Administrator watch (SERV-89). Lock-out needs the token from preview.
    adminWatch:      ()       => req('GET',  'wpscan/admins'),
    adminCheck:      ()       => req('POST', 'wpscan/admins-check', { budget: 240 }),
    adminPreview:    (body)   => req('POST', 'wpscan/admins-preview', body),
    adminLockout:    (body)   => req('POST', 'wpscan/admins-lockout', body),
    adminUndo:       (body)   => req('POST', 'wpscan/admins-undo', body),
    adminGiveBack:   (id)     => req('POST', 'wpscan/admins-giveback', { lockout_id: id }),
    adminDismiss:    (id)     => req('POST', 'wpscan/admins-dismiss', { id: id }),
    wpDropins:    (path)    => req('GET',  'wpscan/dropins?path=' + encodeURIComponent(path)),
    cmsInstalls: ()   => req('GET',  'cmsguard/installs'),
    cmsComponents: () => req('GET',  'cmsguard/components'),
    cmsComponentsSite: (path) => req('GET', 'cmsguard/components-site?path=' + encodeURIComponent(path)),
    cmsScan:     ()   => req('POST', 'cmsguard/scan',  {}),
    cmsCheck:    (id) => req('POST', 'cmsguard/check', { id }),

    // Rootkit Scanner
    rootkitStatus:   ()     => req('GET',  'rootkit/status'),
    rootkitScans:    ()     => req('GET',  'rootkit/scans'),
    rootkitFindings: (id)   => req('GET',  `rootkit/findings/${id}`),
    rootkitScan:     (tool) => req('POST', 'rootkit/scan', { tool: tool || 'rkhunter' }),

    // File Integrity
    integrityStats:    ()     => req('GET',  'integrity/stats'),
    integrityBaselines:()     => req('GET',  'integrity/baselines'),
    integrityChanges:  (st)   => req('GET',  `integrity/changes${st ? '?status='+st : ''}`),
    integrityPaths:    ()     => req('GET',  'integrity/paths'),
    integrityBaseline: (path) => req('POST', 'integrity/baseline',   { path }),
    integrityCheck:    (path) => req('POST', 'integrity/check',      { path: path || '' }),
    integrityReset:    (path) => req('POST', 'integrity/reset',      { path }),
    integrityAck:      (id)   => req('POST', 'integrity/acknowledge', { id }),

    // PHP Hardening
    phpStats:          ()           => req('GET',  'phphard/stats'),
    phpSettings:       ()           => req('GET',  'phphard/settings'),
    phpRecs:           ()           => req('GET',  'phphard/recommendations'),
    phpAccounts:       ()           => req('GET',  'phphard/accounts'),
    phpAccountSettings:(acct)       => req('GET',  `phphard/account-settings?account=${encodeURIComponent(acct)}`),
    phpApply:          (settings)   => req('POST', 'phphard/apply',         { settings }),
    phpApplyAccount:   (acct, sets) => req('POST', 'phphard/apply-account', { account: acct, settings: sets }),
    fpmPools:          ()           => req('GET',  'phphard/fpm-pools'),
    fpmApply:          (file, pool, key, value, confirm) => req('POST', 'phphard/fpm-apply', { file, pool, key, value, confirm: !!confirm }),
    fpmRevert:         (file)       => req('POST', 'phphard/fpm-revert', { file }),
    // SERV-90: links between accounts, wp-config.php readable by other accounts (advice only)
    xacct:             ()           => req('GET',  'phphard/cross-account'),
    xacctCheck:        ()           => req('POST', 'phphard/cross-account-check', {}),
    xacctAccept:       (path)       => req('POST', 'phphard/cross-account-accept', { path }),

    // Log Analyzer
    // The `logs` module has existed server-side all along; there was simply no
    // client method for it, so the Log Analyzer page could never load anything.
    logsRecent: (lines) => req('GET', `logs/recent?lines=${lines || 200}`),

    // Update checker
    updateStatus: ()  => req('GET',  'update/status'),
    updateCheck:  ()  => req('POST', 'update/check', {}),
    updateAuto:       ()    => req('GET',  'update/auto'),
    updateSetAuto:    (o)   => req('POST', 'update/set-auto', o),
    updateRun:        ()    => req('POST', 'update/run', {}),
    updateClearFails: ()    => req('POST', 'update/clear-failures', {}),
  };
})();

// Demo mode: returns realistic mock data when API isn't available
const Demo = {
  active: false,

  /* The scan log, for the demo. Without it the new Scanner logs card renders
   * "No scans have run yet" next to a dashboard claiming 1,284,930 files
   * scanned -- the demo contradicting itself on one page. */
  mockScanJobs() {
    const t = Math.floor(Date.now() / 1000);
    return { success: true, data: [
      { id: 812, scan_type: 'quick', status: 'done',      scan_path: '/home/acme',
        started_at: t - 1800,   finished_at: t - 1655,   files_scanned: 18402,   threats_found: 0, requested_by: 'acme' },
      { id: 811, scan_type: 'full',  status: 'done',      scan_path: '/home',
        started_at: t - 36000,  finished_at: t - 21600,  files_scanned: 1284930, threats_found: 3, requested_by: '@schedule' },
      { id: 810, scan_type: 'custom', status: 'done',     scan_path: '/home/acme,/home/bluefin,/home/cobalt',
        started_at: t - 90000,  finished_at: t - 88100,  files_scanned: 61044,   threats_found: 0, requested_by: '@operator' },
      { id: 809, scan_type: 'full',  status: 'cancelled', scan_path: '/home',
        started_at: t - 122400, finished_at: t - 119900, files_scanned: 204118,  threats_found: 1, requested_by: '@schedule' },
      { id: 808, scan_type: 'quick', status: 'done',      scan_path: '/home/bluefin',
        started_at: t - 176400, finished_at: t - 176280, files_scanned: 9120,    threats_found: 0, requested_by: 'bluefin' },
    ] };
  },

  /* Findings for one scan, so the demo's Threats links open something. */
  mockScanThreats(jobId) {
    const t = Math.floor(Date.now() / 1000);
    if (Number(jobId) !== 811) { return { success: true, data: [] }; }
    return { success: true, data: [
      { id: 91, scan_job_id: 811, file_path: '/home/acme/public_html/wp-content/uploads/2026/02/i.php',
        threat_name: 'PHP.Webshell.Generic', threat_type: 'webshell', severity: 'critical',
        status: 'quarantined', detected_at: t - 22000,
        action_taken: 'moved to /usr/local/serverscrub/quarantine/91-i.php',
        hash: '3f1a9c0b7e42d85a16c4b0f9d2e73a8c5b6d10e4f82a9c3b7d5e1f0a6c8b4d29' },
      { id: 92, scan_job_id: 811, file_path: '/home/bluefin/public_html/.well-known/x.phtml',
        threat_name: 'PHP.Backdoor.Obfuscated', threat_type: 'backdoor', severity: 'high',
        status: 'deleted', detected_at: t - 21800,
        action_taken: 'deleted after operator confirmation', hash: '' },
      { id: 93, scan_job_id: 811, file_path: '/home/cobalt/public_html/vendor/cache/t.php',
        threat_name: 'PHP.Obfuscated.Eval', threat_type: 'obfuscated', severity: 'medium',
        status: 'active', detected_at: t - 21600, action_taken: '', hash: '' },
    ] };
  },

  mockDashStats() {
    const rand = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
    return {
      success: true,
      scanner: {
        total_threats: 47, active: 12, quarantined: 32, files_scanned: 1284930,
        last_scan: { status: 'done', finished_at: Date.now()/1000 - 7200, files_scanned: 1284930, threats_found: 3 },
        by_type: [
          { threat_type: 'webshell',    count: 18 },
          { threat_type: 'obfuscated',  count: 14 },
          { threat_type: 'malware',     count:  9 },
          { threat_type: 'backdoor',    count:  6 },
        ]
      },
      firewall: { blocked_ips: 382, active_rules: 14, blocked_today: 8241 },
      waf:      { total_events: 94441, events_today: 3221 },
      events: [
        { id:1, severity:'critical', type:'SQL Injection',    source_ip:'185.220.101.47', target:'/wp-admin/login', description:'SQLi attempt blocked', timestamp: Date.now()/1000 - 120,  resolved:0 },
        { id:2, severity:'high',     type:'Brute Force SSH',  source_ip:'45.33.32.156',   target:'server:22',       description:'32 failed SSH attempts', timestamp: Date.now()/1000 - 300,  resolved:0 },
        { id:3, severity:'high',     type:'Malware Upload',   source_ip:'192.168.200.1',  target:'/uploads/',       description:'PHP webshell detected',  timestamp: Date.now()/1000 - 720,  resolved:0 },
        { id:4, severity:'medium',   type:'XSS Attempt',      source_ip:'104.25.05.98',   target:'/contact.php',    description:'XSS payload in form',    timestamp: Date.now()/1000 - 1440, resolved:0 },
        { id:5, severity:'medium',   type:'Suspicious Scan',  source_ip:'198.51.100.23',  target:'All ports',       description:'Port scan detected',     timestamp: Date.now()/1000 - 1860, resolved:1 },
        { id:6, severity:'low',      type:'Invalid Token',    source_ip:'203.0.113.47',   target:'/api/v1/auth',    description:'Invalid JWT token',      timestamp: Date.now()/1000 - 2700, resolved:1 },
      ],
      timeline: Array.from({length:30}, (_,i) => ({
        date: new Date(Date.now() - (29-i)*86400000).toISOString().slice(0,10),
        waf_blocks:  rand(20,95),
        brute_force: rand(5, 40),
        malware:     rand(0, 12),
      })),
      server: { hostname: 'demo-server.example.com', php_version: '8.2.14', load: [0.42, 0.38, 0.31] }
    };
  },

  mockThreats() {
    return { success: true, data: [
      { id:1, file_path:'/home/user1/public_html/wp-content/uploads/shell.php',   threat_name:'SG.PHP.c99_shell',        threat_type:'webshell',   severity:'critical', status:'active',      size:24880, detected_at: Date.now()/1000 - 7200 },
      { id:2, file_path:'/home/user2/public_html/config.php',                     threat_name:'SG.PHP.eval_base64',      threat_type:'obfuscated', severity:'high',     status:'quarantined', size:3120,  detected_at: Date.now()/1000 - 14400 },
      { id:3, file_path:'/home/user1/public_html/images/thumb.php',               threat_name:'SG.PHP.backdoor_connect', threat_type:'backdoor',   severity:'critical', status:'active',      size:1820,  detected_at: Date.now()/1000 - 21600 },
      { id:4, file_path:'/home/user3/public_html/wp-includes/class-cache.php',    threat_name:'SG.PHP.coin_hive',        threat_type:'cryptominer', severity:'high',    status:'deleted',     size:8940,  detected_at: Date.now()/1000 - 86400 },
      { id:5, file_path:'/home/user2/public_html/wp-admin/includes/media.php',    threat_name:'SG.PHP.eval_gzinflate',   threat_type:'obfuscated', severity:'medium',   status:'active',      size:2340,  detected_at: Date.now()/1000 - 3600 },
    ]};
  },

  mockFWRules() {
    return { success: true, data: [
      { id:1,  name:'ALLOW_SSH',          direction:'in',  protocol:'tcp', port:'22',   action:'ACCEPT', enabled:1, hits:98441 },
      { id:2,  name:'ALLOW_HTTP',         direction:'in',  protocol:'tcp', port:'80',   action:'ACCEPT', enabled:1, hits:284441 },
      { id:3,  name:'ALLOW_HTTPS',        direction:'in',  protocol:'tcp', port:'443',  action:'ACCEPT', enabled:1, hits:312002 },
      { id:4,  name:'ALLOW_cPanel',       direction:'in',  protocol:'tcp', port:'2082', action:'ACCEPT', enabled:1, hits:8821 },
      { id:5,  name:'BLOCK_NULL_PACKETS', direction:'in',  protocol:'tcp', port:null,   action:'DROP',   enabled:1, hits:14221 },
      { id:6,  name:'RATE_LIMIT_SSH',     direction:'in',  protocol:'tcp', port:'22',   action:'LIMIT',  enabled:1, hits:3892 },
      { id:7,  name:'GEO_BLOCK_HIGH',     direction:'in',  protocol:'tcp', port:null,   action:'DROP',   enabled:1, hits:22104 },
    ]};
  },

  mockWAFStats() {
    return { success: true, data: {
      total_events: 94441, events_today: 3221,
      by_severity: [
        { severity:'error',   count: 1240 },
        { severity:'warning', count: 4821 },
        { severity:'notice',  count: 9820 },
      ],
      top_rules: [
        { rule_id:'942100', rule_msg:'SQL Injection Attack via libinjection', hits: 2841 },
        { rule_id:'941100', rule_msg:'XSS Attack Detected via libinjection',  hits: 1920 },
        { rule_id:'913100', rule_msg:'Found User-Agent associated with scanner', hits: 1204 },
        { rule_id:'932160', rule_msg:'Remote Command Execution',              hits:  892 },
      ],
      top_ips: [
        { ip_address:'185.220.101.47', hits:3421 },
        { ip_address:'45.33.32.156',   hits:2889 },
      ]
    }};
  },

  mockIPAttackers() {
    return { success: true, data: [
      { ip_address:'185.220.101.47', country:'RU', score:98, rbl_hits:'["spamhaus","sorbs"]', hits:3421, last_seen: Date.now()/1000 - 120 },
      { ip_address:'45.33.32.156',   country:'CN', score:91, rbl_hits:'["spamhaus"]',          hits:2889, last_seen: Date.now()/1000 - 300 },
      { ip_address:'192.168.200.1',  country:'UA', score:74, rbl_hits:'["barracuda"]',          hits:1204, last_seen: Date.now()/1000 - 720 },
      { ip_address:'104.25.05.98',   country:'BR', score:55, rbl_hits:'[]',                    hits: 987, last_seen: Date.now()/1000 - 1440 },
      { ip_address:'198.51.100.23',  country:'DE', score:38, rbl_hits:'[]',                    hits: 442, last_seen: Date.now()/1000 - 3600 },
    ]};
  },

  mockMonitorStatus() {
    return {
      success: true,
      data: {
        running:        true,
        pid:            12847,
        engine:         'inotify',
        watch_paths:    ['/home', '/var/www', '/tmp'],
        files_checked:  284930,
        threats_found:  3,
        detections_24h: 2,
        detections_all: 3,
        service_active: true,
      }
    };
  },

  mockMonitorDetections() {
    return { success: true, data: [
      { id:10, file_path:'/home/user1/public_html/wp-content/uploads/image.php', threat_name:'SG.RT.c99_shell',       severity:'critical', status:'quarantined', detected_at: Date.now()/1000 - 1800 },
      { id:11, file_path:'/home/user2/public_html/tmp/update.php',               threat_name:'SG.RT.eval_base64',     severity:'high',     status:'active',      detected_at: Date.now()/1000 - 5400 },
      { id:12, file_path:'/home/user3/public_html/assets/thumb.php',             threat_name:'SG.RT.backdoor_connect',severity:'critical', status:'quarantined', detected_at: Date.now()/1000 - 86400 },
    ]};
  },
};
