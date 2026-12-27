/**
 * ServerScrub - the site owner's page in the standalone panel (SERV-142).
 *
 * Everything shown comes from owner/* routes, which the root helper scopes to
 * the system user this login maps to. Nothing here decides what is whose.
 * Every value is put on the page with textContent, never as HTML.
 */
(function () {
  'use strict';

  var TOKEN = 'sg_owner_token';
  var API = 'backend/api/index.php?r=';

  function $(id) { return document.getElementById(id); }
  function show(id, on) { $(id).classList.toggle('owner-hidden', !on); }
  function token() { try { return sessionStorage.getItem(TOKEN) || ''; } catch (_) { return ''; } }
  function setToken(t) { try { t ? sessionStorage.setItem(TOKEN, t) : sessionStorage.removeItem(TOKEN); } catch (_) {} }

  function error(msg) {
    $('owner-error').textContent = msg || '';
    show('owner-error', !!msg);
  }

  function call(method, route, body) {
    var h = { 'Content-Type': 'application/json' };
    if (token()) { h.Authorization = 'Bearer ' + token(); }
    return fetch(API + encodeURIComponent(route), {
      method: method, headers: h, credentials: 'omit',
      body: body === undefined ? undefined : JSON.stringify(body)
    }).then(function (r) {
      return r.text().then(function (t) {
        var j;
        try { j = JSON.parse(t); } catch (_) { j = { success: false, error: 'The server gave no readable answer (' + r.status + ').' }; }
        j.status = r.status;
        return j;
      });
    });
  }

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text !== undefined && text !== null) { e.textContent = String(text); }
    if (cls) { e.className = cls; }
    return e;
  }

  function when(ts) {
    ts = Number(ts) || 0;
    return ts ? new Date(ts * 1000).toLocaleString() : '-';
  }

  function table(head, rows) {
    var t = el('table', null, 'owner-table');
    var tr = el('tr');
    head.forEach(function (h) { tr.appendChild(el('th', h)); });
    t.appendChild(tr);
    rows.forEach(function (r) {
      var row = el('tr');
      r.forEach(function (c) {
        var td = el('td');
        if (c instanceof Node) { td.appendChild(c); } else { td.textContent = String(c === null || c === undefined ? '' : c); }
        row.appendChild(td);
      });
      t.appendChild(row);
    });
    return t;
  }

  function signedOut(msg) {
    setToken('');
    show('owner-main', false);
    show('owner-setpw', false);
    show('owner-login', true);
    error(msg || '');
  }

  function render(d) {
    $('owner-who').textContent = 'Signed in as ' + d.login + ' (' + d.system_user + ')';
    var warn = [d.sites_error, d.report_error].filter(Boolean).join(' ');
    $('owner-warn').textContent = warn;
    show('owner-warn', !!warn);

    // Sites: unknown is said, never shown as an empty list.
    var s = $('owner-sites');
    s.textContent = '';
    if (d.sites === null || d.sites === undefined) {
      s.appendChild(el('p', 'Your sites could not be listed.', 'owner-msg bad'));
    } else if (!d.sites.length) {
      s.appendChild(el('p', 'No site on this server has its document root owned by ' + d.system_user + '.'));
    } else {
      s.appendChild(table(['Site', 'Also answers to', 'Folder', 'Found in'], d.sites.map(function (x) {
        return [x.domain, (x.aliases || []).join(', '), el('span', x.docroot, 'owner-path'), x.source];
      })));
    }

    var sc = d.scan || {};
    var st = !sc.enabled ? 'Scans on request are switched off on this server.'
      : sc.pending ? 'Your scan is queued; it starts within a few minutes.'
      : 'Last scan: ' + when(sc.last_run_at) + '. Used ' + (sc.used || 0) + ' of ' + (sc.per_window || 0) + ' in ' + (sc.window_hours || 0) + ' h.';
    $('owner-scan-state').textContent = st;
    $('owner-scan').disabled = !sc.enabled || !!sc.pending;

    var f = $('owner-findings');
    f.textContent = '';
    var rows = d.findings || [];
    if (!rows.length) {
      f.appendChild(el('p', (d.sites === null || d.sites === undefined)
        ? 'Nothing found in your home folder. Your sites outside it could not be checked here.'
        : 'Nothing has been found in your sites.'));
    } else {
      f.appendChild(table(['File', 'Finding', 'Severity', 'State', 'Found', ''], rows.map(function (r) {
        var act = '';
        if (r.restorable) {
          act = el('button', 'Restore', 'btn btn-sm');
          act.type = 'button';
          act.addEventListener('click', function () { restore(Number(r.id), r.file_path); });
        }
        return [el('span', r.file_path, 'owner-path'), r.threat_name, r.severity, r.status, when(r.detected_at), act];
      })));
    }

    // Mail: "not counted" is said, never shown as zero.
    var m = d.mail || {};
    var mb = $('owner-mail');
    mb.textContent = '';
    if (!m.counted) {
      mb.appendChild(el('p', m.why || 'Your mail is not counted on this server.', 'owner-msg warn'));
    } else {
      mb.appendChild(el('p', 'Last 24 hours: ' + m.day.sent + ' sent to ' + m.day.recipients + ' recipients, ' + m.day.failed + ' failed. '
        + 'Last 7 days: ' + m.week.sent + ' sent, ' + m.week.failed + ' failed.' + (m.mta && m.mta !== 'unknown' ? ' (' + m.mta + ')' : '')));
      if ((m.by_script || []).length) {
        mb.appendChild(table(['Sent by', 'Script', 'Messages (7 days)', 'Last seen'], m.by_script.map(function (r) {
          return [r.source, el('span', r.script || '-', 'owner-path'), r.sent, when(r.last_seen)];
        })));
      }
    }

    var rep = d.report || {};
    var cms = rep.cms || [];
    $('owner-cms').textContent = '';
    $('owner-cms').appendChild(cms.length
      ? table(['Application', 'Version', 'Folder', 'Up to date'], cms.map(function (c) {
          return [c.cms_type, c.version, el('span', c.relative_path || c.install_path, 'owner-path'), Number(c.outdated) ? 'No - update it' : 'Yes'];
        }))
      : el('p', d.report ? 'No applications recorded yet.' : 'Not available.'));

    var ch = rep.file_changes || [];
    $('owner-changes').textContent = '';
    $('owner-changes').appendChild(ch.length
      ? table(['File', 'State', 'Checked'], ch.map(function (c) { return [el('span', c.relative_path || c.file_path, 'owner-path'), c.status, when(c.last_check)]; }))
      : el('p', d.report ? 'No changed files recorded.' : 'Not available.'));
  }

  function load() {
    return call('GET', 'owner/page').then(function (j) {
      if (j.status === 401 || j.status === 403) { return signedOut(j.error); }
      if (!j.success) { return error(j.error || 'The page could not be loaded.'); }
      error('');
      show('owner-login', false);
      show('owner-setpw', false);
      show('owner-main', true);
      render(j.data);
    }).catch(function () { error('The server could not be reached.'); });
  }

  function restore(id, path) {
    if (!window.confirm('Put this file back where it was?\n\n' + path)) { return; }
    call('POST', 'owner/restore', { id: id }).then(function (j) {
      if (!j.success) { error(j.error || 'Not restored.'); return; }
      load();
    });
  }

  $('owner-login').addEventListener('submit', function (ev) {
    ev.preventDefault();
    call('POST', 'owner/login', { username: $('ol-user').value, password: $('ol-pass').value }).then(function (j) {
      $('ol-pass').value = '';
      if (!j.success) { error(j.error || 'Not signed in.'); return; }
      setToken(j.token);
      load();
    });
  });

  $('owner-setpw').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var a = $('os-pass').value, b = $('os-pass2').value;
    if (a !== b) { error('The two passwords are not the same.'); return; }
    var link = (location.hash.match(/set=([0-9a-f]{64})/) || [])[1] || '';
    call('POST', 'owner/set-password', { token: link, password: a }).then(function (j) {
      if (!j.success) { error(j.error || 'The password was not set.'); return; }
      history.replaceState(null, '', location.pathname);
      setToken(j.token);
      load();
    });
  });

  $('owner-logout').addEventListener('click', function () { signedOut(''); });
  $('owner-scan').addEventListener('click', function () {
    call('POST', 'owner/scan', {}).then(function (j) { if (!j.success) { error(j.error); } load(); });
  });
  $('owner-cancel').addEventListener('click', function () {
    call('POST', 'owner/cancel-scan', {}).then(function (j) { if (!j.success) { error(j.error); } load(); });
  });

  if (/set=[0-9a-f]{64}/.test(location.hash)) {
    show('owner-setpw', true);
  } else if (token()) {
    load();
  } else {
    show('owner-login', true);
  }
})();
