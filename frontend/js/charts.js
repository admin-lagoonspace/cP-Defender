/**
 * ServerScrub — SVG Chart Library
 * Pure SVG, no dependencies
 *
 * Colours are design tokens, never literals: callers pass 'var(--c-waf)' and
 * the like, and the chart's own lines and labels use the .ch-* classes in
 * app.css. Both resolve through CSS, so a chart follows the OS light/dark
 * switch without being redrawn.
 *
 * chartPaint() gives every series colour a currentColor fallback. If the token is
 * empty -- the stylesheet not loaded yet, or a name that does not exist -- the
 * stroke takes the text colour instead of falling back to black, which on the
 * dark scheme would be an invisible line on navy.
 */
const chartPaint = c => {
  const m = /^var\((--[\w-]+)\)$/.exec(String(c || '').trim());
  return m ? 'var(' + esc(m[1]) + ', currentColor)' : 'currentColor';
};

/* The top of a value axis: four whole, round steps, so every printed grid
 * label is the value drawn at that line. Without it a max of 1 labelled the
 * grid 1, 1, 1, 0, 0 (SERV-167). */
const chartTop = raw => {
  const step0 = Math.max(Number(raw) || 0, 1) / 4;
  const mag   = Math.pow(10, Math.floor(Math.log10(Math.max(step0, 1))));
  const step  = Math.max(1, [1, 2, 2.5, 5, 10].map(m => m * mag).find(c => c >= step0) || 10 * mag);
  return Math.ceil(step) * 4;
};

// A day that could not be counted is null: a gap, never a zero (SERV-168).
const chartKnown = v => v !== null && v !== undefined && Number.isFinite(Number(v));

const Charts = {

  /**
   * Sparkline — tiny inline line chart for stat cards
   */
  sparkline(svgEl, data, color) {
    if (!svgEl) return;
    if (!data?.length) {
      // An SVG cannot hold a message, so clear it and let the caller's empty
      // state show instead of leaving a stale or blank chart.
      svgEl.innerHTML = '';
      const holder = svgEl.parentElement;
      if (holder && holder.dataset.emptyMessage) {
        this.empty(holder, holder.dataset.emptyMessage);
      }
      return;
    }
    const W = svgEl.clientWidth || 160;
    const H = 28;
    const mx = Math.max(...data);
    const mn = Math.min(...data);
    const rng = mx - mn || 1;

    const pts = data.map((v, i) => {
      const x = (i / (data.length - 1)) * W;
      const y = H - ((v - mn) / rng) * (H - 4) - 2;
      return `${x},${y}`;
    });

    svgEl.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svgEl.innerHTML = `
      <polyline
        points="${pts.join(' ')}"
        fill="none"
        style="stroke:${chartPaint(color)}"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
        vector-effect="non-scaling-stroke"
      />`;
  },

  /**
   * Multi-line timeline chart
   */
  timeline(svgEl, data, datasets) {
    if (!svgEl) return;
    if (!data?.length) {
      // An SVG cannot hold a message, so clear it and let the caller's empty
      // state show instead of leaving a stale or blank chart.
      svgEl.innerHTML = '';
      const holder = svgEl.parentElement;
      if (holder && holder.dataset.emptyMessage) {
        this.empty(holder, holder.dataset.emptyMessage);
      }
      return;
    }
    const W   = svgEl.clientWidth  || 900;
    const H   = 180;
    // Room at the top for the value labels, which sit above their points.
    const PAD = { top: 20, right: 14, bottom: 30, left: 44 };
    const cW  = W - PAD.left - PAD.right;
    const cH  = H - PAD.top  - PAD.bottom;

    const allVals = datasets.flatMap(d => d.values).filter(chartKnown).map(Number);
    // The axis top is four whole, round steps, and points and labels use the
    // same scale. They did not: points were drawn at 90% of the max while the
    // labels claimed other values, and a max of 2 labelled itself 1,1,1,0,0.
    const mx    = chartTop(Math.max(...allVals, 1));

    const ptX = i => PAD.left + (i / (data.length - 1)) * cW;
    const ptY = v  => PAD.top  + cH - (v / mx) * cH;

    // Thousands separators: an unseparated 97400 beside a 3174 is hard to
    // compare at a glance, which is the whole point of putting it there.
    const fmt = v => Number(v).toLocaleString();

    let svg = '';

    // Grid lines + Y labels
    for (let i = 0; i <= 4; i++) {
      const y = PAD.top + (i / 4) * cH;
      const val = Math.round(mx * (1 - i / 4));
      svg += `<line x1="${PAD.left}" y1="${y}" x2="${W - PAD.right}" y2="${y}"
                class="ch-grid" stroke-width="1"/>`;
      svg += `<text x="${PAD.left - 6}" y="${y + 4}" text-anchor="end"
                font-size="10" class="ch-label">${fmt(val)}</text>`;
    }

    // Y axis
    svg += `<line x1="${PAD.left}" y1="${PAD.top}" x2="${PAD.left}" y2="${PAD.top+cH}"
              class="ch-axis" stroke-width="1"/>`;

    // X labels (every 5th day)
    data.forEach((d, i) => {
      if (i % 5 === 0 || i === data.length - 1) {
        const x = ptX(i);
        const label = String(d).slice(5); // MM-DD
        svg += `<text x="${x}" y="${H - 4}" text-anchor="middle"
                  font-size="10" class="ch-label">${esc(label)}</text>`;
      }
    });

    // Which points carry a printed value.
    //
    // Not all of them: thirty days times three series is ninety labels on one
    // small chart, which is less readable than none. The rule is the points
    // that tell you something -- the regularly spaced ones, the final one, and
    // each series' own peak -- and never a zero, because a flat line of "0 0 0
    // 0 0" is noise that hides the numbers that matter.
    const labelled = datasets.map(({ values }) => {
      const keep = new Set();
      values.forEach((v, i) => {
        if (v > 0 && (i % 5 === 0 || i === values.length - 1)) { keep.add(i); }
      });
      const peak = values.indexOf(Math.max(...values));
      if (values[peak] > 0) { keep.add(peak); }
      return keep;
    });

    // Dataset lines
    datasets.forEach(({ values, color }, di) => {
      // A path, not one polyline: it lifts the pen over a day with no count.
      let d = '', pen = 'M';
      values.forEach((v, i) => {
        if (!chartKnown(v)) { pen = 'M'; return; }
        d += `${pen === 'M' ? 'M' : 'L'}${ptX(i)},${ptY(v)} `;
        pen = 'L';
      });
      svg += `<path d="${d}" fill="none" style="stroke:${chartPaint(color)}"
                stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"
                vector-effect="non-scaling-stroke"/>`;

      values.forEach((v, i) => {
        const isDot = i % 5 === 0 || i === values.length - 1 || labelled[di].has(i);
        if (!isDot || !chartKnown(v)) return;
        svg += `<circle cx="${ptX(i)}" cy="${ptY(v)}" r="3.5"
                  class="ch-halo" style="fill:${chartPaint(color)}" stroke-width="1.5"/>`;
      });
    });

    // Value labels, drawn after every line so nothing is painted over them.
    //
    // Series are offset from each other at the same date: two numbers at the
    // same place would overlap into something unreadable, and the whole reason
    // they are here is to be read.
    // Placed labels, so a new one can be moved clear of the ones already
    // down. Offsetting by series index alone is not enough: two series at
    // ADJACENT dates with similar values collide, which is how "120" and "58"
    // ended up printed on top of each other.
    const placed = [];
    const hits = (x, y, w) => placed.some(q =>
      Math.abs(q.x - x) < (q.w + w) / 2 + 3 && Math.abs(q.y - y) < 12);

    datasets.forEach(({ values, color }, di) => {
      values.forEach((v, i) => {
        if (!labelled[di].has(i)) return;

        const x = ptX(i);
        const text = fmt(v);
        // Monospace at this size is close enough to 6.3px a glyph for
        // collision purposes; being a pixel out only costs a little spacing.
        const w = text.length * 6.3;

        let y = ptY(v) - 8;
        let tries = 0;
        while (hits(x, y, w) && tries < 6) { y -= 12; tries++; }
        // Out of room above: go below the point instead and try again there.
        if (y < 10) {
          y = ptY(v) + 16;
          tries = 0;
          while (hits(x, y, w) && tries < 4) { y += 12; tries++; }
        }
        placed.push({ x, y, w });

        // Nudge the ends inward so a label is not clipped by the edge.
        const anchor = i === 0 ? 'start'
                     : (i === values.length - 1 ? 'end' : 'middle');

        // paint-order puts the card-coloured stroke behind the glyphs, so a number
        // sitting on a grid line or another series stays legible.
        svg += `<text x="${x}" y="${y}" text-anchor="${anchor}"
                  font-size="10.5" font-weight="700" class="ch-halo ch-mono"
                  stroke-width="3" paint-order="stroke"
                  style="fill:${chartPaint(color)};pointer-events:none">${fmt(v)}</text>`;
      });
    });

    // One hover target per day, carrying every series' value for that date.
    // The printed labels cover the notable points; this covers all the rest
    // without putting ninety numbers on the chart.
    const band = cW / Math.max(1, data.length - 1);
    data.forEach((d, i) => {
      const lines = datasets
        .map(ds => `${ds.label || 'series'}: ${chartKnown(ds.values[i]) ? fmt(ds.values[i]) : 'could not be counted'}`)
        .join('\n');
      svg += `<rect x="${ptX(i) - band / 2}" y="${PAD.top}" width="${band}" height="${cH}"
                fill="transparent"><title>${esc(d)}\n${esc(lines)}</title></rect>`;
    });

    // innerHTML, not outerHTML.
    //
    // Replacing the element discarded its id, so every later refresh looked
    // the chart up by id, found nothing, and silently did nothing -- the
    // dashboard has been showing whatever was true when the page first loaded.
    svgEl.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svgEl.style.width    = '100%';
    svgEl.style.height   = `${H}px`;
    svgEl.style.overflow = 'visible';
    svgEl.innerHTML = svg;
  },

  /**
   * Say "nothing here" rather than leaving whatever was in the container.
   *
   * Every chart used to `return` on empty data, which leaves the static
   * "Loading…" placeholder in place for ever. A server with zero threats -- the
   * good outcome -- therefore displayed a panel that looked stuck loading, and
   * was reported as broken.
   */
  /**
   * Donut with a total in the middle.
   *
   * @param svgEl  target <svg>, kept rather than replaced so its id survives
   * @param slices [{label, value, color}]
   * @param centre {value, caption}
   */
  donut(svgEl, slices, centre) {
    if (!svgEl) return;
    const total = slices.reduce((a, s) => a + (Number(s.value) || 0), 0);

    const S = 220, R = 86, TH = 26, C = S / 2;
    let out = '';

    if (total <= 0) {
      // A donut of nothing is a circle, which reads as "all of one thing".
      out += `<circle cx="${C}" cy="${C}" r="${R}" fill="none"
                class="ch-grid" stroke-width="${TH}"/>`;
    } else {
      let a0 = -Math.PI / 2;                     // start at twelve o'clock
      slices.forEach(sl => {
        const v = Number(sl.value) || 0;
        if (v <= 0) return;
        const a1 = a0 + (v / total) * Math.PI * 2;
        const big = (a1 - a0) > Math.PI ? 1 : 0;
        const x0 = C + R * Math.cos(a0), y0 = C + R * Math.sin(a0);
        const x1 = C + R * Math.cos(a1), y1 = C + R * Math.sin(a1);
        out += `<path d="M ${x0} ${y0} A ${R} ${R} 0 ${big} 1 ${x1} ${y1}"
                  fill="none" style="stroke:${chartPaint(sl.color)}" stroke-width="${TH}"
                  stroke-linecap="butt"><title>${esc(sl.label)}: ${Number(v).toLocaleString()}</title></path>`;
        a0 = a1;
      });
    }

    const shown = centre && centre.value !== undefined ? String(centre.value) : '';
    out += `<text x="${C}" y="${C + 2}" text-anchor="middle" dominant-baseline="middle"
              font-size="30" font-weight="600" class="ch-total">${esc(shown)}</text>`;
    if (centre && centre.caption) {
      out += `<text x="${C}" y="${C + 26}" text-anchor="middle"
                font-size="11" class="ch-cap">${esc(centre.caption)}</text>`;
    }

    svgEl.setAttribute('viewBox', `0 0 ${S} ${S}`);
    svgEl.style.width = '100%';
    svgEl.style.maxWidth = `${S}px`;
    svgEl.style.height = 'auto';
    svgEl.innerHTML = out;
  },

  /**
   * Vertical bars with a value axis. For "per day over N days".
   *
   * @param series [{values:[], color, label}] — drawn side by side per bucket
   */
  bars(svgEl, labels, series) {
    if (!svgEl) return;
    if (!labels?.length) { svgEl.innerHTML = ''; return; }

    const W = svgEl.clientWidth || 760;
    const H = 230;
    const PAD = { top: 12, right: 10, bottom: 26, left: 46 };
    const cW = W - PAD.left - PAD.right;
    const cH = H - PAD.top - PAD.bottom;

    const all = series.flatMap(s => s.values).filter(chartKnown).map(Number);
    const mx = chartTop(Math.max(...all, 1));
    const fmt = v => Number(v) >= 1000
      ? (Number(v) / 1000).toFixed(Number(v) >= 10000 ? 0 : 1) + 'K'
      : String(Math.round(Number(v)));

    let out = '';
    for (let i = 0; i <= 4; i++) {
      const y = PAD.top + (i / 4) * cH;
      out += `<line x1="${PAD.left}" y1="${y}" x2="${W - PAD.right}" y2="${y}"
                class="ch-grid" stroke-width="1"/>`;
      out += `<text x="${PAD.left - 7}" y="${y + 4}" text-anchor="end" font-size="10"
                class="ch-label">${fmt(mx * (1 - i / 4))}</text>`;
    }

    const slot = cW / labels.length;
    const bw   = Math.max(2, (slot * 0.72) / series.length);

    labels.forEach((lb, i) => {
      series.forEach((sr, si) => {
        if (!chartKnown(sr.values[i])) return;
        const v = Number(sr.values[i]);
        const h = v <= 0 ? 0 : Math.max(1, (v / mx) * cH);
        const x = PAD.left + i * slot + (slot - bw * series.length) / 2 + si * bw;
        const y = PAD.top + cH - h;
        out += `<rect x="${x}" y="${y}" width="${Math.max(1, bw - 1)}" height="${h}"
                  style="fill:${chartPaint(sr.color)}" rx="1"><title>${esc(lb)}\n${esc(sr.label || '')}: ${Number(v).toLocaleString()}</title></rect>`;
      });
      // Every fourth label, or they collide on a 30-day chart.
      if (i % 4 === 0 || i === labels.length - 1) {
        out += `<text x="${PAD.left + i * slot + slot / 2}" y="${H - 6}" text-anchor="middle"
                  font-size="10" class="ch-label">${esc(String(lb).slice(5))}</text>`;
      }
    });

    svgEl.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svgEl.style.width = '100%';
    svgEl.style.height = `${H}px`;
    svgEl.innerHTML = out;
  },

  empty(container, message) {
    if (!container) return;
    container.innerHTML =
      '<div style="padding:22px 4px;text-align:center;color:var(--txt3);font-size:.8rem">'
      + esc(message) + '</div>';
  },

  /**
   * Horizontal bar chart for threat breakdown
   */
  threatBars(container, data) {
    if (!container) return;
    if (!data?.length) {
      return this.empty(container, 'Nothing open from the last finished scan.');
    }
    const total = data.reduce((s, d) => s + d.count, 0) || 1;
    const colors = {
      webshell:    'var(--bad)',
      obfuscated:  'var(--signal)',
      malware:     'var(--warn)',
      backdoor:    'var(--bad)',
      cryptominer: 'var(--warn)',
      phishing:    'var(--signal-2)',
      spam:        'var(--ink-3)',
      trojan:      'var(--bad)',
      suspicious:  'var(--signal)',
    };

    container.innerHTML = data.map(({ threat_type, count }) => {
      const pct  = Math.round((count / total) * 100);
      const col  = colors[threat_type] || 'var(--signal)';
      const name = threat_type.replace(/_/g, ' ');
      return `
        <div style="margin-bottom:12px">
          <div style="display:flex;justify-content:space-between;margin-bottom:4px">
            <span style="font-size:.78rem;text-transform:capitalize">${esc(name)}</span>
            <span style="font-size:.78rem;font-family:monospace;color:${col}">${fmtNum(count)}</span>
          </div>
          <div class="progress-bar">
            <div class="progress-fill" style="width:${pct}%;background:${col}"></div>
          </div>
        </div>`;
    }).join('');
  },

  /**
   * WAF severity donut-like bars
   */
  wafSeverityBars(container, data) {
    if (!container) return;
    const colors = { critical:'var(--bad)', error:'var(--bad)', warning:'var(--warn)', notice:'var(--signal)', unknown:'var(--ink-3)' };
    const total = data.reduce((s, d) => s + d.count, 0) || 1;

    container.innerHTML = data.map(({ severity, count }) => {
      const pct = Math.round((count / total) * 100);
      const col = colors[severity] || 'var(--signal)';
      return `
        <div style="margin-bottom:10px">
          <div style="display:flex;justify-content:space-between;margin-bottom:3px">
            <span style="font-size:.75rem;text-transform:capitalize">${esc(severity)}</span>
            <span style="font-size:.75rem;font-family:monospace;color:${col}">${fmtNum(count)}</span>
          </div>
          <div class="progress-bar" style="height:6px">
            <div class="progress-fill" style="width:${pct}%;background:${col}"></div>
          </div>
        </div>`;
    }).join('');
  },

  /**
   * IP risk score gauge (simple colored bar)
   */
  ipRiskGauge(value) {
    const score = Number(value) || 0;
    const col  = score >= 75 ? 'var(--bad)' : score >= 50 ? 'var(--warn)' : score >= 25 ? 'var(--signal)' : 'var(--ok)';
    const label = score >= 75 ? 'Critical' : score >= 50 ? 'High' : score >= 25 ? 'Medium' : 'Low';
    return `
      <div style="margin-bottom:8px;display:flex;justify-content:space-between">
        <span style="font-size:.78rem;color:var(--txt2)">Risk Score</span>
        <span style="font-size:.78rem;font-weight:700;color:${col}">${score}/100 — ${label}</span>
      </div>
      <div class="progress-bar" style="height:10px">
        <div class="progress-fill" style="width:${score}%;background:${col}"></div>
      </div>`;
  }
};
