/* Data age on every panel. Each card that shows data gets a small mark in its heading saying how old that data is.
   For a live source that is when the collector last stored it, read from the collector's own job record in the health
   answer (live_health: each job's last ok run), so a stopped collector reads as old data even though this page just asked
   and got an answer. When the health answer is missing, the time this page last fetched the source stands in, and the
   mark says "Fetched". For a file it is when the site build wrote it. When a refresh fails, the runtime
   keeps the last good copy on the page (dash.js, `kept`), and the mark says so with the time of that copy and why the
   refresh failed, so a dead source reads as old data and never as current.
   A card's sources are the dataset names in its data-source attributes (and its marked cells'), followed through the
   calculations to the files and queries underneath. A card inside another card counts only its own. A panel that mixes
   sources shows its oldest. Nothing here fetches anything. */
(() => {
  const { h } = TI;
  const MIN = 60e3, HOUR = 36e5;
  // The collector stores a new copy every 15 minutes; a copy this page fetched more than an hour ago is late.
  const LATE_MS = HOUR;
  const BAD = ['error', 'connect', 'declined', 'missing'];

  const span = (ms) => {
    const m = Math.max(0, Math.round(ms / MIN));
    if (m < 1) return 'under a minute';
    if (m < 60) return m + ' min';
    if (m < 48 * 60) return Math.round(m / 60) + ' h';
    return Math.round(m / 1440) + ' days';
  };
  const clock = (ms) => new Date(ms).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

  // One dataset's time and condition. A file carries the time the site build wrote it; a query, the time this page
  // last got a good answer from it.
  // The collector job (or jobs: the freshest counts) that stores each live dataset (neon/parts/50-http.mjs, JOBS).
  const JOBS = { live_ransomware: ['snap'], live_epss: ['snap'], live_threatfox: ['snap'], live_cyberattacks: ['snap'], live_lanes: ['snap'], live_ofac: ['snap'],
    live_threatmap: ['infra'], live_gdelt: ['gdelt'], live_outages: ['ioda'], live_fires: ['fires'], live_maritime: ['maritime'], live_leaksites: ['leaksites'],
    live_lists: ['lists'], live_blogs: ['sources', 'blogs'], live_news: ['sources', 'news'], live_sources: ['sources'], live_psirt: ['psirt'], live_triage: ['triage'],
    live_unit42: ['unit42'], live_genioc: ['genioc'], live_lanesreg: ['lanesreg'], live_ransompay: ['ransompay'], live_sec8k: ['sec8k'], live_graph: ['entities'],
    live_alerts: ['watch'], live_scorecard: ['score'], live_cyphys: ['cyphys'], live_sigma: ['sigma'], live_foresight: ['foresight'], live_osswatch: ['osswatch'],
    live_links: ['links'], live_radar: ['radar'], live_gfw: ['gfw'], live_health: ['health'] };
  // What the collector's health answer says about a dataset's jobs: when one last finished ok, and how long a gap is normal
  // for it (three of its usual intervals, from its runs in 24 hours, and never under an hour).
  function collectorOf(id) {
    const names = JOBS[id];
    if (!names || id === 'live_health' || !TI.ready('live_health')) return null;
    const jobs = (TI.rows('live_health') || []).filter((r) => r.kind === 'job' && names.includes(r.job));
    let at = null, gap = null;
    for (const j of jobs) {
      const t = Date.parse(j.last_ok || '') || (j.ok === 'Up' ? Date.parse(j.last_run || '') : NaN);
      if (isFinite(t) && (at == null || t > at)) { at = t; gap = j.runs_24h ? Math.max(HOUR, (3 * 1440 * MIN) / j.runs_24h) : 26 * HOUR; }
    }
    return at == null ? { none: true, jobs: names.join(', ') } : { at, gap, jobs: names.join(', ') };
  }
  let cat = null;
  const catalog = () => cat || (cat = new Map(dash.datasets().map((x) => [x.id, x])));
  function one(id) {
    const d = dash.data(id), c = catalog().get(id);
    if (d.status === 'loading') return { id, loading: true };
    if (BAD.includes(d.status)) return { id, failed: true, message: d.message };
    const live = !!c && /^\/api\//.test(c.url);
    const col = live ? collectorOf(id) : null;
    const fetched = live ? d.fetchedAt : Date.parse((d.updated || {}).at || '') || null;
    // The data on the page is no newer than the page's fetch nor than the collector's last good store.
    const at = col && col.at ? Math.min(fetched || col.at, col.at) : fetched;
    return { id, live, at, fetched, collector: !!(col && col.at), jobs: col && col.jobs, gap: col && col.gap, noGoodRun: !!(col && col.none), kept: !!d.kept, failedAt: d.failedAt, error: d.lastError, stale: !!d.stale };
  }

  function idsOf(card) {
    const out = new Set();
    const add = (el) => { for (const t of (el.getAttribute('data-source') || '').split(/\s+/)) if (t) for (const i of dash.inputs(t)) out.add(i); };
    if (card.hasAttribute('data-source')) add(card);
    for (const el of card.querySelectorAll('[data-source]')) if (el.closest('.ti-card') === card) add(el);
    return [...out];
  }

  // The summary of a card: text, state (ok, late, kept, none) and a tooltip listing each source.
  function summarize(ids, now) {
    const parts = ids.map(one);
    const known = parts.filter((p) => !p.loading && !p.failed && p.at);
    if (!known.length) return null;
    const kept = known.filter((p) => p.kept);
    const oldest = known.reduce((a, b) => (b.at < a.at ? b : a));
    const tip = parts.map((p) => {
      if (p.loading) return p.id + ': loading';
      if (p.failed) return p.id + ': failed to load';
      const base = p.id + ': ' + (p.collector ? `collector job ${p.jobs} last stored it ${clock(p.at)}, this page fetched it ${clock(p.fetched)}` : p.live ? 'fetched ' + clock(p.at) + (p.noGoodRun ? `; no good run of ${p.jobs} in 30 days` : '; collector time unknown') : 'built ' + clock(p.at))
        + ' (' + span(now - p.at) + ' ago)';
      return p.kept ? base + '; refresh at ' + clock(p.failedAt) + ' failed: ' + p.error : base;
    }).join('\n');
    if (kept.length) {
      const k = kept.reduce((a, b) => (b.at < a.at ? b : a));
      return { state: 'kept', text: `Last good copy, ${span(now - k.at)} old`, tip: 'The latest refresh failed, so this is the last good copy.\n' + tip };
    }
    const late = known.filter((p) => (p.collector ? now - p.at > p.gap : p.live && now - p.at > LATE_MS) || p.stale);
    const verb = oldest.collector ? 'Collector stored' : oldest.live ? 'Fetched' : 'Built';
    if (late.length) return { state: 'late', text: `${verb} ${span(now - oldest.at)} ago, late`, tip };
    return { state: 'ok', text: `${verb} ${span(now - oldest.at)} ago`, tip };
  }

  function place(card) {
    let el = card.querySelector(':scope > .ti-age, :scope > .ti-h3 > .ti-age');
    if (el) return el;
    el = h('span', { class: 'ti-age', role: 'status' });
    const head = card.querySelector(':scope > .ti-h3');
    if (head) head.append(el); else card.prepend(el);
    return el;
  }

  function sweep() {
    cat = null;
    const now = Date.now();
    coverage();
    for (const card of TI.root.querySelectorAll('.ti-card')) {
      const ids = idsOf(card);
      const old = card.querySelector(':scope > .ti-age, :scope > .ti-h3 > .ti-age');
      const s = ids.length ? summarize(ids, now) : null;
      if (!s) { if (old) old.remove(); continue; }
      const el = old || place(card);
      if (el.textContent !== s.text) el.textContent = s.text;
      if (el.getAttribute('data-state') !== s.state) el.setAttribute('data-state', s.state);
      if (el.title !== s.tip) el.title = s.tip;
    }
  }
  // Footer coverage line, from the collector's health answer: how many source feeds answered at its last check and how many
  // of its jobs are on schedule.
  function coverage() {
    const el = document.getElementById('ti-coverage');
    if (!el) return;
    if (!TI.ready('live_health')) { el.textContent = TI.failed('live_health') ? 'Collector status is unavailable: the health answer did not load.' : ''; return; }
    const now = Date.now();
    const rows = TI.rows('live_health') || [];
    const feeds = rows.filter((r) => r.kind === 'feed');
    const jobs = rows.filter((r) => r.kind === 'job');
    const up = feeds.filter((r) => r.ok === 'Up').length, down = feeds.filter((r) => r.ok === 'Down').length, gap = feeds.filter((r) => r.ok === 'Known gap').length;
    const failed = jobs.filter((r) => r.ok === 'Down').length;
    const late = jobs.filter((r) => {
      const t = Date.parse(r.last_ok || '') || (r.ok === 'Up' ? Date.parse(r.last_run || '') : NaN);
      return isFinite(t) && r.ok === 'Up' && now - t > (r.runs_24h ? Math.max(HOUR, (3 * 1440 * MIN) / r.runs_24h) : 26 * HOUR);
    }).length;
    const meta = rows.find((r) => r.kind === 'meta');
    const checked = meta && Date.parse(meta.checked_at || '');
    const st = dash.data('live_health');
    let t = `Collector: ${up} of ${feeds.length} source feeds answering at its last check` + (down || gap ? ` (${[down ? down + ' down' : '', gap ? gap + ' known gap' + (gap > 1 ? 's' : '') : ''].filter(Boolean).join(', ')})` : '')
      + `; ${jobs.length - failed - late} of ${jobs.length} jobs on schedule` + (failed || late ? ` (${[late ? late + ' late' : '', failed ? failed + ' failed at their last run' : ''].filter(Boolean).join(', ')})` : '') + '.';
    if (checked) t += ` Checked ${span(now - checked)} ago` + (now - checked > 90 * MIN ? ', and the collector checks every 30 minutes: it may have stopped' : '') + '.';
    if (st.kept) t += ' This is the last good copy of the health answer.';
    el.textContent = t;
  }
  TI.freshness = { sweep, summarize, span, coverage };

  let queued = false;
  const later = () => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; sweep(); }); };
  dash.onData(later);
  // A page mounts its cards when first opened, and a card that redraws itself loses its mark.
  const show = TI.show;
  TI.show = (...a) => { const r = show(...a); later(); return r; };
  for (const t of TI.root.querySelectorAll('.ti-tab')) t.addEventListener('click', () => setTimeout(later, 0));
  setInterval(later, 30000);
})();
