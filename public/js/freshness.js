/* Data age on every panel. Each card that shows data gets a small mark in its heading saying how old that data is:
   when this page last fetched a live source, or when the site build wrote a file. When a refresh fails, the runtime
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
  let cat = null;
  const catalog = () => cat || (cat = new Map(dash.datasets().map((x) => [x.id, x])));
  function one(id) {
    const d = dash.data(id), c = catalog().get(id);
    if (d.status === 'loading') return { id, loading: true };
    if (BAD.includes(d.status)) return { id, failed: true, message: d.message };
    const live = !!c && /^\/api\//.test(c.url);
    const at = live ? d.fetchedAt : Date.parse((d.updated || {}).at || '') || null;
    return { id, live, at, kept: !!d.kept, failedAt: d.failedAt, error: d.lastError, stale: !!d.stale };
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
      const base = p.id + ': ' + (p.live ? 'fetched ' : 'built ') + clock(p.at) + ' (' + span(now - p.at) + ' ago)';
      return p.kept ? base + '; refresh at ' + clock(p.failedAt) + ' failed: ' + p.error : base;
    }).join('\n');
    if (kept.length) {
      const k = kept.reduce((a, b) => (b.at < a.at ? b : a));
      return { state: 'kept', text: `Last good copy, ${span(now - k.at)} old`, tip: 'The latest refresh failed, so this is the last good copy.\n' + tip };
    }
    const late = known.filter((p) => (p.live && now - p.at > LATE_MS) || p.stale);
    const verb = oldest.live ? 'Fetched' : 'Built';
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
  TI.freshness = { sweep, summarize, span };

  let queued = false;
  const later = () => { if (queued) return; queued = true; requestAnimationFrame(() => { queued = false; sweep(); }); };
  dash.onData(later);
  // A page mounts its cards when first opened, and a card that redraws itself loses its mark.
  const show = TI.show;
  TI.show = (...a) => { const r = show(...a); later(); return r; };
  for (const t of TI.root.querySelectorAll('.ti-tab')) t.addEventListener('click', () => setTimeout(later, 0));
  setInterval(later, 30000);
})();
