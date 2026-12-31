/* Service status (3.20.0): the card on the Map page that shows whether cloud, identity and security-vendor services
   report an incident. Data is the collector's "status" document (live_status), one "meta" row and one "service" row per
   vendor, refreshed every 15 minutes. State is always written in words, never by colour alone. */
(() => {
  const { h } = TI;
  const SRC = 'live_status';
  const LABEL = { outage: 'Outage', degraded: 'Degraded', notice: 'Notice', maintenance: 'Maintenance', unknown: 'Unknown', quiet: 'Quiet', operational: 'Operational' };
  const RANK = { outage: 5, degraded: 4, notice: 3, maintenance: 2, unknown: 1, quiet: 0, operational: 0 };
  const ago = (iso) => { const t = Date.parse(iso || ''); if (!isFinite(t)) return ''; const m = Math.max(0, Math.round((Date.now() - t) / 60000)); return m < 60 ? m + ' min' : m < 2880 ? Math.round(m / 60) + ' h' : Math.round(m / 1440) + ' d'; };
  const stateText = (r) => (LABEL[r.state] || r.state) + (r.state === 'unknown' && r.last_state ? ' (last: ' + (LABEL[r.last_state] || r.last_state).toLowerCase() + ')' : '');
  const detail = (r) => {
    if (r.state === 'unknown') return (r.error ? 'Feed did not answer: ' + r.error : 'Feed did not answer') + (r.ok_at ? '; last answered ' + ago(r.ok_at) + ' ago' : '');
    const n = TI.list(r.notices).map((x) => TI.obj(x)).filter((x) => x && x.title);
    const aff = TI.list(r.affected);
    const parts = [];
    if (n.length) parts.push(n.map((x) => x.title).join(' | '));
    else if (r.summary) parts.push(r.summary);
    if (aff.length && !n.length) parts.push('Affected: ' + aff.join(', '));
    if (r.extra) parts.push('(' + r.extra + ')');
    return parts.join(' ');
  };
  function draw(sec) {
    const to = sec.querySelector('#tbl-status');
    if (!to || !TI.tableState(to, [SRC])) return;
    const all = TI.rows(SRC) || [];
    const m = all.find((r) => r.kind === 'meta') || {};
    const rows = all.filter((r) => r.kind === 'service').map((r) => ({ ...r, state_text: stateText(r), detail: detail(r), rank: RANK[r.state] || 0,
      first: (TI.list(r.notices).map((x) => TI.obj(x)).filter((x) => x && x.url)[0] || {}).url || r.url, checked: ago(r.checked_at) }));
    const asof = sec.querySelector('#status-asof');
    if (asof) {
      const bad = rows.filter((r) => r.state === 'outage' || r.state === 'degraded').length;
      asof.textContent = (m.generated ? 'Collected ' + String(m.generated).slice(0, 16).replace('T', ' ') + ' UTC. ' : '') + `${TI.f.int(rows.length - rows.filter((r) => r.state === 'unknown').length)} of ${TI.f.int(rows.length)} feeds answered; ${TI.f.int(bad)} reporting an outage or degraded service.` + (m.stale === 'true' || m.stale === true ? ' This copy is stale.' : '');
    }
    const cnt = sec.querySelector('#status-count');
    if (cnt) cnt.textContent = `${TI.f.int(rows.length)} services`;
    TI.table(to, rows, [
      { field: 'name', label: 'Service', link: 'url', cls: 'ti-nowrap' },
      { field: 'group', label: 'Group', hideSm: true },
      { field: 'rank', label: 'State', num: true, get: (r) => r.state_text, cls: 'ti-nowrap' },
      { field: 'active', label: 'Open', num: true, fmt: 'int', hideSm: true },
      { field: 'detail', label: 'Now', cls: 'ti-wrap' },
      { field: 'checked', label: 'Checked', get: (r) => (r.checked ? r.checked + ' ago' : ''), hideSm: true, cls: 'ti-nowrap' },
    ], { sort: 'rank', dir: 'desc', empty: 'No service status collected yet.' });
  }
  TI.svcStatus = { draw };
})();
