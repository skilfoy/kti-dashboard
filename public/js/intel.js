/* Collector documents on the page (threat-feeds /api/context and /api/enrich, live.js loaders): NASA FIRMS thermal
   anomalies, maritime source status, the Lanes outlet registry, SEC Form 8-K cybersecurity disclosures, the
   ThreatCluster leak-site cross-check, Ransomwhere payments, Unit 42 and Gen Threat Labs notes, the corroboration
   lists, link health, CTI blog candidates, the feed volume baseline, gated sources, the credibility method and
   on-demand enrichment. Each document arrives as one "meta" row with its own source, terms and method, then its rows;
   list and record cells are JSON text (TI.list, TI.obj). Nothing here states more than the document holds. */
(() => {
  const { h, v } = TI;
  const I = (TI.intel = {});
  const a = (href, text, title) => (href ? h('a', { href, target: '_blank', rel: 'noopener noreferrer', text, title: title || null }) : h('span', { text }));
  const kindRows = (id, kind) => (TI.ready(id) ? (TI.rows(id) || []).filter((r) => r.kind === kind) : []);
  const dataRows = (id) => (TI.ready(id) ? (TI.rows(id) || []).filter((r) => r.kind !== 'meta') : []);
  const metaOf = (id) => (TI.ready(id) ? (TI.rows(id) || []).find((r) => r.kind === 'meta') || null : null);
  const cname = (cc) => (window.TI_ISONAME && window.TI_ISONAME[cc]) || cc || '';
  const int = (x) => TI.f.int(x);
  const tnames = () => (TI.ready('theaters') ? TI.index(TI.rows('theaters'), 'theater_id') : new Map());
  const tname = (id) => { const t = tnames().get(id); return t ? t.short || t.name : id; };
  // How fresh a collector document is, in words: its collection time and whether the service marked it stale.
  const fresh = (m) => {
    if (!m) return '';
    const at = String(m.generated || '').slice(0, 16).replace('T', ' ');
    const age = m.age_min == null ? '' : m.age_min < 90 ? `${m.age_min} min ago` : m.age_min < 2880 ? `${Math.round(m.age_min / 60)} h ago` : `${Math.round(m.age_min / 1440)} days ago`;
    return (at ? `collected ${at}Z` : '') + (age ? ` (${age})` : '') + (m.stale ? ', past its refresh window' : '');
  };
  const setCount = (sec, id, text) => { const el = sec.querySelector('#' + id); if (el) el.textContent = text || ''; };
  // A card note filled from the document itself (its method or caveat), replaced on every draw.
  const note = (sec, id, ...kids) => { const el = sec.querySelector('#' + id); if (!el) return; TI.clear(el); el.append(...kids.flat().filter((k) => k != null && k !== '')); };
  const stateLine = (ids) => (TI.failed(...ids) ? 'Feed unavailable.' : null);
  // Shared by the Radar and Global Fishing Watch cards (3.15.0).
  const yes = (x) => x === true || String(x) === 'true';
  const configuredDoc = (id) => { const m = metaOf(id); return !!m && !(m.configured === false || String(m.configured) === 'false'); };
  const ts = (iso) => (iso ? String(iso).slice(0, 16).replace('T', ' ') + 'Z' : '');
  const agoOf = (iso) => { const t = Date.parse(iso || ''); if (!isFinite(t)) return ''; const m = Math.round((Date.now() - t) / 60000); return m < 60 ? m + ' min' : m < 2880 ? Math.round(m / 60) + ' h' : Math.round(m / 1440) + ' d'; };
  const nowState = (r) => (yes(r.ongoing) ? 'Ongoing' : r.end_at ? 'Ended ' + agoOf(r.end_at) + ' ago' : '');
  const human = (x) => (x ? String(x).replace(/_/g, ' ').toLowerCase().replace(/^./, (c) => c.toUpperCase()) : '');
  const pc = (x) => (x == null || x === '' || isNaN(+x) ? null : +x / 100);
  const signed = (x) => TI.f.signedPct(pc(x));
  const GFW_CREDIT = () => { const l = a('https://globalfishingwatch.org', 'Powered by Global Fishing Watch.'); l.classList.add('ti-wrap'); return l; };

  // ---------------------------------------------------------------- theater detail rows (context.js calls these)
  I.theaterRows = (row, t) => {
    const w = { kind: 'aoi', id: t.theater_id };
    // NASA FIRMS thermal anomalies in the theater's area of interest.
    if (TI.failed('live_fires')) row('Thermal anomalies', 'NASA FIRMS feed unavailable.');
    else if (!TI.ready('live_fires')) row('Thermal anomalies', h('span', { class: 'dash-skeleton', text: 'Loading' }));
    else {
      const ao = kindRows('live_fires', 'aoi').find((x) => x.id === t.theater_id);
      if (ao && ao.ok === false) row('Thermal anomalies', `FIRMS did not answer for this area at the last run: ${ao.error || 'no reason given'}.`);
      else if (ao) {
        const byCc = Object.entries(TI.obj(ao.by_cc)).sort((x, y) => y[1] - x[1]).map(([cc, n]) => `${cname(cc)} ${int(n)}`).join(', ');
        const base = ao.median_daily != null
          ? h('span', {}, `; yesterday ${int(ao.yesterday)} against a ${int(ao.baseline_days)}-day median of ${int(ao.median_daily)} (ratio `, v('strong', 'live_fires', 'ratio', w, ao.ratio == null ? '—' : TI.f.dec2(ao.ratio)), ')')
          : `; daily baseline building (${int(ao.baseline_days)} days held)`;
        const novel = ao.novelty_judged ? h('span', {}, '; ', v('strong', 'live_fires', 'novel_cells', w, int(ao.novel_cells)), ' novel cells (no detection in the 30 days before)')
          : '; novel cells are judged once the collector holds 7 days of cells';
        row('Thermal anomalies', h('span', {}, v('strong', 'live_fires', 'detections', w, int(ao.detections)), ` VIIRS detections in 24 hours (${int(ao.high)} high confidence, ${int(ao.frp)} MW radiative power) in ${int(ao.cells)} 0.1-degree cells`,
          byCc ? ` (${byCc})` : '', base, novel, '. '), a('https://firms.modaps.eosdis.nasa.gov/map/', 'NASA FIRMS map'),
        h('span', { class: 'ti-ctx-note', text: ' A detection is a fire or hot spot of any cause; only corroboration ties one to a strike.' }));
      }
    }
    // Maritime security sources, for a theater with a shipping chokepoint or maritime records.
    const mt = kindRows('live_maritime', 'theater').find((x) => x.theater_id === t.theater_id);
    const seaTheater = mt || (TI.ready('chokepoints') && TI.rows('chokepoints').some((c) => c.theater_id === t.theater_id));
    if (seaTheater) {
      if (TI.failed('live_maritime')) row('Maritime security', 'Maritime feed unavailable.');
      else if (!TI.ready('live_maritime')) row('Maritime security', h('span', { class: 'dash-skeleton', text: 'Loading' }));
      else {
        const src = kindRows('live_maritime', 'source').filter((s) => s.id !== 'PRESS');
        const okSrc = src.filter((s) => s.ok);
        const counts = mt && okSrc.length ? `${int(mt.advisories)} advisories in force, ${int(mt.incidents_30d)} ASAM incidents in 30 days, ${int(mt.warnings)} navigational warnings (${int(mt.warn_hostile)} hostile, ${int(mt.warn_mines)} mines, ${int(mt.warn_gnss)} GNSS, ${int(mt.warn_military)} military). ` : '';
        const press = mt && +mt.press_14d ? `${int(mt.press_7d)} maritime press incidents in 7 days (${int(mt.press_14d)} in 14; reports of one incident are counted once). ` : '';
        const down = src.filter((s) => !s.ok).map((s) => `${s.id} ${s.stale ? 'stale' : 'unavailable'}`).join(', ');
        row('Maritime security', h('span', {}, counts, press, okSrc.length ? '' : 'No official maritime source is current: ', down ? down + '. ' : ''),
          h('span', { class: 'ti-ctx-note', text: 'The Theaters page lists what each source answered.' }));
      }
    }
    // Global Fishing Watch vessel activity at the theater's chokepoints and in its sea (37t-gfw.mjs).
    if (TI.ready('live_gfw') && configuredDoc('live_gfw')) {
      const areas = kindRows('live_gfw', 'area').filter((x) => x.theater_id === t.theater_id && x.through);
      if (areas.length) {
        const parts = areas.map((x) => `${x.name}: ${int(x.vessels_7d)} vessels a day over the 7 days to ${String(x.through).slice(0, 10)} (vessel-hours ${signed(x.change)} against the 28 days before`
          + (x.cargo_change != null && x.cargo_change !== '' ? `, cargo ${signed(x.cargo_change)}` : '') + (x.fishing_change != null && x.fishing_change !== '' ? `, fishing ${signed(x.fishing_change)}` : '') + ')'
          + (x.gaps_14d != null && x.gaps_14d !== '' ? `, ${int(x.gaps_14d)} AIS gaps classed as likely intentional in 14 days` : '')
          + (x.dark_share != null && x.dark_share !== '' ? `, ${TI.f.pct(pc(x.dark_share))} of SAR detections matched to no AIS broadcast` : ''));
        row('Vessel activity', h('span', {}, parts.join('; ') + '. '), GFW_CREDIT(),
          h('span', { class: 'ti-ctx-note', text: ' AIS is broadcast by the ship and can be switched off; the Theaters page sets presence beside dark detections and gaps.' }));
      }
    }
    // Lanes outlet registry: which presses Lanes reads for this theater's pairs, and whose wording each lane uses.
    if (TI.ready('live_lanesreg', 'live_lanes') && TI.ctx && TI.ctx.lanesFor) {
      const pairs = TI.ctx.lanesFor(t.theater_id).map((r) => r.conflict);
      if (pairs.length) {
        const outlets = kindRows('live_lanesreg', 'outlet').filter((o) => pairs.some((c) => String(o.lanes || '').includes(c + ':')));
        const naming = kindRows('live_lanesreg', 'naming').filter((n) => pairs.includes(n.conflict) && (n.uses_a || n.uses_b));
        const top = [...new Set(naming.map((n) => n.conflict + '|' + n.refers_to))].slice(0, 2).map((k) => {
          const [c, ref] = k.split('|');
          const ls = naming.filter((n) => n.conflict === c && n.refers_to === ref);
          return `"${ref}": ` + ls.map((n) => `${n.lane_label} ${int(n.uses_a)} "${String(n.side_a).split(' / ')[0]}" to ${int(n.uses_b)} "${String(n.side_b).split(' / ')[0]}"`).join('; ');
        });
        if (outlets.length) row('Press lanes', h('span', {}, `Lanes reads ${int(outlets.length)} outlets for this theater's pairs.`, top.length ? ' Naming over 14 days, ' + top.join('. ') + '.' : ' No naming counts in the last 14 days.'),
          h('span', { class: 'ti-ctx-note', text: ' (Lanes outlet registry and naming choices, CC BY 4.0)' }));
      }
    }
  };

  // ---------------------------------------------------------------- map page: Cloudflare Radar (37s-radar.mjs)
  I.radarCard = (sec) => {
    const te = sec.querySelector('#tbl-radar-events');
    if (!te || !TI.tableState(te, ['live_radar'])) return;
    const m = metaOf('live_radar'), on = configuredDoc('live_radar');
    setCount(sec, 'radar-asof', fresh(m));
    const down = kindRows('live_radar', 'source').filter((x) => !yes(x.ok)).map((x) => x.id);
    note(sec, 'radar-note', on ? ['Seen from Cloudflare\'s network over 7 days: disruptions Radar\'s Outage Center annotated with a cause, traffic anomalies its detection flagged for a location or a network (verified ones were reviewed by Cloudflare, unverified ones were not), BGP origin hijacks Radar scores 8 or higher for confidence, and the week\'s largest route leaks by prefixes leaked. Radar\'s confidence is in the routing evidence; a hijack event says nothing of intent, and many are misconfigurations. ',
      down.length ? `Not answered at the last run: ${down.join(', ')}. ` : ''] : 'Cloudflare Radar is not connected yet: the collector reads it once its API token is installed.');
    const where = (r) => (r.kind === 'anomaly' && r.signal === 'AS' ? `${r.name || 'AS' + r.asn}${r.cc ? ' (' + cname(r.cc) + ')' : ''}` : cname(r.cc) || r.name || '');
    TI.table(te, kindRows('live_radar', 'outage').concat(kindRows('live_radar', 'anomaly')), [
      { field: 'kind', label: 'Kind', get: (r) => (r.kind === 'outage' ? 'Outage' : 'Anomaly') },
      { field: 'cc', label: 'Where', get: where, link: 'link', cls: 'ti-wrap' },
      { field: 'cause', label: 'Cause or scope', get: (r) => (r.kind === 'outage' ? [human(r.cause), human(r.level)].filter(Boolean).join(', ') : (r.signal === 'AS' ? 'Network' : 'Location') + (r.status ? ', ' + String(r.status).toLowerCase() : '')), cls: 'ti-wrap' },
      { field: 'name', label: 'Description', get: (r) => (r.kind === 'outage' ? r.name || '' : ''), cls: 'ti-wrap', hideSm: true },
      { field: 'start_at', label: 'Started', get: (r) => ts(r.start_at), cls: 'ti-nowrap' },
      { field: 'ongoing', label: 'Now', get: nowState },
    ], { sort: 'start_at', dir: 'desc', limit: 120, empty: on ? 'No disruption or anomaly in 7 days.' : 'Awaiting the Cloudflare Radar token.' });
    const tb = sec.querySelector('#tbl-radar-bgp');
    if (tb) TI.table(tb, kindRows('live_radar', 'hijack').concat(kindRows('live_radar', 'leak')), [
      { field: 'kind', label: 'Event', get: (r) => (r.kind === 'hijack' ? 'Origin hijack' : 'Route leak') },
      { field: 'name', label: 'Network', get: (r) => `${r.name || ''}${r.asn ? ' (AS' + r.asn + ')' : ''}`, link: 'link', cls: 'ti-wrap' },
      { field: 'cc', label: 'Country', get: (r) => cname(r.cc) },
      { field: 'victims', label: 'Affected', get: (r) => (r.kind === 'hijack'
        ? [TI.list(r.victim_names).filter(Boolean).join(', ') || TI.list(r.victims).map((x) => 'AS' + x).join(', '), TI.list(r.victim_countries).length ? 'in ' + TI.list(r.victim_countries).map(cname).join(', ') : '', TI.list(r.prefixes).slice(0, 3).join(' ')].filter(Boolean).join('; ')
        : `${int(r.prefix_count)} prefixes, ${int(r.peers)} peers saw it`), cls: 'ti-wrap' },
      { field: 'score', label: 'Confidence', num: true, get: (r) => (r.kind === 'hijack' ? r.score : null), fmt: 'int', hideSm: true },
      { field: 'start_at', label: 'Started', get: (r) => ts(r.start_at), cls: 'ti-nowrap' },
      { field: 'ongoing', label: 'Now', get: nowState, hideSm: true },
    ], { sort: 'start_at', dir: 'desc', limit: 120, empty: on ? 'No high-confidence hijack or large leak in 7 days.' : 'Awaiting the Cloudflare Radar token.' });
    const tt = sec.querySelector('#tbl-radar-targets');
    if (tt) TI.table(tt, kindRows('live_radar', 'target'), [
      { field: 'layer', label: 'Layer', get: (r) => (r.layer === 'L7' ? 'Application (L7)' : 'Network (L3)') },
      { field: 'cc', label: 'Location', get: (r) => cname(r.cc) || r.name },
      { field: 'share', label: 'Share of attack traffic', num: true, get: (r) => pc(r.share), fmt: 'pct1' },
      { field: 'rank', label: 'Rank', num: true, fmt: 'int', hideSm: true },
    ], { empty: on ? 'Radar returned no target locations.' : 'Awaiting the Cloudflare Radar token.' });
  };

  // ---------------------------------------------------------------- map page: travel advisories (37v-advisories.mjs)
  I.advisoriesCard = (sec) => {
    const te = sec.querySelector('#tbl-advisories');
    if (!te || !TI.tableState(te, ['live_advisories'])) return;
    const m = metaOf('live_advisories') || {}, c = TI.obj(m.counts);
    setCount(sec, 'adv-asof', fresh(m));
    note(sec, 'adv-sum', v('strong', 'live_advisories', 'level4', { kind: 'meta' }, int(c.level4)), ` countries at level 4 (do not travel), ${int(c.level3)} at level 3 (reconsider travel), ${int(c.level2)} at level 2 and ${int(c.level1)} at level 1`,
      c.changed ? `; ${int(c.changed)} changed level since the collector first read the list.` : '.');
    note(sec, 'adv-note', m.note || '', ' A level can lag events, and it follows U.S. policy and risk to U.S. citizens, so read it beside the signals above.');
    const lvl = (r) => `Level ${r.level}: ${r.level_text || ''}`;
    TI.table(te, dataRows('live_advisories'), [
      { field: 'country', label: 'Country', get: (r) => r.country || cname(r.cc), link: 'link', cls: 'ti-wrap' },
      { field: 'level', label: 'Advisory', num: true, get: lvl, cls: 'ti-wrap' },
      { field: 'prev_level', label: 'Before', get: (r) => (r.prev_level ? `Level ${r.prev_level}` : ''), hideSm: true },
      { field: 'updated_at', label: 'Updated', get: (r) => ts(r.updated_at).slice(0, 10), cls: 'ti-nowrap' },
      { field: 'summary', label: 'Summary', cls: 'ti-wrap', hideSm: true },
    ], { sort: 'level', dir: 'desc', limit: 250, empty: 'The State Department list is not loaded yet.' });
  };

  // ---------------------------------------------------------------- theater page cards
  I.theaterCards = (sec) => {
    const tf = sec.querySelector('#tbl-fires');
    if (tf && TI.tableState(tf, ['live_fires'])) {
      const m = metaOf('live_fires');
      setCount(sec, 'fires-asof', fresh(m));
      note(sec, 'fires-note', m ? [m.method || '', ' ', m.credit || ''] : '');
      TI.table(tf, kindRows('live_fires', 'aoi'), [
        { field: 'name', label: 'Area of interest', get: (r) => r.name || tname(r.id), cls: 'ti-wrap' },
        { field: 'detections', label: 'Detections, 24h', num: true, fmt: 'int' },
        { field: 'high', label: 'High confidence', num: true, fmt: 'int', hideSm: true },
        { field: 'frp', label: 'FRP, MW', num: true, fmt: 'int', hideSm: true },
        { field: 'cells', label: 'Cells', num: true, fmt: 'int', hideSm: true },
        { field: 'novel_cells', label: 'Novel cells', num: true, get: (r) => (r.novelty_judged ? r.novel_cells : null), fmt: 'int' },
        { field: 'yesterday', label: 'Yesterday', num: true, fmt: 'int', hideSm: true },
        { field: 'median_daily', label: 'Daily median', num: true, fmt: 'int' },
        { field: 'ratio', label: 'Ratio', num: true, fmt: 'dec2' },
        { field: 'baseline_days', label: 'Baseline days', num: true, fmt: 'int', hideSm: true },
        { field: 'by_cc', label: 'By country', get: (r) => Object.entries(TI.obj(r.by_cc)).sort((x, y) => y[1] - x[1]).map(([cc, n]) => `${cc} ${n}`).join(', '), cls: 'ti-wrap', hideSm: true },
        { field: 'error', label: 'Note', get: (r) => (r.ok === false ? r.error || 'no answer' : ''), hideSm: true },
      ], { sort: 'detections', dir: 'desc', empty: 'FIRMS returned no areas.' });
    }
    const tm = sec.querySelector('#tbl-maritime');
    if (tm && TI.tableState(tm, ['live_maritime'])) {
      const m = metaOf('live_maritime');
      setCount(sec, 'maritime-asof', fresh(m));
      const src = kindRows('live_maritime', 'source');
      const off = src.filter((s) => s.id !== 'PRESS'), live = off.filter((s) => s.ok).length, pr = src.find((s) => s.id === 'PRESS');
      const prn = pr && pr.ok ? `The maritime press carried ${int(pr.n)} reports of security incidents in 14 days. ` : '';
      note(sec, 'maritime-note', (live ? `${live} of ${off.length} official maritime sources answered at the last run. ` : `None of the ${off.length} official maritime sources gives current data from the collector's network: each row says what it answered. Official warnings and incidents stay off the map until one does. `) + prn, m ? m.method || '' : '');
      TI.table(tm, src, [
        { field: 'id', label: 'Source', link: 'url' },
        { field: 'ok', label: 'State', get: (r) => (r.ok ? 'Current' : r.stale ? 'Stale' : 'Unavailable') },
        { field: 'status', label: 'HTTP', num: true, hideSm: true },
        { field: 'n', label: 'Records', num: true, fmt: 'int', hideSm: true },
        { field: 'newest', label: 'Newest record', fmt: 'date', hideSm: true },
        { field: 'error', label: 'What it answered', cls: 'ti-wrap' },
      ], { empty: 'The maritime document lists no sources.' });
    }
    const ta = sec.querySelector('#tbl-maritime-attacks');
    if (ta && TI.tableState(ta, ['live_maritime'])) {
      const atk = kindRows('live_maritime', 'press').filter((r) => r.attack);
      const ev = atk.reduce((n, r) => n + (+r.reports || 1), 0);
      note(sec, 'maritime-attacks-note', `${int(atk.length)} reported ship attacks in 14 days, from ${int(ev)} press and UKMTO reports. These are reports of attacks, not confirmed ones: one attack covered by several outlets counts once, and each row links its reports. UKMTO's own warnings name no place, so they are listed without a theater and are left out of the theater counts; they may repeat an attack listed beside them. The official sources above would confirm them.`);
      TI.table(ta, atk, [
        { field: 'date', label: 'Date', fmt: 'date' },
        { field: 'theater', label: 'Theater', get: (r) => (r.theater ? (tnames().get(r.theater) || {}).name || r.theater : 'Location not given'), hideSm: true },
        { field: 'title', label: 'Reported as', link: 'url', cls: 'ti-wrap' },
        { field: 'reports', label: 'Reports', num: true, fmt: 'int' },
        { field: 'publishers', label: 'Reported by', get: (r) => (Array.isArray(r.publishers) ? r.publishers.slice(0, 3).join(', ') + (r.publishers.length > 3 ? ` +${r.publishers.length - 3}` : '') : r.publisher || ''), cls: 'ti-wrap', hideSm: true },
      ], { sort: 'date', dir: 'desc', limit: 100, empty: 'No ship attack was reported in the maritime press or by UKMTO in the last 14 days.' });
    }
    // Global Fishing Watch vessel activity (37t-gfw.mjs).
    const tg = sec.querySelector('#tbl-gfw-areas');
    if (tg && TI.tableState(tg, ['live_gfw'])) {
      const m = metaOf('live_gfw'), on = configuredDoc('live_gfw');
      setCount(sec, 'gfw-asof', fresh(m));
      note(sec, 'gfw-note', on ? [m.method || '', ' ', m.lag ? m.lag + '. ' : '',
        'AIS is broadcast by the ship and can be switched off or spoofed, so a fall in AIS presence can mean fewer ships or fewer ships broadcasting; the SAR dark share and the gaps beside it help tell the two apart. Satellite radar passes over an area are days apart, which makes the dark share steadier than the 7-day count.']
        : 'Global Fishing Watch is not connected yet: the collector reads it once its API token is installed.');
      TI.table(tg, kindRows('live_gfw', 'area'), [
        { field: 'name', label: 'Area', cls: 'ti-wrap' },
        { field: 'theater_id', label: 'Theater', get: (r) => (r.theater_id ? tname(r.theater_id) : ''), hideSm: true },
        { field: 'through', label: 'Through', fmt: 'date', cls: 'ti-nowrap', hideSm: true },
        { field: 'vessels_7d', label: 'Vessels a day', num: true, fmt: 'int' },
        { field: 'change', label: 'Vessel-hours vs prior 28 days', num: true, get: (r) => pc(r.change), fmt: 'signedPct' },
        { field: 'cargo_change', label: 'Cargo and carriers', num: true, get: (r) => pc(r.cargo_change), fmt: 'signedPct' },
        { field: 'fishing_change', label: 'Fishing', num: true, get: (r) => pc(r.fishing_change), fmt: 'signedPct', hideSm: true },
        { field: 'dark_share', label: 'Dark share (SAR)', num: true, get: (r) => pc(r.dark_share), fmt: 'pct', hideSm: true },
        { field: 'dark_7d', label: 'Dark detections, 7 days', num: true, fmt: 'int', hideSm: true },
        { field: 'gaps_14d', label: 'AIS gaps, 14 days', num: true, fmt: 'int' },
        { field: 'loiter_14d', label: 'Loitering, 14 days', num: true, fmt: 'int', hideSm: true },
        { field: 'error', label: 'Note', cls: 'ti-wrap', hideSm: true },
      ], { empty: on ? 'Global Fishing Watch returned no areas.' : 'Awaiting the Global Fishing Watch token.' });
      const tgg = sec.querySelector('#tbl-gfw-gaps');
      if (tgg) TI.table(tgg, kindRows('live_gfw', 'gap'), [
        { field: 'vessel', label: 'Vessel', cls: 'ti-wrap' },
        { field: 'flag', label: 'Flag' },
        { field: 'vessel_type', label: 'Type', get: (r) => human(r.vessel_type), hideSm: true },
        { field: 'area_name', label: 'Area', cls: 'ti-wrap' },
        { field: 'start_at', label: 'AIS off', get: (r) => ts(r.start_at), cls: 'ti-nowrap' },
        { field: 'hours', label: 'Hours dark', num: true, fmt: 'dec1' },
        { field: 'distance_km', label: 'Km moved', num: true, fmt: 'int', hideSm: true },
        { field: 'lat', label: 'Position', get: (r) => (r.lat != null && r.lat !== '' ? `${(+r.lat).toFixed(2)}, ${(+r.lon).toFixed(2)}` : ''), hideSm: true },
      ], { sort: 'start_at', dir: 'desc', limit: 120, empty: on ? 'GFW reports no AIS gap classed as likely intentional in these areas in 14 days.' : 'Awaiting the Global Fishing Watch token.' });
      const tgl = sec.querySelector('#tbl-gfw-loiter');
      if (tgl) TI.table(tgl, kindRows('live_gfw', 'loiter'), [
        { field: 'vessel', label: 'Vessel', cls: 'ti-wrap' },
        { field: 'flag', label: 'Flag' },
        { field: 'vessel_type', label: 'Type', get: (r) => human(r.vessel_type), hideSm: true },
        { field: 'area_name', label: 'Area', cls: 'ti-wrap' },
        { field: 'start_at', label: 'Started', get: (r) => ts(r.start_at), cls: 'ti-nowrap' },
        { field: 'hours', label: 'Hours', num: true, fmt: 'dec1' },
        { field: 'lat', label: 'Position', get: (r) => (r.lat != null && r.lat !== '' ? `${(+r.lat).toFixed(2)}, ${(+r.lon).toFixed(2)}` : ''), hideSm: true },
      ], { sort: 'start_at', dir: 'desc', limit: 120, empty: on ? 'No loitering event in the last 14 days.' : 'Awaiting the Global Fishing Watch token.' });
    }
    const to = sec.querySelector('#tbl-lanes-outlets');
    if (to && TI.tableState(to, ['live_lanesreg'])) {
      const m = metaOf('live_lanesreg');
      setCount(sec, 'lanesreg-asof', fresh(m));
      note(sec, 'lanesreg-note', m ? [m.method || '', ' ', m.credit || ''] : '');
      TI.table(to, kindRows('live_lanesreg', 'outlet'), [
        { field: 'name', label: 'Outlet', link: 'homepage', cls: 'ti-wrap' },
        { field: 'country_name', label: 'Country' },
        { field: 'language', label: 'Language', hideSm: true },
        { field: 'funding', label: 'Funding' },
        { field: 'ownership', label: 'Ownership', cls: 'ti-wrap', hideSm: true },
        { field: 'lanes', label: 'Lanes', cls: 'ti-wrap' },
      ], { sort: 'country_name', dir: 'asc', limit: 150, empty: 'Lanes listed no outlets.' });
    }
    const tn = sec.querySelector('#tbl-lanes-naming');
    if (tn && TI.tableState(tn, ['live_lanesreg'])) {
      TI.table(tn, kindRows('live_lanesreg', 'naming'), [
        { field: 'conflict', label: 'Pair' },
        { field: 'refers_to', label: 'Refers to', cls: 'ti-wrap' },
        { field: 'lane_label', label: 'Lane' },
        { field: 'side_a', label: 'Side A wording', cls: 'ti-wrap', hideSm: true },
        { field: 'uses_a', label: 'Uses A', num: true, fmt: 'int' },
        { field: 'side_b', label: 'Side B wording', cls: 'ti-wrap', hideSm: true },
        { field: 'uses_b', label: 'Uses B', num: true, fmt: 'int' },
        { field: 'last', label: 'Latest day', fmt: 'date', hideSm: true },
      ], { sort: 'uses_a', dir: 'desc', limit: 150, empty: 'Lanes gave no naming counts.' });
    }
  };

  // ---------------------------------------------------------------- ransomware page
  const disclosure = (r) => (r.item_105 ? (r.amendment ? 'Item 1.05 amendment' : 'Item 1.05') : r.item_801 ? 'Item 8.01 candidate' : TI.list(r.items).join(', '));
  I.ransomwareCards = (sec) => {
    const ts = sec.querySelector('#tbl-sec8k');
    if (ts && TI.tableState(ts, ['live_sec8k'])) {
      const m = metaOf('live_sec8k') || {};
      const w = { kind: 'meta' };
      setCount(sec, 'sec8k-asof', fresh(m));
      note(sec, 'sec8k-sum', v('strong', 'live_sec8k', 'item_105_90d', w, int(m.item_105_90d)), ' material cybersecurity incident disclosures under Item 1.05 in 90 days (',
        v('strong', 'live_sec8k', 'item_105_30d', w, int(m.item_105_30d)), ' in 30), ', v('strong', 'live_sec8k', 'item_801_90d', w, int(m.item_801_90d)),
        ' Item 8.01 filings whose own text names an incident, to read before treating as disclosures, and ', v('strong', 'live_sec8k', 'financial_90d', w, int(m.financial_90d)), ' filers in financial services.');
      note(sec, 'sec8k-note', m.method || '', ' ', m.terms || '');
      const kind = sec.querySelector('#sec8k-kind');
      const k = kind ? kind.value : '';
      TI.table(ts, dataRows('live_sec8k'), [
        { field: 'filed', label: 'Filed', fmt: 'date', cls: 'ti-nowrap' },
        { field: 'company', label: 'Filer', link: 'doc_url', cls: 'ti-wrap' },
        { field: 'ticker', label: 'Ticker', hideSm: true },
        { field: 'item_105', label: 'Disclosure', get: disclosure },
        { field: 'sector', label: 'Sector', hideSm: true },
        { field: 'in_8k_text', label: 'Terms in the 8-K text', get: (r) => TI.list(r.in_8k_text).join(', '), hideSm: true },
        { field: 'score', label: 'Score', num: true, fmt: 'int', hideSm: true },
        { field: 'state', label: 'State', hideSm: true },
        { field: 'url', label: 'Filing index', link: 'url', get: (r) => (r.url ? 'EDGAR' : ''), hideSm: true },
      ], { sort: 'filed', dir: 'desc', empty: 'No filings in the window.', countEl: sec.querySelector('#sec8k-count'),
        filter: (r) => !k || (k === '105' ? r.item_105 : r.item_801) });
    }
    const tl = sec.querySelector('#tbl-leaksites');
    if (tl && TI.tableState(tl, ['live_leaksites'])) {
      const m = metaOf('live_leaksites') || {};
      const t = TI.obj(m.totals), win = TI.obj(m.window);
      setCount(sec, 'leak-asof', fresh(m));
      note(sec, 'leak-sum', `Of ransomware.live's ${int(t.rl_window)} newest claims (${String(win.from || '').slice(0, 10)} to ${String(win.to || '').slice(0, 10)}), `,
        v('strong', 'live_leaksites', null, null, int(t.both)), ` match a ThreatCluster row and ${int(t.both_first_party)} match a row ThreatCluster read off the leak site itself; `,
        `only the second count is independent corroboration. ThreatCluster holds ${int(t.tc_30d)} claims in 30 days, ${int(t.tc_first_party_30d)} first-party, ${int(t.tc_delisted_30d)} delisted.`);
      note(sec, 'leak-note', m.caveat || '', ' ', m.method || '', ' ', m.terms || '');
      TI.table(tl, dataRows('live_leaksites'), [
        { field: 'group', label: 'Group', link: 'tc_url' },
        { field: 'tc_30d', label: 'Claims, 30d', num: true, fmt: 'int' },
        { field: 'tc_first_party_30d', label: 'First-party, 30d', num: true, fmt: 'int', hideSm: true },
        { field: 'rl_window', label: 'ransomware.live, window', num: true, fmt: 'int' },
        { field: 'both', label: 'Matched', num: true, fmt: 'int', hideSm: true },
        { field: 'corroboration_first_party', label: 'First-party corroboration, %', num: true, fmt: 'int' },
        { field: 'corroboration', label: 'Any-row match, %', num: true, fmt: 'int', hideSm: true },
        { field: 'active', label: 'Site up', get: (r) => (r.active ? 'Yes' : 'No'), hideSm: true },
        { field: 'last_seen', label: 'Last seen', fmt: 'date', hideSm: true },
        { field: 'tc_delisted_30d', label: 'Delisted, 30d', num: true, fmt: 'int', hideSm: true },
      ], { sort: 'tc_30d', dir: 'desc', limit: 60, empty: 'The cross-check returned no groups.', countEl: sec.querySelector('#leak-count') });
    }
    const tbr = sec.querySelector('#tbl-breach-recent');
    if (tbr && TI.tableState(tbr, ['live_breaches'])) {
      const m = metaOf('live_breaches') || {}, c = TI.obj(m.counts);
      setCount(sec, 'breach-asof', fresh(m));
      note(sec, 'breach-sum', v('strong', 'live_breaches', 'added_90d', { kind: 'meta' }, int(c.added_90d)), ` breaches added in 90 days (${int(c.accounts_90d)} accounts; ${int(c.with_passwords_90d)} exposed passwords), ${int(c.added_30d)} of them in the last 30 days. The list holds ${int(c.breaches)} breaches and ${int(c.accounts)} accounts in all.`);
      note(sec, 'breach-note', m.note || '', ' Account counts are accounts, not people, and one person can appear in many breaches. ', a('https://haveibeenpwned.com', 'Have I Been Pwned'), ' credit required (CC BY 4.0).');
      const cols = (extra) => [
        { field: 'title', label: 'Breach', link: 'link', cls: 'ti-wrap' },
        { field: 'domain', label: 'Domain', hideSm: true },
        { field: 'accounts', label: 'Accounts', num: true, fmt: 'int' },
        { field: 'breach_date', label: 'Breached', fmt: 'date', hideSm: true },
        ...extra,
        { field: 'data_classes', label: 'Data exposed', get: (r) => TI.list(r.data_classes).join(', '), cls: 'ti-wrap', hideSm: true },
      ];
      TI.table(tbr, kindRows('live_breaches', 'recent'), cols([{ field: 'added_at', label: 'Added', get: (r) => ts(r.added_at).slice(0, 10), cls: 'ti-nowrap' }]), { sort: 'added_at', dir: 'desc', limit: 100, empty: 'No breach was added in 90 days.' });
      const tbl = sec.querySelector('#tbl-breach-largest');
      if (tbl) TI.table(tbl, kindRows('live_breaches', 'largest'), cols([]), { sort: 'accounts', dir: 'desc', limit: 25, empty: 'The list returned no breaches.' });
      const tbc = sec.querySelector('#tbl-breach-classes');
      if (tbc) TI.table(tbc, kindRows('live_breaches', 'class'), [
        { field: 'name', label: 'Data class' },
        { field: 'breaches', label: 'Breaches, 90 days', num: true, fmt: 'int' },
      ], { sort: 'breaches', dir: 'desc', limit: 12, empty: 'No data classes in the window.' });
    }
    const tp = sec.querySelector('#tbl-ransompay');
    if (tp && TI.tableState(tp, ['live_ransompay'])) {
      const m = metaOf('live_ransompay') || {};
      const t = TI.obj(m.totals);
      setCount(sec, 'pay-asof', fresh(m));
      note(sec, 'pay-sum', 'Historical: the newest transaction in the dataset is dated ', v('strong', 'live_ransompay', 'newest_tx', { kind: 'meta' }, String(m.newest_tx || '—')),
        `, so it measures past payments, not the current market. ${int(t.addresses)} addresses, ${int(t.transactions)} transactions, $${int(t.usd)} at transaction-time rates across ${int(m.families)} families.`);
      note(sec, 'pay-note', m.caveat || '', ' ', m.terms || '');
      TI.table(tp, dataRows('live_ransompay').filter((r) => r.transactions > 0), [
        { field: 'family', label: 'Family' },
        { field: 'usd', label: 'USD', num: true, fmt: 'int' },
        { field: 'transactions', label: 'Transactions', num: true, fmt: 'int' },
        { field: 'addresses', label: 'Addresses', num: true, fmt: 'int', hideSm: true },
        { field: 'first', label: 'First', fmt: 'date', hideSm: true },
        { field: 'last', label: 'Last', fmt: 'date' },
      ], { sort: 'usd', dir: 'desc', limit: 40, empty: 'Ransomwhere returned no families.' });
    }
  };

  // ---------------------------------------------------------------- actors page
  const iocText = (c) => { const o = TI.obj(c); return [['url', 'URLs'], ['domain', 'domains'], ['ip', 'IPs'], ['sha256', 'SHA-256'], ['sha1', 'SHA-1'], ['md5', 'MD5'], ['email', 'email']].filter(([k]) => o[k]).map(([k, l]) => `${o[k]} ${l}`).join(', ') || 'none counted'; };
  I.actorsCards = (sec) => {
    const tu = sec.querySelector('#tbl-unit42');
    if (tu && TI.tableState(tu, ['live_unit42'])) {
      const m = metaOf('live_unit42') || {};
      setCount(sec, 'u42-asof', fresh(m));
      note(sec, 'u42-note', `${int(m.posts_2026)} notes in 2026, newest ${m.newest || '—'}. `, m.method || '', ' ', m.terms || '');
      TI.table(tu, dataRows('live_unit42'), [
        { field: 'date', label: 'Date', fmt: 'date', cls: 'ti-nowrap' },
        { field: 'title', label: 'Note', link: 'url', cls: 'ti-wrap' },
        { field: 'counts', label: 'Indicators counted', get: (r) => iocText(r.counts), cls: 'ti-wrap', hideSm: true },
        { field: 'references', label: 'References', num: true, fmt: 'int', hideSm: true },
      ], { sort: 'date', dir: 'desc', limit: 60, empty: 'Unit 42 listed no notes.' });
    }
    const tg = sec.querySelector('#tbl-genioc');
    if (tg && TI.tableState(tg, ['live_genioc'])) {
      const m = metaOf('live_genioc') || {};
      setCount(sec, 'gen-asof', fresh(m));
      note(sec, 'gen-note', m.attribution || '', ' Last commit ', String(m.last_commit || '—').slice(0, 10), '. ', m.method || '');
      TI.table(tg, dataRows('live_genioc'), [
        { field: 'family', label: 'Family', link: 'url' },
        { field: 'sha256', label: 'SHA-256', num: true, fmt: 'int' },
        { field: 'network', label: 'Network', num: true, fmt: 'int' },
        { field: 'yara', label: 'YARA', num: true, fmt: 'int', hideSm: true },
        { field: 'files', label: 'Files', num: true, fmt: 'int', hideSm: true },
      ], { sort: 'sha256', dir: 'desc', empty: 'Gen Threat Labs listed no families.' });
    }
  };
  // ORKL report search for the selected group, run on request (live_enrich, type actor).
  I.actorEnrich = (el, g) => {
    const box = h('div', { class: 'ti-enrich-inline', 'data-source': 'live_enrich' });
    const btn = h('button', { type: 'button', class: 'ti-more', text: 'Search ORKL reports for ' + g.name });
    btn.addEventListener('click', () => I.enrich('actor', g.name));
    box.append(btn);
    const res = I.enrichResults('actor', g.name);
    if (res) box.append(res);
    el.append(box);
  };

  // ---------------------------------------------------------------- sources page
  I.sourcesCards = (sec) => {
    const tl = sec.querySelector('#tbl-lists');
    if (tl && TI.tableState(tl, ['live_lists'])) {
      const m = metaOf('live_lists') || {};
      setCount(sec, 'lists-asof', fresh(m));
      note(sec, 'lists-sum', v('strong', 'live_lists', 'listed_hosts', { kind: 'meta' }, int(m.listed_hosts)), ` of the ${int(m.hosts)} mapped IPv4 hosts appear on at least one list. `, m.method || '');
      TI.table(tl, dataRows('live_lists'), [
        { field: 'name', label: 'List', link: 'url', cls: 'ti-wrap' },
        { field: 'operator', label: 'Operator' },
        { field: 'role', label: 'Role' },
        { field: 'entries', label: 'Entries', num: true, fmt: 'int' },
        { field: 'matched', label: 'Mapped hosts named', num: true, fmt: 'int' },
        { field: 'only_list', label: 'Only this list', num: true, fmt: 'int', hideSm: true },
        { field: 'overlap_other_operators', label: 'Overlap with other operators', num: true, fmt: 'pct', hideSm: true },
        { field: 'ok', label: 'Last fetch', get: (r) => (r.ok ? 'OK' : r.error || 'failed') },
        { field: 'terms', label: 'Terms', get: (r) => (r.noncommercial ? 'Non-commercial only. ' : '') + (r.terms || ''), cls: 'ti-wrap', hideSm: true },
      ], { empty: 'No lists were checked.' });
    }
    const tk = sec.querySelector('#tbl-links');
    if (tk && TI.tableState(tk, ['live_links'])) {
      const m = metaOf('live_links') || {};
      const bs = TI.obj(m.by_status);
      setCount(sec, 'links-asof', fresh(m));
      note(sec, 'links-sum', `${int(m.checked)} of ${int(m.listed)} links checked in the last run: ${int(bs.ok)} answered, ${int(bs.blocked)} refuse automated requests (the link stays), ${int(bs.review)} to review. `, m.method || '');
      const rank = { review: 0, blocked: 1, ok: 2 };
      TI.table(tk, dataRows('live_links').slice().sort((x, y) => (rank[x.status] ?? 3) - (rank[y.status] ?? 3)), [
        { field: 'label', label: 'Link', link: 'url', cls: 'ti-wrap' },
        { field: 'kind', label: 'Listed in', hideSm: true },
        { field: 'status', label: 'Status', attr: { 'data-status': (r) => r.status } },
        { field: 'why', label: 'Reason', get: (r) => r.why || (r.code ? 'HTTP ' + r.code : '') },
        { field: 'ok_at', label: 'Last good', fmt: 'date', hideSm: true },
      ], { empty: 'No links were checked.' });
    }
    const tp = sec.querySelector('#tbl-psirt');
    if (tp && TI.tableState(tp, ['live_psirt'])) {
      const m = metaOf('live_psirt') || {};
      const feeds = TI.list(m.feeds);
      setCount(sec, 'psirt-asof', fresh(m));
      note(sec, 'psirt-sum', `${int(m.advisories)} advisories from ${int(feeds.filter((f) => f.ok).length)} of ${int(feeds.length)} feeds; ${int(m.kev_hits)} name a CVE in CISA KEV (${int(m.kev_entries)} entries read). `, m.kev_note ? m.kev_note + '. ' : '', m.method || '', ' ', m.terms || '');
      TI.table(tp, kindRows('live_psirt', 'advisory'), [
        { field: 'published', label: 'Published', fmt: 'date', cls: 'ti-nowrap' },
        { field: 'vendor', label: 'Publisher' },
        { field: 'title', label: 'Advisory', link: 'link', cls: 'ti-wrap' },
        { field: 'cves', label: 'CVEs', get: (r) => { const c = TI.list(r.cves); return c.slice(0, 4).join(', ') + (c.length > 4 ? ` +${c.length - 4}` : ''); }, hideSm: true },
        { field: 'kev', label: 'In KEV', get: (r) => (TI.list(r.kev).length ? TI.list(r.kev).join(', ') + (r.ransomware ? ' (ransomware use known)' : '') : ''), attr: { 'data-status': (r) => ((r.kev || []).length ? 'review' : '') } },
      ], { sort: 'published', dir: 'desc', limit: 150, empty: 'No advisories in 14 days.' });
      const tk = sec.querySelector('#tbl-kevrank');
      if (tk) {
        const wl = TI.obj(m.watchlist), ev = TI.obj(wl.eval), pc = (x) => (x == null ? 'n/a' : Math.round(x * 100) + '%');
        note(sec, 'kevrank-sum', wl.method || 'The watchlist has not been built yet.', ' ', ev.tracked
          ? `Scored so far: of ${int(ev.tracked)} CVEs first ranked a week or more ago, KEV has since listed ${int(ev.added)} (${pc(ev.base_rate)}); the top tenth by first score holds ${int(ev.top_decile_added)} of them (${pc(ev.recall_top_decile)} of the listed, ${pc(ev.top_decile_rate)} of the tenth). NDCG at ${ev.k}: ${ev.ndcg_at_k == null ? 'n/a' : ev.ndcg_at_k}.`
          : 'No CVE has been tracked for a week yet, so the ranking is unscored; the first figures appear from 22 November 2026.', wl.epss_note ? ' ' + wl.epss_note + '.' : '');
        TI.table(tk, kindRows('live_psirt', 'kevrank'), [
          { field: 'score', label: 'Score', num: true, get: (r) => d3.format('.2f')(r.score) },
          { field: 'cve', label: 'CVE', cls: 'ti-nowrap' },
          { field: 'title', label: 'Advisory', link: 'link', cls: 'ti-wrap' },
          { field: 'epss_percentile', label: 'EPSS pct.', num: true, get: (r) => (r.epss_percentile == null ? '' : Math.round(r.epss_percentile * 100)) },
          { field: 'edge', label: 'Edge', get: (r) => (r.edge ? 'yes' : ''), hideSm: true },
          { field: 'wording', label: 'Exploit wording', get: (r) => (r.wording ? 'yes' : ''), hideSm: true },
          { field: 'publishers', label: 'Publishers', num: true, fmt: 'int', hideSm: true },
        ], { sort: 'score', dir: 'desc', limit: 25, empty: 'No unlisted advisory CVEs in 14 days.' });
      }
      const tpf = sec.querySelector('#tbl-psirt-feeds');
      if (tpf) TI.table(tpf, feeds, [
        { field: 'vendor', label: 'Publisher', link: 'url' },
        { field: 'klass', label: 'Class' },
        { field: 'ok', label: 'Feed', get: (r) => (r.ok ? 'ok' : r.error || 'failed'), attr: { 'data-status': (r) => (r.ok ? 'ok' : 'review') } },
        { field: 'items', label: 'Entries', num: true, fmt: 'int' },
      ], { sort: 'vendor', empty: 'No feeds were read.' });
    }
    // Non-English entries (3.10.0): the languages of the last 24 hours and how many titles the translate job has put
    // into English, from the collector's translate:status.
    const translationLine = (m) => {
      const t = TI.obj(m.translation), langs = TI.list(t.langs_24h).filter((l) => l && l.lang && l.lang !== 'en');
      if (!langs.length) return '';
      const n = langs.reduce((a, l) => a + (+l.n || 0), 0), tr = langs.reduce((a, l) => a + (+l.translated || 0), 0);
      return `In the last 24 hours ${int(n)} entries arrived in ${langs.length} other languages (${langs.slice(0, 10).map((l) => `${l.lang} ${int(l.n)}`).join(', ')}); ${int(tr)} carry a machine translation of the title, checked before it is stored and used for search, entity matching and triage. `;
    };
    // Source network (3.0): every feed the collector reads, its state, and how a failing feed was healed.
    const tn = sec.querySelector('#tbl-network');
    if (tn && TI.tableState(tn, ['live_sources'])) {
      const m = metaOf('live_sources') || {}, cats = TI.obj(m.by_category), via = TI.obj(m.by_via);
      const th = TI.ready('theaters') ? TI.index(TI.rows('theaters'), 'theater_id') : new Map();
      setCount(sec, 'network-asof', fresh(m));
      note(sec, 'network-sum', `${int(m.feeds)} feeds (${Object.entries(cats).sort((x, y) => y[1] - x[1]).map(([k, v]) => `${int(v)} ${k}`).join(', ')}); ${int(m.feeds_ok)} answered at their last read, `,
        `${int(m.healed)} through a healed route (${Object.entries(via).filter(([k]) => k && k !== 'null' && k !== 'primary').map(([k, v]) => `${k} ${int(v)}`).join(', ') || 'none'}). `,
        `${int(m.items_24h)} entries in 24 hours and ${int(m.items_45d)} in 45 days, from ${int(m.publishers)} publishers, all searchable on the Search page. `, translationLine(m), m.method || '', ' ', m.terms || '');
      TI.table(tn, kindRows('live_sources', 'feed'), [
        { field: 'name', label: 'Feed', link: 'url', cls: 'ti-wrap' },
        { field: 'category', label: 'Category' },
        { field: 'region', label: 'Theater', get: (r) => { const t = th.get(r.region); return t ? `${t.short} (${r.region})` : r.region; }, hideSm: true },
        { field: 'tier', label: 'Tier', num: true, hideSm: true },
        { field: 'status', label: 'Last read', get: (r) => (r.ok ? (r.via && r.via !== 'primary' ? 'ok via ' + r.via : 'ok') : r.status), attr: { 'data-status': (r) => (r.ok ? (r.via && r.via !== 'primary' ? 'review' : 'ok') : 'fail') } },
        { field: 'items_7d', label: 'Entries, 7 days', num: true, fmt: 'int' },
        { field: 'newest', label: 'Newest', fmt: 'date', cls: 'ti-nowrap', hideSm: true },
      ], { sort: 'items_7d', dir: 'desc', limit: 1200, empty: 'No feeds were read.' });
    }
    const ta = sec.querySelector('#tbl-actors');
    if (ta && TI.tableState(ta, ['live_triage', 'attack_groups', 'judgments'])) {
      const groups = TI.rows('attack_groups'), judgments = TI.rows('judgments');
      const norm = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
      const gIdx = new Map();
      for (const g of groups) for (const nm of [g.name].concat(String(g.aliases || '').split(','))) if (norm(nm).length >= 3) gIdx.set(norm(nm), g);
      const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const rows = kindRows('live_triage', 'actor').map((a) => {
        const g = gIdx.get(norm(a.actor)) || gIdx.get(norm(String(a.actor).replace(/\b(group|gang|team)\b/gi, '')));
        const re = new RegExp('(^|[^a-z0-9])' + esc(String(a.actor).toLowerCase()) + '([^a-z0-9]|$)');
        const js = judgments.filter((j) => re.test([j.title, j.situation, j.assessment, j.attribution_judgment].join(' ').toLowerCase())).map((j) => j.judgment_id);
        return { ...a, attack_group: g ? `${g.name} (${g.group_id})` : '', nexus: g ? g.nexus || '' : '', judgments: js.join(', ') };
      });
      TI.table(ta, rows, [
        { field: 'actor', label: 'Name' },
        { field: 'stories', label: 'Stories', num: true, fmt: 'int' },
        { field: 'publishers', label: 'Publishers', num: true, fmt: 'int', hideSm: true },
        { field: 'last_seen', label: 'Last seen', fmt: 'date', cls: 'ti-nowrap' },
        { field: 'attack_group', label: 'ATT&CK group' },
        { field: 'nexus', label: 'Nexus per ATT&CK', hideSm: true },
        { field: 'judgments', label: 'Named in' },
        { field: 'latest_title', label: 'Latest headline', link: 'latest_link', cls: 'ti-wrap', hideSm: true },
      ], { sort: 'stories', dir: 'desc', limit: 60, empty: 'No actor names in 30 days of leads.' });
    }
    const tt = sec.querySelector('#tbl-triage');
    if (tt && TI.tableState(tt, ['live_triage'])) {
      const m = metaOf('live_triage') || {}, ev = m.eval ? TI.obj(m.eval) : null, pct = (x) => (x == null ? 'n/a' : Math.round(x * 100) + '%');
      const show = !!(ev && ev.promoted);
      setCount(sec, 'triage-asof', fresh(m));
      note(sec, 'triage-sum', `${m.marking || 'Machine triage, unreviewed'}. ${int(m.labelled_24h)} titles labelled in 24 hours; ${int(m.count)} stories of relevance 1 or more shown, from ${int(m.titles)} titles. `, m.method || '');
      note(sec, 'triage-eval', ev
        ? `Agreement with the analyst's labels on ${int(ev.items)} of ${int(ev.gold_items)} evidence items (prompt ${ev.prompt_version}): theater ${pct(ev.theater_accuracy)} (macro F1 ${pct(ev.theater_macro_f1)}), vector ${pct(ev.vector_accuracy)} on ${int(ev.vector_items)} items, vector assigned where the analyst gave none ${pct(ev.vector_false_positive_rate)}. ${show ? 'The tier meets its thresholds; vector and theater labels are shown.' : `Vector and theater labels stay hidden until the full set clears the thresholds (theater ${pct(ev.thresholds.theater_accuracy)}, vector ${pct(ev.thresholds.vector_accuracy)}, false vector at most ${pct(ev.thresholds.vector_false_positive_rate)}, ${int(ev.thresholds.min_items)} items).`}`
        : 'The tier has not been scored against the analyst\'s labels yet; vector and theater labels stay hidden until it has.');
      const cols = [
        { field: 'relevance', label: 'Rel.', num: true, fmt: 'int' },
        { field: 'verify', label: 'Second model', get: (r) => (r.verify === 'confirmed' ? 'agrees' : r.verify === 'lowered' ? 'lowered from 3' : ''), hideSm: true },
        { field: 'published', label: 'Published', fmt: 'date', cls: 'ti-nowrap' },
        { field: 'title', label: 'Title', link: 'link', cls: 'ti-wrap' },
        { field: 'source', label: 'Source', hideSm: true },
        { field: 'from', label: 'From', hideSm: true },
        { field: 'also', label: 'Also carried by', get: (r) => (r.also ? `${r.also} more` + (TI.list(r.also_sources).length ? ': ' + TI.list(r.also_sources).slice(0, 3).join(', ') : '') : ''), hideSm: true },
        { field: 'cves', label: 'CVEs', get: (r) => TI.list(r.cves).slice(0, 3).join(', '), hideSm: true },
        { field: 'kev', label: 'In KEV', get: (r) => TI.list(r.kev).join(', '), attr: { 'data-status': (r) => (TI.list(r.kev).length ? 'review' : '') } },
      ];
      if (show) cols.push({ field: 'vector', label: 'Vector', hideSm: true }, { field: 'theater', label: 'Theater', hideSm: true });
      cols.push({ field: 'why', label: 'Model\'s reason', cls: 'ti-wrap', hideSm: true });
      TI.table(tt, kindRows('live_triage', 'lead'), cols, { sort: 'relevance', dir: 'desc', limit: 120, empty: 'No leads in 72 hours.' });
    }
    const tv = sec.querySelector('#tbl-volume');
    if (tv && TI.tableState(tv, ['live_health'])) {
      const rows = kindRows('live_health', 'volume');
      note(sec, 'volume-sum', rows.length ? `${int(rows.filter((r) => r.flag && r.flag !== 'baseline building' && r.flag !== 'normal').length)} feeds flagged against their 30-day median; ${int(rows.filter((r) => r.flag === 'baseline building').length)} still building a baseline.` : 'The collector reported no volumes.');
      TI.table(tv, rows, [
        { field: 'feed', label: 'Feed', cls: 'ti-mono' },
        { field: 'n', label: 'Latest', num: true, fmt: 'int' },
        { field: 'median_30d', label: '30-day median', num: true, fmt: 'int' },
        { field: 'ratio', label: 'Ratio', num: true, fmt: 'dec2' },
        { field: 'flag', label: 'Flag' },
        { field: 'baseline_days', label: 'Baseline days', num: true, fmt: 'int', hideSm: true },
        { field: 'at', label: 'Latest run', get: (r) => String(r.at || '').slice(0, 16).replace('T', ' '), hideSm: true },
      ], { sort: 'feed', dir: 'asc', empty: 'The collector reported no volumes.' });
    }
    // Gated and unreachable sources: what the dashboard cannot collect right now and why, from the sources' own answers.
    const tgt = sec.querySelector('#tbl-gates');
    if (tgt && TI.tableState(tgt, ['source_gaps'])) {
      TI.table(tgt, TI.rows('source_gaps'), [
        { field: 'source', label: 'Source', link: 'url', cls: 'ti-wrap' },
        { field: 'feeds', label: 'Feeds', hideSm: true },
        { field: 'status', label: 'HTTP', num: true, hideSm: true },
        { field: 'answered', label: 'What it answered', cls: 'ti-wrap' },
      ], { empty: 'Every collector source answered at its last run.' });
    }
    // The brief's indicator panel fails on its own; its loader's words say why.
    const tf = dash.data('live_threatfox');
    note(sec, 'gates-tf', TI.failed('live_threatfox') && tf.message ? 'Brief indicators panel (abuse.ch ThreatFox): ' + String(tf.message).replace(/^This source.s loader stopped: /, '').replace(/^threat-feeds: /, '').replace(/ The answer.s keys:.*$/, '') : '');
  };

  // ---------------------------------------------------------------- method page: credibility and RSIT
  I.methodCards = (sec) => {
    const el = sec.querySelector('#method-cred-body');
    if (!el) return;
    TI.clear(el);
    if (TI.failed('live_threatmap', 'live_lists')) { el.append(h('div', { class: 'ti-failed', text: 'Failed to load' })); return; }
    if (!TI.ready('live_threatmap', 'live_lists')) { el.classList.add('dash-skeleton'); return; }
    el.classList.remove('dash-skeleton');
    const tm = metaOf('live_threatmap') || {}, lm = metaOf('live_lists') || {};
    const cr = TI.obj(tm.credibility);
    el.append(h('p', {}, 'Mapped hosts by Admiralty credibility at the last collector run: ',
      v('strong', 'live_threatmap', null, null, int(cr['1'] || 0)), ' confirmed (1), ', int(cr['2'] || 0), ' probably true (2), ', int(cr['3'] || 0), ' possibly true (3).'));
    el.append(h('p', {}, lm.method || ''));
    if (tm.taxonomy) el.append(h('p', {}, 'Classification: ', tm.taxonomy, '. Each host carries its RSIT class (malicious-code/c2-server for a botnet controller, information-gathering/scanner for a scanning source) in its selection panel.'));
  };

  // ---------------------------------------------------------------- brief: disclosures and the gated indicators feed
  I.briefCards = (sec) => {
    const ts = sec.querySelector('#tbl-brief-sec');
    if (ts && TI.tableState(ts, ['live_sec8k'])) {
      const m = metaOf('live_sec8k') || {};
      setCount(sec, 'brief-sec-asof', fresh(m));
      TI.table(ts, dataRows('live_sec8k').filter((r) => r.item_105), [
        { field: 'filed', label: 'Filed', fmt: 'date', cls: 'ti-nowrap' },
        { field: 'company', label: 'Filer', link: 'doc_url', cls: 'ti-wrap' },
        { field: 'item_105', label: 'Disclosure', get: disclosure },
        { field: 'sector', label: 'Sector', hideSm: true },
      ], { sort: 'filed', dir: 'desc', limit: 6, empty: 'No Item 1.05 disclosures in 90 days.' });
    }
    // The ThreatFox panel's own failure says why (abuse.ch's Auth-Key gate), in the loader's words.
    const card = sec.querySelector('#live-tf-card');
    if (card) {
      let g = card.querySelector('.ti-gate');
      const tf = dash.data('live_threatfox');
      if (TI.failed('live_threatfox') && tf.message) {
        if (!g) { g = h('p', { class: 'ti-card-note ti-gate' }); card.append(g); }
        g.textContent = String(tf.message).replace(/^This source.s loader stopped: /, '').replace(/^threat-feeds: /, '').replace(/ The answer.s keys:.*$/, '');
      } else if (g) g.remove();
    }
  };

  // ---------------------------------------------------------------- on-demand enrichment
  const TYPES = { asn: 'ASN', ip: 'IPv4 address', domain: 'Domain', hash: 'File hash', actor: 'Actor name' };
  I.enrich = (type, q) => {
    if (!TYPES[type] || !q) return;
    dash.setParams({ enrich_type: type, enrich_q: String(q).trim() });
    const t = document.getElementById('enrich-type'), qi = document.getElementById('enrich-q');
    if (t) t.value = type;
    if (qi) qi.value = String(q).trim();
  };
  // A one-line reading of each analyzer's answer; the full answer stays in the dataset row.
  function summarize(r) {
    const d = TI.obj(r.data);
    switch (r.analyzer) {
      case 'bgpranking': return d.description ? `${d.description}; rank ${d.rank == null ? '—' : d3.format('.2e')(d.rank)}, position ${int(d.position)} of ${int(d.of)} known networks` : 'No ranking for this network';
      case 'cl0q_asn': case 'cl0q_ip': case 'cl0q_domain': case 'cl0q_subdomains': {
        if (r.analyzer === 'cl0q_ip') return `${int(d.total)} indexed sites on this address` + (TI.list(d.sites).length ? ': ' + TI.list(d.sites).slice(0, 5).map((s) => s.domain).filter(Boolean).join(', ') : '');
        if (r.analyzer === 'cl0q_domain') return d.indexed === false ? 'Not indexed by cl0q' : 'Indexed by cl0q' + (d.title ? ': ' + d.title : '');
        if (r.analyzer === 'cl0q_subdomains') { const s = TI.list(d.subdomains || d.results || d.items); return s.length ? `${int(d.total ?? s.length)} subdomains indexed` : 'No subdomains indexed'; }
        const dims = TI.obj(d.dims), cc = TI.list(dims.country).slice(0, 3).map((x) => `${String(x[0]).toUpperCase()} ${int(x[1])}`).join(', ');
        return `${int(d.total)} sites indexed on this network` + (cc ? `; by country ${cc}` : '');
      }
      case 'map': {
        const lm = TI.list(d.listed_by_map_sources), g = TI.obj(d.geolocation), c = TI.obj(d.credibility);
        return (lm.length ? `On the map in ${[...new Set(lm.map((x) => x.layer))].join(', ')}` : 'Not on the threat map') + (g.cc ? `; ${g.as_name || ''} ${g.city || ''} ${g.cc}` : '') +
          `; lists ${TI.list(d.lists).join(', ') || 'none'}` + (d.ipsum ? `; IPsum ${d.ipsum}` : '') + (d.tor ? '; Tor exit' : '') + (c.cred ? `; credibility ${c.cred}` : '');
      }
      case 'ipasn': return d.asn ? `AS${d.asn} announces ${d.prefix || 'this address'} (as of ${String(d.as_of || '').slice(0, 10)})` : 'No routing history';
      case 'tranco': return d.best_rank_30d ? `Best rank ${int(d.best_rank_30d)} over ${int(d.days_ranked)} days. ${d.note || ''}` : d.note || 'Not ranked';
      // hashlookup's trust runs 0 to 100 (50 by default) and drops when a hash also sits in malware collections, so presence alone is no benign verdict.
      case 'hashlookup': {
        if (!d.known) return d.note || 'Not in the known-software database';
        const t = d.trust == null ? null : Number(d.trust);
        return `In the hashlookup database${d.file_name ? ': ' + d.file_name : ''}${d.product ? ' (' + d.product + ')' : ''}${d.source ? ', source ' + d.source : ''}` +
          (t == null ? '' : `; trust ${t} of 100${t < 50 ? ', too low to treat as known-good software' : ''}`);
      }
      case 'mbazaar': {
        if (d.found === false) return 'Not in MalwareBazaar';
        const yr = TI.list(d.yara_rules).length, tags = TI.list(d.tags).filter((t) => t !== d.signature).slice(0, 4);
        return `${d.signature || 'No family assigned'}${d.file_type ? ', ' + d.file_type : ''}; first seen ${String(d.first_seen || '').slice(0, 10) || '—'}` +
          (tags.length ? `; tags ${tags.join(', ')}` : '') + (yr ? `; ${yr} YARA rule${yr === 1 ? '' : 's'}` : '') + (TI.list(d.vendors).length ? `; ${TI.list(d.vendors).length} vendor reports` : '');
      }
      case 'yaraify': {
        if (d.found === false) return 'Not in YARAify';
        const rules = TI.list(d.yara_rules).map((x) => x && x.rule).filter(Boolean);
        return `${int(d.sightings)} sightings, ${int(d.tasks)} scans; ` + (rules.length ? `public YARA matches ${rules.slice(0, 5).join(', ')}${rules.length > 5 ? ` and ${rules.length - 5} more` : ''}` : 'no public YARA matches') +
          (TI.list(d.clamav).length ? `; ClamAV ${TI.list(d.clamav).slice(0, 2).join(', ')}` : '');
      }
      case 'orkl': return `${int(d.reports)} reports` + (TI.list(d.items).length ? ': ' + TI.list(d.items).slice(0, 3).map((x) => `${x.title}${x.published ? ' (' + x.published + ')' : ''}`).join('; ') : '');
      default: return Object.keys(d).slice(0, 6).join(', ');
    }
  }
  // The results block for one indicator, or null when the dataset holds another (or none).
  I.enrichResults = (type, q) => {
    const st = dash.data('live_enrich');
    const p = dash.params ? dash.params() : {};
    if (p.enrich_type !== type || String(p.enrich_q || '').toLowerCase() !== String(q).toLowerCase()) return null;
    if (st.status === 'loading' || st.refreshing) return h('p', { class: 'ti-card-note dash-skeleton', text: 'Reading the analyzers' });
    if (TI.failed('live_enrich')) return h('p', { class: 'ti-failed', text: 'Enrichment failed: ' + String(st.message || 'the service did not answer') });
    const rows = TI.rows('live_enrich') || [];
    const inv = rows.find((r) => r.kind === 'invalid');
    if (inv) return h('p', { class: 'ti-card-note', text: `Not a valid ${TYPES[type] || type}: ${inv.note}` });
    const res = rows.filter((r) => r.kind === 'result');
    if (!res.length) return null;
    const ul = h('ul', { class: 'ti-enrich-list' });
    for (const r of res) {
      ul.append(h('li', {}, r.page ? a(r.page, r.label) : h('strong', { text: r.label }), ': ',
        r.ok ? summarize(r) : 'no answer (' + (r.error || 'error') + ')',
        h('span', { class: 'ti-muted', text: ` · read ${String(r.at || '').slice(0, 16).replace('T', ' ')}Z${r.cached ? ', cached' : ''}` })));
      // ORKL lists the reports themselves: each title links to the original publication where ORKL holds one.
      if (r.analyzer === 'orkl' && r.ok) {
        const items = TI.list(TI.obj(r.data).items);
        if (items.length) ul.append(h('li', { class: 'ti-enrich-sub' }, ...items.slice(0, 8).flatMap((x, i) => [i ? ' · ' : '', a(x.url || x.orkl, x.title || 'report'), x.published ? ` (${x.published})` : ''])));
      }
    }
    return ul;
  };
  // The map page card: type, value and Run, then the analyzers' answers.
  I.enrichCard = (sec) => {
    const out = sec.querySelector('#enrich-out');
    if (!out) return;
    TI.clear(out);
    const p = dash.params ? dash.params() : {};
    if (!p.enrich_type || !p.enrich_q) { out.append(h('p', { class: 'ti-card-note', text: 'Choose a type, enter a public indicator and press Run, or press Enrich on a host selected on the map.' })); return; }
    const t = document.getElementById('enrich-type'), qi = document.getElementById('enrich-q');
    if (t && !t.matches(':focus')) t.value = p.enrich_type;
    if (qi && !qi.matches(':focus') && !qi.value) qi.value = p.enrich_q;
    out.append(h('p', { class: 'ti-card-note' }, `${TYPES[p.enrich_type] || p.enrich_type} `, h('strong', { class: 'ti-mono', text: p.enrich_q })));
    out.append(I.enrichResults(p.enrich_type, p.enrich_q) || h('p', { class: 'ti-card-note', text: 'No analyzer answered.' }));
  };
  TI.root.addEventListener('click', (ev) => {
    if (!ev.target.closest || !ev.target.closest('#enrich-run')) return;
    const t = document.getElementById('enrich-type'), qi = document.getElementById('enrich-q');
    if (t && qi && qi.value.trim()) I.enrich(t.value, qi.value.trim());
  });
  TI.root.addEventListener('keydown', (ev) => {
    if (ev.target.id !== 'enrich-q' || ev.key !== 'Enter') return;
    const t = document.getElementById('enrich-type');
    if (t && ev.target.value.trim()) I.enrich(t.value, ev.target.value.trim());
  });
})();
