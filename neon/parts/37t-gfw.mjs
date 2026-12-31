// ---------------------------------------------------------------- Global Fishing Watch vessel activity (3.15.0)
// Shipping activity at the oil-transit chokepoints and in the theaters' seas, from the Global Fishing Watch API v3 with
// GFW_API_TOKEN (free registration; the data is CC BY-NC 4.0 for non-commercial use, credited "Powered by Global
// Fishing Watch."; the token stays in the collector and never reaches a page). For each area, once a day:
//   presence    AIS vessel presence (public-global-presence, one position per vessel per hour) by day, six weeks back: the
//               last 7 days held against the 28 before, in vessel-hours and vessels a day; read grouped by flag (the API
//               takes no group-by vessel type: HTTP 422) for all vessels, then with a vessel_type filter for cargo and
//               carrier, fishing and passenger vessels (GFW has no tanker class)
//   SAR         Sentinel-1 radar detections of vessels (public-global-sar-presence), all and those matched to no AIS
//               broadcast ("dark"), six weeks back; coverage follows the satellite's coastal passes
//   AIS gaps    gap events GFW classes as likely intentional disabling of AIS, 14 days
//   loitering   loitering events, 14 days
// AIS presence runs about four days behind and SAR about five (GFW's stated lag); each area reports the last day it
// holds. Areas are read in turn, oldest first, inside the run's budget, so every area is refreshed within a day.
// GFW allows one concurrent report per token (a second one is HTTP 429), so every request goes out in turn with a short
// pause; a 429 is retried after the Retry-After it names (or a back-off). An area counts as read only when every one of
// its requests answered: a part that failed keeps its last good result, the area is not marked complete and is read again
// on the next run, and the error text (with the API's own message for a 422) is shown on the area.
export const GFW = {
  BASE: 'https://gateway.api.globalfishingwatch.org/v3/', SPAN_DAYS: 42, RECENT_DAYS: 7, BASE_DAYS: 28, EVENT_DAYS: 14, GAP_LIST: 20, LOITER_LIST: 5,
  REFRESH_H: 20, BUDGET_MS: 270000, AREA_CONCURRENCY: 1, TIMEOUT_MS: 45000, MAX_GAP_ROWS: 200,
  PAUSE_MS: 250, RETRIES: 2, RETRY_BASE_MS: 5000, RETRY_CAP_MS: 30000, ERR_CHARS: 240,
  LICENCE: 'CC BY-NC 4.0 (non-commercial use)', ATTRIBUTION: 'Powered by Global Fishing Watch.', ATTRIBUTION_URL: 'https://globalfishingwatch.org',
};
// Chokepoints (pipeline/authored_chokepoints.py ids) with boxes [w, s, e, n] around each passage and its approaches,
// then the theaters' sea boxes (SEA_BOX, 37b-sea.mjs).
export const GFW_CHOKEPOINTS = [
  ['CP-HRM', 'Strait of Hormuz', 'T-HRM', [55.0, 25.0, 57.8, 27.3]],
  ['CP-BAB', 'Bab el-Mandeb', 'T-RSY', [42.5, 11.8, 44.5, 13.6]],
  ['CP-SUZ', 'Suez Canal and approaches', 'T-RSY', [32.0, 29.4, 33.0, 31.6]],
  ['CP-MAL', 'Strait of Malacca and Singapore Strait', 'T-SCS', [98.0, 1.0, 104.5, 6.5]],
  ['CP-DAN', 'Danish Straits', 'T-EUH', [9.8, 54.4, 13.2, 58.0]],
  ['CP-TUR', 'Turkish Straits', 'T-UKR', [25.8, 39.8, 29.6, 41.6]],
  ['CP-PAN', 'Panama Canal approaches', '', [-80.4, 8.3, -79.0, 9.7]],
  ['CP-CGH', 'Cape of Good Hope', 'T-RSY', [17.0, -36.5, 21.5, -33.5]],
];
export const GFW_SEA_NAMES = { 'T-TWN': 'Taiwan Strait and approaches', 'T-SCS': 'South China Sea', 'T-KOR': 'Waters around the Korean Peninsula', 'T-HRM': 'Persian Gulf and Gulf of Oman',
  'T-RSY': 'Red Sea and the western Gulf of Aden', 'T-HOA': 'Gulf of Aden, Somali Basin and Arabian Sea', 'T-UKR': 'Black Sea', 'T-LEV': 'Eastern Mediterranean', 'T-EUH': 'Baltic Sea',
  'T-VEN': 'Caribbean off Venezuela' };
export const gfwAreas = () => [
  ...GFW_CHOKEPOINTS.map(([id, name, theater, box]) => ({ id, name, theater_id: theater || null, type: 'chokepoint', box })),
  ...SEA_BOX.map(([t, box]) => ({ id: 'SEA-' + t.slice(2), name: GFW_SEA_NAMES[t] || t, theater_id: t, type: 'sea', box })),
];
export const gfwPolygon = ([w, s, e, n]) => ({ type: 'Polygon', coordinates: [[[w, s], [e, s], [e, n], [w, n], [w, s]]] });
const ymd = (ms) => new Date(ms).toISOString().slice(0, 10);
const addDays = (day, n) => ymd(Date.parse(day + 'T00:00:00Z') + n * 86400000);
// 4Wings report rows, summed per day and group (cells, when the answer is not aggregated, add up): Map day -> Map group
// -> {v, vessels}. The value is vessel-hours for presence, detections for SAR.
export function parse4Wings(j, groupKey = null) {
  const days = new Map();
  const ents = (j && Array.isArray(j.entries) ? j.entries : []);
  let items = 0;
  for (const e of ents) for (const arr of Object.values(e || {})) {
    if (!Array.isArray(arr)) continue;
    for (const x of arr) {
      const day = String(x.date || x.day || '').slice(0, 10);
      if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) continue;
      const v = +(x.hours ?? x.detections ?? x.value ?? x.count ?? 0) || 0;
      const g = groupKey ? String(x[groupKey] ?? x.vesselType ?? x.vessel_type ?? 'other').toLowerCase() || 'other' : 'all';
      const d = days.get(day) || new Map(); days.set(day, d);
      const c = d.get(g) || { v: 0, vessels: 0 };
      c.v += v; c.vessels += +(x.vesselIDs ?? x.vessel_ids ?? x.vessels ?? 0) || 0;
      d.set(g, c);
      items++;
    }
  }
  return { days, items };
}
// Last day holding any value; the recent window ends there and the base window is the BASE_DAYS before it.
export function windows(days, L = GFW) {
  const held = [...days.entries()].filter(([, m]) => [...m.values()].some((c) => c.v > 0)).map(([d]) => d).sort();
  if (!held.length) return null;
  const through = held[held.length - 1];
  const r0 = addDays(through, -(L.RECENT_DAYS - 1)), b1 = addDays(r0, -1), b0 = addDays(r0, -L.BASE_DAYS);
  return { through, recent: [r0, through], base: [b0, b1] };
}
const inRange = (d, [a, b]) => d >= a && d <= b;
const pct = (recent, base) => (base > 0 ? Math.round(((recent - base) / base) * 1000) / 10 : null);
const r1 = (x) => (x == null ? null : Math.round(x * 10) / 10);
// Daily means over each window, total and per group, and the change in percent.
export function presenceSummary(parsed, L = GFW, typed = {}) {
  const w = windows(parsed.days, L);
  if (!w) return { through: null, total: null, by_type: {} };
  const acc = (rng, n) => {
    const t = { v: 0, vessels: 0 }, g = {};
    for (const [d, m] of parsed.days) if (inRange(d, rng)) for (const [k, c] of m) { t.v += c.v; t.vessels += c.vessels; (g[k] = g[k] || { v: 0, vessels: 0 }); g[k].v += c.v; g[k].vessels += c.vessels; }
    const mean = (c) => ({ v: c.v / n, vessels: c.vessels / n });
    return { t: mean(t), g: Object.fromEntries(Object.entries(g).map(([k, c]) => [k, mean(c)])) };
  };
  const R = acc(w.recent, L.RECENT_DAYS), B = acc(w.base, L.BASE_DAYS);
  const by_type = {};
  for (const k of new Set([...Object.keys(R.g), ...Object.keys(B.g)])) {
    const rv = (R.g[k] || { v: 0 }).v, bv = (B.g[k] || { v: 0 }).v;
    by_type[k] = { recent: r1(rv), base: r1(bv), change: pct(rv, bv), vessels: r1((R.g[k] || { vessels: 0 }).vessels) };
  }
  // Per-type series read on their own (a vessel_type filter), over the windows of the all-vessels series.
  const flat = (p, rng, n) => { let v = 0, ves = 0; for (const [d, m] of p.days) if (inRange(d, rng)) for (const c of m.values()) { v += c.v; ves += c.vessels; } return { v: v / n, vessels: ves / n }; };
  for (const [k, p] of Object.entries(typed || {})) {
    if (!p) continue;
    const a = flat(p, w.recent, L.RECENT_DAYS), b = flat(p, w.base, L.BASE_DAYS);
    by_type[k] = { recent: r1(a.v), base: r1(b.v), change: pct(a.v, b.v), vessels: r1(a.vessels) };
  }
  return { through: w.through, total: { recent: r1(R.t.v), base: r1(B.t.v), change: pct(R.t.v, B.t.v), vessels: r1(R.t.vessels), vessels_base: r1(B.t.vessels), vessels_change: pct(R.t.vessels, B.t.vessels) }, by_type };
}
// SAR: all detections and unmatched ("dark") detections, daily means over the windows of the all-detections series.
export function sarSummary(all, dark, L = GFW) {
  const w = windows(all.days, L);
  if (!w) return { through: null };
  const sum = (p, rng) => { let s = 0; for (const [d, m] of p.days) if (inRange(d, rng)) for (const c of m.values()) s += c.v; return s; };
  const aR = sum(all, w.recent), aB = sum(all, w.base), dR = sum(dark, w.recent), dB = sum(dark, w.base);
  return { through: w.through, all_7d: Math.round(aR), dark_7d: Math.round(dR), dark_base_7d: r1((dB / L.BASE_DAYS) * L.RECENT_DAYS), dark_change: pct(dR / L.RECENT_DAYS, dB / L.BASE_DAYS),
    dark_share: aR + aB > 0 ? Math.round(((dR + dB) / (aR + aB)) * 1000) / 10 : null };
}
// An event entry as a row.
export function gfwEvent(e, area) {
  const v = e.vessel || {}, g = e.gap || {}, lo = e.loitering || {};
  const start = e.start ? new Date(e.start).toISOString() : null, end = e.end ? new Date(e.end).toISOString() : null;
  const hours = g.durationHours != null ? +g.durationHours : lo.totalTimeHours != null ? +lo.totalTimeHours : start && end ? (Date.parse(end) - Date.parse(start)) / 3600000 : null;
  const pos = e.position || g.offPosition || {};
  return { kind: e.type === 'loitering' ? 'loiter' : 'gap', id: String(e.id || ''), area: area.id, area_name: area.name, theater_id: area.theater_id, start_at: start, end_at: end,
    hours: hours == null ? null : r1(hours), lat: pos.lat == null ? null : Math.round(+pos.lat * 100) / 100, lon: pos.lon == null ? null : Math.round(+pos.lon * 100) / 100,
    vessel: v.name || null, ssvid: v.ssvid || null, flag: v.flag || null, vessel_type: v.type || null, distance_km: g.distanceKm == null ? null : r1(+g.distanceKm) };
}
const gfwHeaders = () => ({ accept: 'application/json', 'content-type': 'application/json', authorization: 'Bearer ' + ENV().GFW_API_TOKEN });
// Shape notes when an answer parses to nothing, so the first run against the live API says what it received.
const shapeOf = (j) => (j && typeof j === 'object' ? Object.keys(j).slice(0, 8).join(',') + (Array.isArray(j.entries) && j.entries[0] ? ' entries[0]:' + Object.keys(j.entries[0]).slice(0, 4).join(',') : '') : typeof j);
// The 4Wings report takes group-by VESSEL_ID, FLAG, GEARTYPE, FLAGANDGEARTYPE, MMSI or DETECT_ID (VESSEL_TYPE and, for the
// presence dataset, GEARTYPE answer 422). Grouped by FLAG a report is a few hundred rows; vessel types come from a filter.
// GFW's vessel_type values (lower case): carrier, cargo, passenger, fishing, bunker, support, gear, seismic_vessel, other,
// other_non_fishing, insufficient_data. There is no tanker class.
export const GFW_TYPES = { cargo: ['cargo', 'carrier'], fishing: ['fishing'], passenger: ['passenger'] };
export function gfwRequests(area, today, L = GFW) {
  const from = addDays(today, -L.SPAN_DAYS), evFrom = addDays(today, -L.EVENT_DAYS), poly = gfwPolygon(area.box);
  const rep = (ds, extra = '') => `${L.BASE}4wings/report?spatial-resolution=LOW&temporal-resolution=DAILY&spatial-aggregation=true&datasets%5B0%5D=${encodeURIComponent(ds)}&date-range=${from}%2C${today}&format=JSON&group-by=FLAG${extra}`;
  const flt = (expr) => '&filters%5B0%5D=' + encodeURIComponent(expr);
  const ev = (ds, limit, extra = {}) => ({ url: `${L.BASE}events?offset=0&limit=${limit}`, body: { datasets: [ds], startDate: evFrom, endDate: today, geometry: poly, ...extra } });
  const out = { presence: { url: rep('public-global-presence:latest'), body: { geojson: poly } } };
  for (const [k, types] of Object.entries(GFW_TYPES)) out['presence_' + k] = { url: rep('public-global-presence:latest', flt(`vessel_type in (${types.map((t) => '"' + t + '"').join(',')})`)), body: { geojson: poly } };
  out.sar_all = { url: rep('public-global-sar-presence:latest'), body: { geojson: poly } };
  out.sar_dark = { url: rep('public-global-sar-presence:latest', flt("matched='false'")), body: { geojson: poly } };
  out.gaps = ev('public-global-gaps-events:latest', L.GAP_LIST, { gapIntentionalDisabling: true });
  out.loiter = ev('public-global-loitering-events:latest', L.LOITER_LIST);
  return out;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// What went wrong with an answer, short and without anything secret: for a 422 the API's own title and detail.
export function gfwErrorText(r, L = GFW) {
  const j = r && r.json;
  let m = '';
  if (j && Array.isArray(j.messages) && j.messages.length) m = j.messages.map((x) => [x.title, x.detail].filter(Boolean).join(': ') || JSON.stringify(x)).join('; ');
  else if (j && (j.message || j.error)) m = String(j.message || j.error);
  else if (r && r.text) m = String(r.text).replace(/\s+/g, ' ');
  else if (r && r.error) m = r.error;
  const tok = ENV().GFW_API_TOKEN;
  if (tok) m = m.split(tok).join('***');
  return ((r && r.status ? 'HTTP ' + r.status + ' ' : '') + m).trim().slice(0, L.ERR_CHARS);
}
// One request; a 429 (GFW: one concurrent report per token) waits the Retry-After it names, else a back-off, and tries again
// while the run's budget allows.
export async function gfwCall(q, L, deadline) {
  let r, tries = 0;
  for (;;) {
    r = await get(q.url, { as: 'json', method: 'POST', timeout: L.TIMEOUT_MS, headers: gfwHeaders(), body: JSON.stringify(q.body) });
    if (r.status !== 429 || tries >= L.RETRIES) break;
    const ra = +((r.headers && r.headers.get && r.headers.get('retry-after')) || 0);
    const wait = Math.min(L.RETRY_CAP_MS, ra > 0 ? ra * 1000 : L.RETRY_BASE_MS * 2 ** tries);
    if (deadline && Date.now() + wait + L.TIMEOUT_MS > deadline) break;
    tries++; await sleep(wait);
  }
  r.tries = tries;
  return r;
}
// Every request of one area, one after another. Parts not read (a 429 that outlasted its retries, or the budget) are errors.
export async function gfwArea(area, today, L = GFW, deadline = 0, prev = null) {
  const req = gfwRequests(area, today, L), out = { id: area.id, at: new Date().toISOString(), errors: {} }, ans = {};
  let stop = null;
  for (const [k, q] of Object.entries(req)) {
    if (stop) { ans[k] = { ok: false, status: 0, error: stop }; continue; }
    if (deadline && Date.now() + L.TIMEOUT_MS > deadline) { stop = 'not read (run budget)'; ans[k] = { ok: false, status: 0, error: stop }; continue; }
    const r = await gfwCall(q, L, deadline);
    ans[k] = r;
    if (r.status === 401 || r.status === 403) stop = 'not read (token refused)';
    else if (r.status === 429) { stop = 'not read (rate limited)'; out.rate_limited = true; }
    if (!stop && L.PAUSE_MS) await sleep(L.PAUSE_MS);
  }
  for (const [k, r] of Object.entries(ans)) if (!r.ok) out.errors[k] = r.status ? gfwErrorText(r, L) : (r.error || 'failed').slice(0, L.ERR_CHARS);
  out.status = Object.fromEntries(Object.entries(ans).map(([k, r]) => [k, r.status]));
  if (ans.presence.ok) {
    const p = parse4Wings(ans.presence.json), typed = {}, last = (prev && prev.presence && prev.presence.by_type) || {};
    for (const k of Object.keys(GFW_TYPES)) if (ans['presence_' + k].ok) typed[k] = parse4Wings(ans['presence_' + k].json);
    out.presence = presenceSummary(p, L, typed);
    for (const k of Object.keys(GFW_TYPES)) if (!typed[k] && last[k]) out.presence.by_type[k] = last[k];
    if (!p.items) out.errors.presence = 'no presence rows in the answer (' + shapeOf(ans.presence.json) + ')';
  }
  if (ans.sar_all.ok && ans.sar_dark.ok) out.sar = sarSummary(parse4Wings(ans.sar_all.json), parse4Wings(ans.sar_dark.json), L);
  if (ans.gaps.ok) { out.gaps_14d = +ans.gaps.json.total || (ans.gaps.json.entries || []).length; out.gap_rows = (ans.gaps.json.entries || []).map((e) => gfwEvent({ ...e, type: 'gap' }, area)); }
  if (ans.loiter.ok) { out.loiter_14d = +ans.loiter.json.total || (ans.loiter.json.entries || []).length; out.loiter_rows = (ans.loiter.json.entries || []).map((e) => gfwEvent({ ...e, type: 'loitering' }, area)); }
  out.ok = Object.keys(ans).some((k) => ans[k].ok);
  out.complete = Object.keys(ans).every((k) => ans[k].ok);
  out.refused = stop === 'not read (token refused)' && !out.ok;
  return out;
}
// The document row for one area from its stored result.
export function gfwAreaRow(area, s) {
  const p = (s && s.presence) || {}, t = p.total || {}, by = p.by_type || {}, sar = (s && s.sar) || {};
  const ch = (k) => (by[k] ? by[k].change : null);
  return { kind: 'area', id: area.id, name: area.name, theater_id: area.theater_id, type: area.type, box: area.box, at: s ? s.at : null, through: p.through || null,
    hours_7d: t.recent ?? null, hours_base: t.base ?? null, change: t.change ?? null, vessels_7d: t.vessels ?? null, vessels_change: t.vessels_change ?? null,
    tanker_change: ch('tanker'), cargo_change: ch('cargo'), fishing_change: ch('fishing'), passenger_change: ch('passenger'), by_type: by,
    sar_through: sar.through || null, sar_7d: sar.all_7d ?? null, dark_7d: sar.dark_7d ?? null, dark_base_7d: sar.dark_base_7d ?? null, dark_change: sar.dark_change ?? null, dark_share: sar.dark_share ?? null,
    gaps_14d: s ? s.gaps_14d ?? null : null, loiter_14d: s ? s.loiter_14d ?? null : null,
    error: s ? Object.entries(s.errors || {}).map(([k, v]) => `${k}: ${v}`).join('; ') || null : 'not read yet' };
}
export async function jobGfw(opts = {}) {
  const t0 = Date.now(), L = { ...GFW, ...(opts.gfwLimits || {}) }, deadline = t0 + L.BUDGET_MS;
  const base = { source: 'Global Fishing Watch API v3: AIS vessel presence, SAR vessel detections, AIS gap (likely intentional disabling) and loitering events', attribution: L.ATTRIBUTION,
    attribution_url: L.ATTRIBUTION_URL, licence: L.LICENCE, lag: 'AIS presence about 4 days behind, SAR detections about 5 days (GFW); each area names the last day it holds',
    method: `Daily means over the last ${L.RECENT_DAYS} days held against the ${L.BASE_DAYS} days before them; vessel-hours count one position per vessel per hour. Dark detections are SAR vessel detections GFW matched to no AIS broadcast. AIS gaps are those GFW classes as likely intentional disabling, over ${L.EVENT_DAYS} days.`,
    served_from: 'store' };
  if (!ENV().GFW_API_TOKEN) {
    const doc = { ...base, generated: new Date().toISOString(), configured: false, note: 'GFW_API_TOKEN is not set in the collector environment; the job makes no request until it is.', count: 0, rows: [] };
    return { skipped: 'GFW_API_TOKEN not set', published: await putDoc('gfw', doc), ms: Date.now() - t0 };
  }
  const areas = gfwAreas(), today = ymd(Date.now());
  const held = (await sql(`SELECT k, v FROM ti.kv WHERE k LIKE 'gfw:area:%'`)).reduce((m, r) => m.set(r.k.slice(9), r.v), new Map());
  const due = areas.filter((a) => { const s = held.get(a.id); return !s || !s.complete || Date.now() - Date.parse(s.at) > L.REFRESH_H * 3600000; })
    .sort((a, b) => Date.parse((held.get(a.id) || {}).at || '1970-01-01T00:00:00Z') - Date.parse((held.get(b.id) || {}).at || '1970-01-01T00:00:00Z'));
  let read = 0, refused = 0, failed = 0, partial = 0, limited = false;
  const done = await pool(due, L.AREA_CONCURRENCY, async (a) => {
    if (limited || deadline - Date.now() < 20000) return null;
    const prev = held.get(a.id);
    const s = await gfwArea(a, today, L, deadline, prev);
    if (s.refused) { refused++; return null; }
    if (!s.ok) failed++; else if (!s.complete) partial++;
    if (s.rate_limited) limited = true;
    read++;
    // A part that failed keeps its last good result for the page (the fields it would have set are left as they were);
    // the area is complete, and not read again before REFRESH_H, only when every part answered.
    const keep = { ...(prev || {}), ...Object.fromEntries(Object.entries(s).filter(([, v]) => v !== undefined)) };
    if (!s.presence && prev && prev.presence) keep.presence = prev.presence;
    if (!s.sar && prev && prev.sar) keep.sar = prev.sar;
    await kvPut('gfw:area:' + a.id, keep);
    held.set(a.id, keep);
    return a.id;
  });
  if (refused && !read) throw new Error(`Global Fishing Watch refused the token (HTTP 401/403) for ${refused} area(s): check that GFW_API_TOKEN is current`);
  const rows = areas.map((a) => gfwAreaRow(a, held.get(a.id)));
  const events = areas.flatMap((a) => { const s = held.get(a.id); return s ? [...(s.gap_rows || []), ...(s.loiter_rows || [])] : []; })
    .sort((x, y) => String(y.start_at || '').localeCompare(String(x.start_at || ''))).slice(0, L.MAX_GAP_ROWS);
  const doc = { ...base, generated: new Date().toISOString(), configured: true, areas: areas.length, read_this_run: done.filter(Boolean).length, due: due.length,
    count: rows.length + events.length, rows: [...rows, ...events] };
  return { due: due.length, read, failed, partial, rate_limited: limited, refused, events: events.length, published: await putDoc('gfw', doc), ms: Date.now() - t0 };
}
