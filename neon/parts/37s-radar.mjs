// ---------------------------------------------------------------- Cloudflare Radar (3.15.0)
// Internet disruptions and routing events seen from Cloudflare's network, read hourly from the Radar API with
// CLOUDFLARE_RADAR_TOKEN (a Cloudflare API token with Account > Radar > Read; the API is free, the data CC BY-NC 4.0 with
// attribution to Cloudflare Radar):
//   outages     the Radar Outage Center's annotated disruptions (cause, type, scope, locations, networks), 7 days
//   anomalies   traffic anomalies Radar detects per location and network, verified ones and the newest unverified, 7 days
//   hijacks     BGP origin hijack events at high confidence (Radar scores 1 to 10; 8 and above is its high band), 7 days
//   leaks       the largest BGP route leak events of the week by prefixes leaked
//   targets     the locations most targeted by layer 3 and layer 7 attacks Cloudflare mitigated, share of attack traffic
// Events go to ti.disruption beside IODA's (sources cf_outage, cf_anomaly, cf_hijack, cf_leak; the cyber-physical job
// keeps reading IODA rows only). Without the token the job publishes a document saying so and makes no request.
export const RADAR = {
  BASE: 'https://api.cloudflare.com/client/v4/radar/', RANGE: '7d', HIJACK_MIN_CONF: 8, PAGE: 100, LEAKS_TOP: 50, TOP_N: 15, KEEP_DAYS: 7, MAX_ROWS: 600,
  LICENCE: 'CC BY-NC 4.0', ATTRIBUTION: 'Cloudflare Radar', ATTRIBUTION_URL: 'https://radar.cloudflare.com',
};
// Radar timestamps come with and without a zone; a bare one is UTC.
export const radarTs = (s) => {
  if (s == null || s === '') return null;
  const t = String(s).trim();
  const iso = /[zZ]|[+-]\d{2}:?\d{2}$/.test(t) ? t : t.replace(' ', 'T') + 'Z';
  const ms = Date.parse(iso);
  return isFinite(ms) ? new Date(ms).toISOString() : null;
};
const cc2 = (x) => { const s = String(x || '').trim().toUpperCase(); return /^[A-Z]{2}$/.test(s) ? s : null; };
const asnOf = (x) => { const n = parseInt(String(x == null ? '' : x).replace(/^AS/i, ''), 10); return isFinite(n) && n > 0 ? n : null; };
const radarAsUrl = (asn) => (asn ? `https://radar.cloudflare.com/routing/as${asn}` : null);
const resultOf = (j) => (j && j.result) || {};

// Outage Center annotations.
export function parseRadarOutages(j) {
  const out = [];
  for (const a of resultOf(j).annotations || []) {
    const start = radarTs(a.startDate);
    if (!a.id || !start) continue;
    const locs = (a.locationsDetails || a.locations || []).map((l) => cc2(typeof l === 'string' ? l : l && (l.code || l.alpha2))).filter(Boolean);
    const asns = (a.asnsDetails || a.asns || []).map((x) => (typeof x === 'object' && x ? { asn: asnOf(x.asn), name: x.name || null } : { asn: asnOf(x), name: null })).filter((x) => x.asn);
    const o = a.outage || {};
    out.push({ source: 'cf_outage', entity: 'annotation/' + a.id, start_at: start, end_at: radarTs(a.endDate), cc: locs[0] || null, name: a.description || null,
      level: o.outageType || a.eventType || null, score: null, datasource: a.dataSource || null,
      detail: { cause: o.outageCause || null, type: o.outageType || null, scope: a.scope || null, locations: locs, asns: asns.slice(0, 20), link: a.linkedUrl || null, event_type: a.eventType || null } });
  }
  return out;
}
// Traffic anomalies: a location (type LOCATION) or a network (type AS).
export function parseRadarAnomalies(j) {
  const out = [];
  for (const a of resultOf(j).trafficAnomalies || []) {
    const start = radarTs(a.startDate);
    if (!a.uuid || !start) continue;
    const ld = a.locationDetails || {}, ad = a.asnDetails || {};
    const asLoc = ad.locations && (Array.isArray(ad.locations) ? ad.locations[0] : ad.locations);
    const cc = cc2(ld.code) || cc2(asLoc && asLoc.code);
    const asn = asnOf(ad.asn);
    out.push({ source: 'cf_anomaly', entity: 'anomaly/' + a.uuid, start_at: start, end_at: radarTs(a.endDate), cc, name: a.type === 'AS' ? ad.name || (asn ? 'AS' + asn : null) : ld.name || null,
      level: a.status || null, score: null, datasource: a.type || null,
      detail: { asn, as_name: ad.name || null, visible_in: a.visibleInDataSources || [], status: a.status || null } });
  }
  return out;
}
// BGP origin hijacks, with the networks' countries and names from asn_info.
export function parseRadarHijacks(j) {
  const r = resultOf(j), info = new Map();
  for (const x of r.asn_info || []) { const a = asnOf(x.asn); if (a) info.set(a, { cc: cc2(x.country_code), name: x.org_name || null }); }
  const out = [];
  for (const e of r.events || []) {
    const start = radarTs(e.min_hijack_ts), hj = asnOf(e.hijacker_asn);
    if (e.id == null || !start) continue;
    const victims = (e.victim_asns || []).map(asnOf).filter(Boolean);
    const vcc = [...new Set(victims.map((v) => info.get(v) && info.get(v).cc).filter(Boolean))];
    const ongoing = +e.on_going_count > 0 && !e.is_stale;
    out.push({ source: 'cf_hijack', entity: 'hijack/' + e.id, start_at: start, end_at: ongoing ? null : radarTs(e.max_hijack_ts), cc: (info.get(hj) || {}).cc || null,
      name: (info.get(hj) || {}).name || (hj ? 'AS' + hj : null), level: +e.confidence_score >= 8 ? 'high' : +e.confidence_score >= 5 ? 'medium' : 'low', score: e.confidence_score == null ? null : +e.confidence_score,
      datasource: 'BGP',
      detail: { hijacker_asn: hj, victim_asns: victims.slice(0, 20), victim_names: victims.slice(0, 5).map((v) => (info.get(v) || {}).name || null), victim_countries: vcc, prefixes: (e.prefixes || []).slice(0, 10),
        prefix_count: (e.prefixes || []).length, tags: (e.tags || []).map((t) => (typeof t === 'object' && t ? t.name : t)).filter(Boolean).slice(0, 10), duration_s: e.duration == null ? null : +e.duration,
        messages: e.hijack_msgs_count == null ? null : +e.hijack_msgs_count, ongoing } });
  }
  return out;
}
// BGP route leaks.
export function parseRadarLeaks(j) {
  const r = resultOf(j), info = new Map();
  for (const x of r.asn_info || []) { const a = asnOf(x.asn); if (a) info.set(a, { cc: cc2(x.country_code), name: x.org_name || null }); }
  const out = [];
  for (const e of r.events || []) {
    const start = radarTs(e.min_ts || e.detected_ts), la = asnOf(e.leak_asn);
    if (e.id == null || !start) continue;
    out.push({ source: 'cf_leak', entity: 'leak/' + e.id, start_at: start, end_at: e.finished === false ? null : radarTs(e.max_ts), cc: (info.get(la) || {}).cc || null,
      name: (info.get(la) || {}).name || (la ? 'AS' + la : null), level: e.leak_type == null ? null : 'type ' + e.leak_type, score: e.prefix_count == null ? null : +e.prefix_count, datasource: 'BGP',
      detail: { leak_asn: la, leak_seg: (e.leak_seg || []).map(asnOf).filter(Boolean).slice(0, 8), prefix_count: +e.prefix_count || 0, peer_count: +e.peer_count || 0, origin_count: +e.origin_count || 0,
        leak_count: +e.leak_count || 0, ongoing: e.finished === false } });
  }
  return out;
}
// Top attack target locations: [{cc, name, share, rank}].
export function parseRadarTop(j) {
  const top = resultOf(j).top_0 || [];
  return top.map((x, i) => ({ cc: cc2(x.targetCountryAlpha2 || x.clientCountryAlpha2 || x.originCountryAlpha2), name: x.targetCountryName || x.clientCountryName || x.originCountryName || null,
    share: x.value == null ? null : Math.round(parseFloat(x.value) * 100) / 100, rank: x.rank == null ? i + 1 : +x.rank })).filter((x) => x.cc);
}
// A stored event as a document row.
export function radarRow(x, now = Date.now()) {
  const d = x.detail || {}, kind = { cf_outage: 'outage', cf_anomaly: 'anomaly', cf_hijack: 'hijack', cf_leak: 'leak' }[x.source];
  const end = x.end_at ? Date.parse(x.end_at) : null;
  const ongoing = d.ongoing != null ? !!d.ongoing && !end : !end || end > now - 900000;
  const asn = d.asn || d.hijacker_asn || d.leak_asn || null;
  const link = kind === 'outage' ? d.link || 'https://radar.cloudflare.com/outage-center' : kind === 'anomaly' ? (asn && x.datasource === 'AS' ? `https://radar.cloudflare.com/as${asn}` : x.cc ? `https://radar.cloudflare.com/traffic/${x.cc.toLowerCase()}` : 'https://radar.cloudflare.com/traffic')
    : radarAsUrl(asn);
  return { kind, id: x.entity, cc: x.cc || null, name: x.name || null, start_at: x.start_at, end_at: x.end_at || null, ongoing, level: x.level || null, score: x.score == null ? null : +x.score,
    signal: x.datasource || null, asn, cause: d.cause || null, scope: d.scope || null, locations: d.locations || null, victims: d.victim_asns || null, victim_countries: d.victim_countries || null,
    victim_names: d.victim_names || null, prefixes: d.prefixes || null, prefix_count: d.prefix_count == null ? null : d.prefix_count, peers: d.peer_count == null ? null : d.peer_count,
    tags: d.tags || null, status: d.status || null, link };
}
const radarHeaders = () => ({ accept: 'application/json', authorization: 'Bearer ' + ENV().CLOUDFLARE_RADAR_TOKEN });
export const RADAR_CALLS = (L = RADAR) => [
  ['outages', `annotations/outages?dateRange=${L.RANGE}&limit=${L.PAGE}&format=json`, parseRadarOutages],
  ['anomalies', `traffic_anomalies?dateRange=${L.RANGE}&limit=${L.PAGE}&format=json`, parseRadarAnomalies],
  ['hijacks', `bgp/hijacks/events?dateRange=${L.RANGE}&minConfidence=${L.HIJACK_MIN_CONF}&per_page=${L.PAGE}&sortBy=TIME&sortOrder=DESC&format=json`, parseRadarHijacks],
  ['leaks', `bgp/leaks/events?dateRange=${L.RANGE}&per_page=${L.LEAKS_TOP}&sortBy=PREFIXES&sortOrder=DESC&format=json`, parseRadarLeaks],
  ['l7_targets', `attacks/layer7/top/locations/target?dateRange=${L.RANGE}&limit=${L.TOP_N}&format=json`, parseRadarTop],
  ['l3_targets', `attacks/layer3/top/locations/target?dateRange=${L.RANGE}&limit=${L.TOP_N}&format=json`, parseRadarTop],
];
export async function jobRadar(opts = {}) {
  const t0 = Date.now(), L = { ...RADAR, ...(opts.radarLimits || {}) };
  const base = { source: 'Cloudflare Radar API: Outage Center annotations, traffic anomalies, BGP hijack and route leak events, attack target locations', attribution: L.ATTRIBUTION,
    attribution_url: L.ATTRIBUTION_URL, licence: L.LICENCE, window_days: L.KEEP_DAYS, hijack_min_confidence: L.HIJACK_MIN_CONF, served_from: 'store' };
  if (!ENV().CLOUDFLARE_RADAR_TOKEN) {
    const doc = { ...base, generated: new Date().toISOString(), configured: false, note: 'CLOUDFLARE_RADAR_TOKEN is not set in the collector environment; the job makes no request until it is.', count: 0, rows: [] };
    return { skipped: 'CLOUDFLARE_RADAR_TOKEN not set', published: await putDoc('radar', doc), ms: Date.now() - t0 };
  }
  // Two at a time: the six reads take a few seconds, and Radar's limit (1,200 requests in five minutes) is far off.
  const got = await pool(RADAR_CALLS(L), 2, async ([id, path, parse]) => {
    const r = await get(L.BASE + path, { as: 'json', timeout: 25000, headers: radarHeaders() });
    const okj = r.ok && r.json && r.json.success !== false;
    const errs = r.json && Array.isArray(r.json.errors) ? r.json.errors.map((e) => e && (e.message || e.code)).filter(Boolean).join('; ') : '';
    let items = [];
    if (okj) { try { items = parse(r.json); } catch (e) { return { id, ok: false, status: r.status, error: 'unreadable answer: ' + String(e.message || e).slice(0, 120), items: [] }; } }
    return { id, ok: okj, status: r.status, error: okj ? null : (errs || r.error || `HTTP ${r.status}`).slice(0, 200), items, total: r.json && r.json.result_info ? r.json.result_info.total_count ?? null : null };
  });
  const sources = got.map((g) => ({ kind: 'source', id: g.id, ok: g.ok, status: g.status, items: g.items.length, total: g.total, note: g.error }));
  if (!got.some((g) => g.ok)) {
    const refused = got.every((g) => g.status === 401 || g.status === 403);
    throw new Error((refused ? 'Cloudflare refused the token (HTTP ' + got[0].status + '): check that CLOUDFLARE_RADAR_TOKEN is current and carries Account > Radar > Read. ' : 'no Radar read succeeded: ')
      + got.map((g) => `${g.id} ${g.error}`).join('; '));
  }
  const events = got.filter((g) => !/_targets$/.test(g.id)).flatMap((g) => g.items);
  const uniq = [...new Map(events.map((e) => [e.source + '|' + e.entity + '|' + e.start_at, e])).values()];
  if (uniq.length) {
    await sql(`INSERT INTO ti.disruption (source, entity, start_at, end_at, cc, name, level, score, datasource, detail, last_obs)
      SELECT source, entity, start_at, end_at, cc, name, level, score, datasource, detail, now()
      FROM jsonb_to_recordset($1::jsonb) AS x(source text, entity text, start_at timestamptz, end_at timestamptz, cc text, name text, level text, score real, datasource text, detail jsonb)
      ON CONFLICT (source, entity, start_at) DO UPDATE SET end_at = EXCLUDED.end_at, cc = EXCLUDED.cc, name = EXCLUDED.name, level = EXCLUDED.level, score = EXCLUDED.score,
        datasource = EXCLUDED.datasource, detail = EXCLUDED.detail, last_obs = now()`, [uniq]);
  }
  const held = await sql(`SELECT source, entity, start_at, end_at, cc, name, level, score, datasource, detail FROM ti.disruption
    WHERE source IN ('cf_outage', 'cf_anomaly', 'cf_hijack', 'cf_leak') AND coalesce(end_at, last_obs) > now() - make_interval(days => $1) ORDER BY start_at DESC LIMIT $2`, [L.KEEP_DAYS, L.MAX_ROWS]);
  const rows = held.map((x) => radarRow({ ...x, start_at: new Date(x.start_at).toISOString(), end_at: x.end_at ? new Date(x.end_at).toISOString() : null }));
  const targets = [];
  for (const g of got.filter((x) => /_targets$/.test(x.id))) for (const t of g.items) targets.push({ kind: 'target', layer: g.id === 'l7_targets' ? 'L7' : 'L3', ...t });
  const count = (k) => rows.filter((r) => r.kind === k).length;
  const doc = { ...base, generated: new Date().toISOString(), configured: true,
    counts: { outages: count('outage'), anomalies: count('anomaly'), hijacks: count('hijack'), leaks: count('leak'), ongoing: rows.filter((r) => r.ongoing).length },
    count: rows.length, rows: [...sources, ...rows, ...targets] };
  return { read: uniq.length, rows: rows.length, targets: targets.length, failed: sources.filter((s) => !s.ok).map((s) => s.id), published: await putDoc('radar', doc), ms: Date.now() - t0 };
}
