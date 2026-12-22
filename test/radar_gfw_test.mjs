// Offline test of the Cloudflare Radar job (neon/parts/37s-radar.mjs) and the Global Fishing Watch job
// (neon/parts/37t-gfw.mjs): fixture answers shaped as each API documents them, real Postgres (PGlite) behind a fake Neon
// SQL endpoint, an in-memory bucket, no network. Covers the dormant state without a token, parsing (zoned and bare
// timestamps, location and network anomalies, hijacker and victim countries, leaks, attack targets), storage beside
// IODA rows and the update of an event that ended, a refused token, a partial failure, the GFW windows (recent days
// against the base, the data lag, vessel types, SAR dark share), events, the area rotation, a failed part keeping its
// last good result, the keyed health probes and the schedule.
// node test/radar_gfw_test.mjs <repository root>   (after python3 pipeline/collector_build.py .)
import { PGlite } from '@electric-sql/pglite';
import { pg_trgm } from '@electric-sql/pglite/contrib/pg_trgm';
import zlib from 'node:zlib';
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const ROOT = path.resolve(process.argv[2] || '.');
let pass = 0;
const ok = (c, m) => { assert.ok(c, m); pass++; };
const db = await PGlite.create({ extensions: { pg_trgm } });
await db.exec(fs.readFileSync(path.join(ROOT, 'neon', 'schema.sql'), 'utf8'));
const RAW = Object.fromEntries(Array.from({ length: 6000 }, (_, i) => [i, (v) => v]));
const runSql = async (q, params) => { const r = await db.query(q, params, { rowMode: 'array', parsers: RAW }); return { fields: r.fields, rows: r.rows }; };
process.env.DATABASE_URL = 'postgresql://ti_app:pw@ep-test-pooler.c-14.us-east-1.aws.neon.tech/threatintel?sslmode=require';
process.env.AWS_ENDPOINT_URL_S3 = 'https://br-test.storage.c-14.us-east-1.aws.neon.tech';
process.env.AWS_ACCESS_KEY_ID = 'nak_test'; process.env.AWS_SECRET_ACCESS_KEY = 'nsk_test';
delete process.env.CLOUDFLARE_RADAR_TOKEN; delete process.env.GFW_API_TOKEN;

const DAY = 86400000, now = Date.now();
const at = (d) => new Date(now - d * DAY).toISOString();
const bare = (d) => at(d).slice(0, 19); // Radar sometimes omits the zone
const ymd = (d) => new Date(now - d * DAY).toISOString().slice(0, 10);

// ---------------------------------------------------------------- Radar fixtures
let OUTAGES = [
  { id: 'ann-1', dataSource: 'ALL', description: 'Nationwide power outage', scope: 'Country', startDate: at(1), endDate: null, locations: ['PK'], locationsDetails: [{ code: 'PK', name: 'Pakistan' }],
    asns: [17557], asnsDetails: [{ asn: '17557', name: 'PKTELECOM-AS-PK' }], eventType: 'OUTAGE', linkedUrl: 'https://example.org/report', outage: { outageCause: 'POWER_OUTAGE', outageType: 'NATIONWIDE' } },
  { id: 'ann-2', dataSource: 'ALL', description: 'Government-directed shutdown', startDate: at(3), endDate: at(2.5), locations: ['IR'], outage: { outageCause: 'GOVERNMENT_DIRECTED', outageType: 'REGIONAL' } },
];
const ANOM = [
  { uuid: 'u-1', type: 'LOCATION', status: 'VERIFIED', startDate: bare(0.5), endDate: null, locationDetails: { code: 'SY', name: 'Syria' }, visibleInDataSources: ['HTTP'] },
  { uuid: 'u-2', type: 'AS', status: 'UNVERIFIED', startDate: at(2), endDate: at(1.8), asnDetails: { asn: '64499', name: 'EXAMPLE-NET', locations: { code: 'VE', name: 'Venezuela' } } },
];
const HIJ = { asn_info: [{ asn: 64500, country_code: 'RU', org_name: 'Hijacker Net' }, { asn: 13335, country_code: 'US', org_name: 'Cloudflare' }],
  events: [{ id: 101, hijacker_asn: 64500, victim_asns: [13335], prefixes: ['1.1.1.0/24'], confidence_score: 9, tags: [{ name: 'origin_mismatch', score: 3 }], min_hijack_ts: bare(2), max_hijack_ts: bare(1.9),
    duration: 3600, is_stale: false, on_going_count: 0, hijack_msgs_count: 40 }] };
const LEAK = { asn_info: [{ asn: 64511, country_code: 'BR', org_name: 'Leaky Transit' }],
  events: [{ id: 55, leak_asn: 64511, leak_seg: [64496, 64511, 64497], leak_type: 1, detected_ts: at(3), min_ts: at(3), max_ts: at(2.9), finished: true, leak_count: 10, peer_count: 30, prefix_count: 1200, origin_count: 40 }] };
const TOP = (a) => ({ top_0: [{ targetCountryAlpha2: 'US', targetCountryName: 'United States', value: a, rank: 1 }, { targetCountryAlpha2: 'UA', targetCountryName: 'Ukraine', value: '7.13', rank: 2 }] });
let RADAR_FAIL = null; // null | 'all401' | 'hijacks500'

// ---------------------------------------------------------------- GFW fixtures: 42 days, the last 4 not yet published
const LAG = 4, SPAN = 42;
const presence = () => {
  const out = [];
  for (let d = LAG; d <= SPAN; d++) {
    const recent = d < LAG + 7;
    out.push({ date: ymd(d), vessel_type: 'tanker', hours: recent ? 50 : 100, vesselIDs: recent ? 3 : 5 }, { date: ymd(d), vessel_type: 'cargo', hours: 200, vesselIDs: 9 });
  }
  return { total: 1, entries: [{ 'public-global-presence:v3.0': out }] };
};
const sar = (n) => ({ entries: [{ 'public-global-sar-presence:v3.0': Array.from({ length: 14 }, (_, i) => ({ date: ymd(5 + i * 3), detections: n })) }] });
const GAP = { id: 'gap-1', type: 'gap', start: at(3), end: at(2.5), position: { lat: 26.123, lon: 56.456 }, vessel: { id: 'v-1', name: 'SEA STAR', ssvid: '123456789', flag: 'PAN', type: 'tanker' },
  gap: { distanceKm: 80.44, durationHours: 12, intentionalDisabling: true } };
const LOI = { id: 'loi-1', type: 'loitering', start: at(5), end: at(4.9), position: { lat: 12.6, lon: 43.4 }, vessel: { name: 'CARRIER ONE', flag: 'LBR', type: 'carrier' } };
let GFW_FAIL = null; // null | 'all401' | 'presence500:CP-HRM'

const bucket = new Map(), calls = [];
const resp = (status, body) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url), h = Object.fromEntries(Object.entries(opts.headers || {}).map(([k, v]) => [k.toLowerCase(), v]));
  if (u === 'https://api.c-14.us-east-1.aws.neon.tech/sql') {
    const body = JSON.parse(opts.body);
    try {
      if (body.queries) { await db.exec('BEGIN'); try { const results = []; for (const q of body.queries) results.push(await runSql(q.query, q.params)); await db.exec('COMMIT'); return resp(200, { results }); } catch (e) { await db.exec('ROLLBACK'); throw e; } }
      return resp(200, await runSql(body.query, body.params));
    } catch (e) { return resp(400, { message: e.message }); }
  }
  if (u.startsWith(process.env.AWS_ENDPOINT_URL_S3 + '/')) {
    const key = decodeURIComponent(new URL(u).pathname.slice(1));
    if (opts.method === 'PUT') { bucket.set(key, Buffer.from(opts.body)); return resp(200, ''); }
    return bucket.has(key) ? resp(200, bucket.get(key)) : resp(404, 'NoSuchKey');
  }
  calls.push({ u, h, body: opts.body, method: opts.method || 'GET' });
  if (u.startsWith('https://api.cloudflare.com/client/v4/radar/')) {
    if (RADAR_FAIL === 'all401') return resp(401, { success: false, errors: [{ code: 10000, message: 'Authentication error' }] });
    const p = u.slice('https://api.cloudflare.com/client/v4/radar/'.length);
    if (p.startsWith('annotations/outages')) return resp(200, { success: true, result: { annotations: OUTAGES } });
    if (p.startsWith('traffic_anomalies')) return resp(200, { success: true, result: { trafficAnomalies: ANOM } });
    if (p.startsWith('bgp/hijacks/events')) return RADAR_FAIL === 'hijacks500' ? resp(500, { success: false, errors: [{ message: 'internal' }] }) : resp(200, { success: true, result: HIJ, result_info: { total_count: 1 } });
    if (p.startsWith('bgp/leaks/events')) return resp(200, { success: true, result: LEAK, result_info: { total_count: 1 } });
    if (p.startsWith('attacks/layer7/top/locations/target')) return resp(200, { success: true, result: TOP('22.5') });
    if (p.startsWith('attacks/layer3/top/locations/target')) return resp(200, { success: true, result: TOP('31.01') });
  }
  if (u.startsWith('https://gateway.api.globalfishingwatch.org/v3/')) {
    if (GFW_FAIL === 'all401') return resp(401, { message: 'Unauthorized' });
    const body = opts.body ? JSON.parse(opts.body) : {};
    const ring = (body.geojson || body.geometry || {}).coordinates;
    if (u.includes('4wings/report')) {
      if (GFW_FAIL && GFW_FAIL.startsWith('presence500') && u.includes('public-global-presence') && JSON.stringify(ring) === JSON.stringify([[[55, 25], [57.8, 25], [57.8, 27.3], [55, 27.3], [55, 25]]])) return resp(500, { message: 'report failed' });
      if (u.includes('public-global-presence')) return resp(200, presence());
      if (u.includes('sar-presence')) return resp(200, u.includes('matched%3D') ? sar(6) : sar(30));
    }
    if (u.includes('/v3/events?')) {
      if (body.datasets[0].startsWith('public-global-gaps-events')) return resp(200, { entries: [GAP], total: 7, limit: 20, offset: 0, nextOffset: null, metadata: {} });
      if (body.datasets[0].startsWith('public-global-loitering-events')) return resp(200, { entries: [LOI], total: 3, limit: 5, offset: 0, nextOffset: null, metadata: {} });
    }
  }
  throw new Error('unexpected network request ' + u);
};
const M = await import(path.join(ROOT, 'neon', 'collector.mjs'));
const doc = (n) => JSON.parse(zlib.gunzipSync(bucket.get(`ti-docs/docs/${n}.json.gz`)).toString());
const q = async (s, p = []) => (await db.query(s, p)).rows;

// ---------------------------------------------------------------- pure pieces
ok(M.radarTs('2026-11-28T10:00:00') === '2026-11-28T10:00:00.000Z' && M.radarTs('2026-11-28T10:00:00Z') === '2026-11-28T10:00:00.000Z' && M.radarTs('2026-11-28 10:00:00+02:00') === '2026-11-28T08:00:00.000Z'
  && M.radarTs('') === null && M.radarTs('nonsense') === null, 'Radar timestamps: bare ones are UTC');
{
  const o = M.parseRadarOutages({ result: { annotations: OUTAGES } });
  ok(o.length === 2 && o[0].cc === 'PK' && o[0].detail.cause === 'POWER_OUTAGE' && o[0].detail.asns[0].asn === 17557 && o[0].end_at === null, 'outage annotations ' + JSON.stringify(o[0]));
  const a = M.parseRadarAnomalies({ result: { trafficAnomalies: ANOM } });
  ok(a[0].cc === 'SY' && a[0].datasource === 'LOCATION' && a[1].cc === 'VE' && a[1].name === 'EXAMPLE-NET' && a[1].detail.asn === 64499, 'anomalies: a location and a network with its country');
  const hj = M.parseRadarHijacks({ result: HIJ });
  ok(hj[0].cc === 'RU' && hj[0].level === 'high' && hj[0].detail.victim_countries.join() === 'US' && hj[0].detail.tags.join() === 'origin_mismatch' && hj[0].end_at, 'hijacks: hijacker and victim countries');
  const lk = M.parseRadarLeaks({ result: LEAK });
  ok(lk[0].cc === 'BR' && lk[0].score === 1200 && lk[0].detail.leak_seg.length === 3, 'leaks');
  const t = M.parseRadarTop({ result: TOP('22.5') });
  ok(t[0].cc === 'US' && t[0].share === 22.5 && t[1].rank === 2, 'attack targets');
  const row = M.radarRow({ ...hj[0], start_at: hj[0].start_at });
  ok(row.kind === 'hijack' && row.link === 'https://radar.cloudflare.com/routing/as64500' && row.ongoing === false, 'hijack row links the hijacker on Radar');
}
{
  const p = M.parse4Wings(presence(), 'vessel_type');
  const s = M.presenceSummary(p);
  ok(s.through === ymd(LAG), 'the recent window ends on the last day GFW has published, not today ' + s.through);
  ok(s.by_type.tanker.change === -50 && s.by_type.cargo.change === 0 && s.total.recent === 250 && s.total.base === 300, 'daily means and change by vessel type ' + JSON.stringify(s));
  ok(s.total.vessels === 12 && s.total.vessels_base === 14, 'vessels a day');
  const sr = M.sarSummary(M.parse4Wings(sar(30)), M.parse4Wings(sar(6)));
  ok(sr.dark_share === 20 && sr.through === ymd(5), 'SAR: dark share and its own last day');
  ok(M.windows(new Map()) === null && M.presenceSummary({ days: new Map(), items: 0 }).through === null, 'nothing held: no window');
  const poly = M.gfwPolygon([1, 2, 3, 4]).coordinates[0];
  ok(poly.length === 5 && JSON.stringify(poly[0]) === JSON.stringify(poly[4]), 'closed polygon ring');
  const areas = M.gfwAreas();
  ok(areas.length === 18 && areas.filter((a) => a.type === 'chokepoint').length === 8 && areas.some((a) => a.id === 'SEA-HRM' && a.theater_id === 'T-HRM'), 'eight chokepoints and the ten theater seas');
  const ev = M.gfwEvent(GAP, areas[0]);
  ok(ev.kind === 'gap' && ev.hours === 12 && ev.flag === 'PAN' && ev.lat === 26.12 && ev.distance_km === 80.4, 'gap event row');
}

// ---------------------------------------------------------------- dormant without tokens
{
  const n0 = calls.length;
  const r = await M.runJob('radar'), g = await M.runJob('gfw');
  ok(r.ok && g.ok && calls.length === n0, 'no token: both jobs succeed without a request ' + JSON.stringify([r, g]).slice(0, 300));
  ok(doc('radar').configured === false && doc('gfw').configured === false && /CLOUDFLARE_RADAR_TOKEN/.test(doc('radar').note), 'documents say the token is missing');
  ok(!M.activeProbes().some((p) => p[0] === 'cloudflare_radar' || p[0] === 'gfw'), 'keyed probes are left out of the health check without their tokens');
}

// ---------------------------------------------------------------- Radar with a token
process.env.CLOUDFLARE_RADAR_TOKEN = 'cf-test-token-0001';
await db.query(`INSERT INTO ti.disruption (source, entity, start_at, cc, level) VALUES ('ioda', 'country/IR/bgp', now() - interval '1 day', 'IR', 'critical')`);
{
  const r = await M.runJob('radar');
  ok(r.ok, 'radar run ' + JSON.stringify(r).slice(0, 400));
  const cf = calls.filter((c) => c.u.startsWith('https://api.cloudflare.com/'));
  ok(cf.length === 6 && cf.every((c) => c.h.authorization === 'Bearer cf-test-token-0001'), 'six reads, each with the bearer token');
  ok(cf.some((c) => /bgp\/hijacks\/events\?.*minConfidence=8/.test(c.u)) && cf.some((c) => /bgp\/leaks\/events\?.*sortBy=PREFIXES/.test(c.u)), 'high-confidence hijacks, largest leaks');
  const d = doc('radar');
  ok(d.configured && d.counts.outages === 2 && d.counts.anomalies === 2 && d.counts.hijacks === 1 && d.counts.leaks === 1, 'counts ' + JSON.stringify(d.counts));
  ok(d.rows.filter((x) => x.kind === 'target').length === 4 && d.rows.filter((x) => x.kind === 'source').every((x) => x.ok), 'targets and sources');
  ok(d.attribution === 'Cloudflare Radar' && d.licence === 'CC BY-NC 4.0', 'attribution and licence in the document');
  const ongoing = d.rows.find((x) => x.id === 'annotation/ann-1');
  ok(ongoing.ongoing === true && ongoing.cause === 'POWER_OUTAGE' && ongoing.link === 'https://example.org/report', 'an outage without an end is ongoing');
  const an = d.rows.find((x) => x.id === 'anomaly/u-1');
  ok(an.start_at === new Date(bare(0.5) + 'Z').toISOString() && an.link === 'https://radar.cloudflare.com/traffic/sy', 'bare timestamp stored as UTC; location link');
  ok(!JSON.stringify(d).includes('cf-test-token-0001'), 'the token is not in the document');
  const st = await q(`SELECT source, count(*)::int AS n FROM ti.disruption GROUP BY 1 ORDER BY 1`);
  ok(JSON.stringify(st.map((x) => [x.source, x.n])) === JSON.stringify([['cf_anomaly', 2], ['cf_hijack', 1], ['cf_leak', 1], ['cf_outage', 2], ['ioda', 1]]), 'stored beside IODA ' + JSON.stringify(st));
}
{
  // The ongoing outage ends; the next run updates its row in place.
  OUTAGES = OUTAGES.map((o) => (o.id === 'ann-1' ? { ...o, endDate: at(0.1) } : o));
  const r = await M.runJob('radar');
  const row = (await q(`SELECT end_at FROM ti.disruption WHERE source = 'cf_outage' AND entity = 'annotation/ann-1'`))[0];
  ok(r.ok && row.end_at && doc('radar').rows.find((x) => x.id === 'annotation/ann-1').ongoing === false, 'an ended outage is updated, not duplicated');
  ok((await q(`SELECT count(*)::int AS n FROM ti.disruption WHERE source = 'cf_outage'`))[0].n === 2, 'still two outage rows');
}
{
  RADAR_FAIL = 'hijacks500';
  const r = await M.runJob('radar');
  ok(r.ok && r.failed.join() === 'hijacks' && doc('radar').rows.find((x) => x.kind === 'source' && x.id === 'hijacks').ok === false, 'one failed read: the run succeeds and names it');
  ok(doc('radar').counts.hijacks === 1, 'the hijack held from the earlier run stays in the document');
  RADAR_FAIL = 'all401';
  const r2 = await M.runJob('radar');
  ok(!r2.ok && /refused the token/.test(r2.error) && /Account > Radar > Read/.test(r2.error), 'a refused token fails the run with the remedy ' + JSON.stringify(r2).slice(0, 300));
  RADAR_FAIL = null;
  ok(M.activeProbes().some((p) => p[0] === 'cloudflare_radar') && !M.activeProbes().some((p) => p[0] === 'gfw'), 'the Radar probe joins the health check with its token');
}

// ---------------------------------------------------------------- GFW with a token
process.env.GFW_API_TOKEN = 'gfw-test-token-0001';
{
  const n0 = calls.length;
  const r = await M.runJob('gfw');
  ok(r.ok && r.read === 18 && r.failed === 0, 'first run reads all eighteen areas ' + JSON.stringify(r).slice(0, 300));
  const g = calls.slice(n0).filter((c) => c.u.startsWith('https://gateway.api.globalfishingwatch.org/'));
  ok(g.length === 18 * 5 && g.every((c) => c.method === 'POST' && c.h.authorization === 'Bearer gfw-test-token-0001'), 'five POST reads per area with the bearer token');
  ok(g.filter((c) => c.u.includes('public-global-presence')).every((c) => /group-by=VESSEL_TYPE/.test(c.u) && /spatial-aggregation=true/.test(c.u) && JSON.parse(c.body).geojson.type === 'Polygon'), 'presence by vessel type over the area polygon');
  ok(g.filter((c) => c.u.includes('/v3/events?')).some((c) => JSON.parse(c.body).gapIntentionalDisabling === true), 'gaps filtered to likely intentional disabling');
  const d = doc('gfw');
  const hrm = d.rows.find((x) => x.kind === 'area' && x.id === 'CP-HRM');
  ok(d.configured && d.attribution === 'Powered by Global Fishing Watch.' && /non-commercial/.test(d.licence), 'attribution and licence');
  ok(hrm.tanker_change === -50 && hrm.cargo_change === 0 && hrm.through === ymd(LAG) && hrm.dark_share === 20 && hrm.gaps_14d === 7 && hrm.loiter_14d === 3 && !hrm.error, 'area row ' + JSON.stringify(hrm));
  ok(d.rows.filter((x) => x.kind === 'gap').length === 18 && d.rows.filter((x) => x.kind === 'loiter').length === 18, 'events kept per area');
  ok(!JSON.stringify(d).includes('gfw-test-token-0001'), 'the token is not in the document');
}
{
  const n0 = calls.length;
  const r = await M.runJob('gfw');
  ok(r.ok && r.read === 0 && calls.length === n0 && doc('gfw').rows.filter((x) => x.kind === 'area' && x.hours_7d != null).length === 18, 'second run the same day: nothing due, the document still full');
}
{
  GFW_FAIL = 'presence500:CP-HRM';
  const r = await M.runJob('gfw', { gfwLimits: { REFRESH_H: 0 } });
  const hrm = doc('gfw').rows.find((x) => x.kind === 'area' && x.id === 'CP-HRM');
  ok(r.ok && hrm.tanker_change === -50 && /presence: report failed/.test(hrm.error) && hrm.gaps_14d === 7, 'a failed part keeps its last good result and says why ' + JSON.stringify(hrm).slice(0, 300));
  GFW_FAIL = 'all401';
  const r2 = await M.runJob('gfw', { gfwLimits: { REFRESH_H: 0 } });
  ok(!r2.ok && /refused the token/.test(r2.error), 'a refused token fails the run');
  GFW_FAIL = null;
  ok(M.activeProbes().some((p) => p[0] === 'gfw'), 'the GFW probe joins the health check with its token');
}
{
  // Rotation: the stalest area is read first when the budget allows only some.
  await db.query(`UPDATE ti.kv SET v = jsonb_set(v, '{at}', to_jsonb((now() - interval '2 days')::text)) WHERE k = 'gfw:area:CP-PAN'`);
  const n0 = calls.length;
  const r = await M.runJob('gfw');
  const g = calls.slice(n0).filter((c) => c.u.includes('public-global-presence'));
  ok(r.ok && r.due === 1 && g.length === 1 && JSON.parse(g[0].body).geojson.coordinates[0][0][0] === -80.4, 'only the area past its refresh is read');
}

// ---------------------------------------------------------------- schedule
const P = (iso) => M.plan(new Date(iso));
ok(P('2026-11-29T10:34:00Z').includes('radar') && P('2026-11-29T11:34:00Z').includes('radar') && !P('2026-11-29T10:04:00Z').includes('radar') && !P('2026-11-29T10:49:00Z').includes('radar'), 'Radar hourly at :34');
ok(P('2026-11-29T11:34:00Z').includes('gfw') && !P('2026-11-29T10:34:00Z').includes('gfw') && !P('2026-11-29T11:19:00Z').includes('gfw'), 'GFW every second hour at :34');
// KTI_DUMP_DOCS=<dir>: write both documents as saved live answers for test/e2e.mjs --live <dir>.
if (process.env.KTI_DUMP_DOCS) for (const [id, n] of [['live_radar', 'radar'], ['live_gfw', 'gfw']]) fs.writeFileSync(path.join(process.env.KTI_DUMP_DOCS, id + '.json'), JSON.stringify({ status: 200, text: JSON.stringify({ ...doc(n), age_min: 5 }) }));
console.log(`PASS ${pass} checks (Cloudflare Radar and Global Fishing Watch)`);
