// Offline test of the GPS interference job (neon/parts/37z-gpsjam.mjs): tar reader (long names, pax headers, skipped files),
// gzip trace files, NACp aggregation (ground points ignored, one aircraft subtracted, 10-aircraft floor), levels, the
// release URLs, prod to staging fallback, the completeness check, hold-last-good, and the document's licence fields.
// node test/gpsjam_test.mjs <repository root>   (after python3 pipeline/collector_build.py .)
import zlib from 'node:zlib';
import path from 'node:path';
import assert from 'node:assert/strict';

const ROOT = path.resolve(process.argv[2] || '.');
const M = await import(path.join(ROOT, 'neon', 'collector.mjs'));
let pass = 0;
const ok = (c, m) => { assert.ok(c, m); pass++; };

// ---- tar builder
const oct = (n, len) => Buffer.from(n.toString(8).padStart(len - 1, '0') + '\0');
function header(name, size, type = '0') {
  const h = Buffer.alloc(512);
  h.write(name.slice(0, 100), 0); oct(0o644, 8).copy(h, 100); oct(0, 8).copy(h, 108); oct(0, 8).copy(h, 116); oct(size, 12).copy(h, 124); oct(0, 12).copy(h, 136);
  h.write('        ', 148); h.write(type, 156); h.write('ustar\0', 257); h.write('00', 263);
  let sum = 0; for (const b of h) sum += b; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
  return h;
}
const entry = (name, data, type = '0') => Buffer.concat([header(name, data.length, type), data, Buffer.alloc((512 - (data.length % 512)) % 512)]);
const tar = (...es) => Buffer.concat([...es, Buffer.alloc(1024)]);
const pt = (lat, lon, nacp, alt = 30000) => [0, lat, lon, alt, 400, 90, 0, 0, nacp == null ? null : { nac_p: nacp }];
const trace = (icao, pts) => zlib.gzipSync(Buffer.from(JSON.stringify({ icao, timestamp: 1767052800, trace: pts })));
async function* chunked(buf, n = 700) { for (let i = 0; i < buf.length; i += n) yield buf.subarray(i, i + n); }

// ---- tar reader
const long = 'traces/ab/' + 'x'.repeat(130) + '.json';
const t1 = tar(entry('heatmap/00.bin.ttf', Buffer.from('noise')), entry('traces/00/trace_full_aaa.json', Buffer.from('{}')), entry('./@LongLink', Buffer.from(long + '\0'), 'L'),
  entry('trunc', Buffer.from('{"icao":"l"}')), entry('traces/00/trace_recent_aaa.json', Buffer.from('{}')));
const got = [];
for await (const f of M.tarFiles(chunked(t1), M.isTraceFile)) got.push(f.name);
ok(got.length === 2 && got[0] === 'traces/00/trace_full_aaa.json' && got[1] === long, 'tar reader: names, long name, skips noise and trace_recent: ' + got.map((x) => x.length));
const pax = tar(entry('PaxHeader', Buffer.from('30 path=traces/zz/trace_full_q.json\n'), 'x'), entry('short', Buffer.from('{}')));
const g2 = []; for await (const f of M.tarFiles(chunked(pax, 513), M.isTraceFile)) g2.push(f.name);
ok(g2.join() === 'traces/zz/trace_full_q.json', 'tar reader: pax path');
ok(M.isTraceFile('traces/ab/trace_full_1.json') && !M.isTraceFile('heatmap/1.json') && !M.isTraceFile('traces/ab/trace_recent_1.json'), 'trace file filter');

// ---- aggregation
const agg = M.newGpsAgg();
// cell A (lat 30, lon 40): 12 aircraft, 3 with bad NACp; cell B (31,40): 12 aircraft, 1 bad (one subtracted -> low); cell C: 9 aircraft only.
for (let i = 0; i < 12; i++) M.addGpsFile(agg, trace('a' + i, [pt(30.5, 40.5, 8), pt(30.6, 40.4, i < 3 ? 2 : 9)]));
for (let i = 0; i < 12; i++) M.addGpsFile(agg, trace('b' + i, [pt(31.5, 40.5, i === 0 ? 0 : 8)]));
for (let i = 0; i < 9; i++) M.addGpsFile(agg, trace('c' + i, [pt(10.5, 10.5, 1)]));
M.addGpsFile(agg, trace('g', [pt(30.5, 40.5, 0, 'ground'), pt(30.5, 40.5, null), pt(30.5, 40.5, 0, 4000)]));   // ground, no-detail and low-altitude points are ignored, but the file counts
for (let i = 0; i < 12; i++) M.addGpsFile(agg, trace('d' + i, [pt(25.5, -80.5, 0, 2000), pt(25.5, -80.5, 9, 35000)]));   // an airport cell: brief NACp 0 on approach only
for (let i = 0; i < 12; i++) M.addGpsFile(agg, trace('f' + i, [pt(26.5, -80.5, i < 6 ? 0 : 9, 9999.5)]));   // just below the altitude floor
M.addGpsFile(agg, Buffer.from('not gzip not json'));
ok(agg.files === 59 && agg.unreadable === 1 && agg.parsed === 58, 'files counted, unreadable noted: ' + JSON.stringify({ f: agg.files, u: agg.unreadable }));
const rows = M.gpsRows(agg);
ok(rows.length === 3, 'a cell under 10 aircraft is not published: ' + rows.length);
const miami = rows.find((r) => r[0] === 25 && r[1] === -81);
ok(miami && miami[4] === 'low' && miami[3] === 0, 'low-altitude NACp 0 readings do not make an airport cell red: ' + (miami || []).join());
ok(!rows.find((r) => r[0] === 26), 'readings under 10,000 ft are ignored altogether');
const ca = rows.find((r) => r[0] === 30); ok(ca && ca.join() === '30,40,12,3,high', 'cell A is high: ' + (ca || []).join());
const cb = rows.find((r) => r[0] === 31); ok(cb && cb[4] === 'low', 'one bad aircraft is subtracted, cell B is low: ' + (cb || []).join());
ok(M.gpsLevel(100, 4) === 'medium' && M.gpsLevel(100, 3) === 'low' && M.gpsLevel(100, 12) === 'high' && M.gpsLevel(10, 0) === 'low', 'level thresholds');
ok(M.addGpsTrace(M.newGpsAgg(), { trace: [[0, 95, 0, 1000, 0, 0, 0, 0, { nac_p: 1 }], [0, 10, 200, 1000, 0, 0, 0, 0, { nac_p: 1 }]] }) === undefined, 'out-of-range coordinates do not throw');

// ---- urls
ok(M.gpsTag('2026-12-30', 'prod') === 'v2026.12.30-planes-readsb-prod-0', 'tag');
ok(M.gpsPartUrl('2026-12-30', 'prod', 1) === 'https://github.com/adsblol/globe_history_2026/releases/download/v2026.12.30-planes-readsb-prod-0/v2026.12.30-planes-readsb-prod-0.tar.ab', 'part url');
ok(M.gpsYesterday(new Date('2026-12-31T05:19:00Z')) === '2026-12-30', 'yesterday in UTC');

// ---- openGpsDump: parts joined, 404 handling
const calls = [];
const fakeFetch = (parts) => async (url) => {
  calls.push(url);
  const m = url.match(/\.tar\.(a[a-z])$/), k = m && m[1].charCodeAt(1) - 97;
  const body = parts[k];
  if (!body || url.includes('-prod-0') === false && parts.stagingOnly === false) return new Response('nope', { status: 404 });
  return new Response(body, { status: 200 });
};
const whole = tar(entry('traces/00/trace_full_a.json', trace('x', [pt(1.5, 1.5, 1)])), entry('traces/00/trace_full_b.json', trace('y', [pt(1.5, 1.5, 9)])));
const cut = 1300, p0 = whole.subarray(0, cut), p1 = whole.subarray(cut);
const s = await M.openGpsDump('2026-12-30', 'prod', fakeFetch([p0, p1]));
const names = []; for await (const f of M.tarFiles(s, M.isTraceFile)) names.push(f.name);
ok(names.length === 2 && calls.length === 2, 'a tar split across parts reads as one stream (the end marker stops it): ' + calls.length);
ok((await M.openGpsDump('2026-12-30', 'prod', async () => new Response('', { status: 404 }))) === null, 'missing first part gives null');
await assert.rejects(M.openGpsDump('2026-12-30', 'prod', async () => new Response('', { status: 500 })), /HTTP 500/); pass++;

// ---- job
M.GPS.MIN_FILES = 30;
const kv = new Map(), docs = {};
const deps = { kvGet: async (k) => kv.get(k) || null, kvPut: async (k, v) => { kv.set(k, v); }, putDoc: async (n, o) => { docs[n] = o; return { name: n }; } };
const mk = () => { const es = []; for (let i = 0; i < 35; i++) es.push(entry(`traces/${i % 4}/trace_full_${i}.json`, trace('j' + i, [pt(30.5, 40.5, i < 12 ? 3 : 8)]))); return tar(...es); };
const bigDump = mk();
const opened = [];
const openOk = async (day, kind) => { opened.push(kind); return kind === 'prod' ? null : chunked(bigDump, 4096); };
const r = await M.jobGpsjam({ ...deps, day: '2026-12-30', openDump: openOk });
ok(!r.run_failed && r.kind === 'staging' && opened.join() === 'prod,staging', 'prod missing, staging used: ' + JSON.stringify(opened));
const d = docs.gpsjam;
ok(d.day === '2026-12-30' && d.release.includes('staging') && d.counts.aircraft_files === 35 && d.counts.high === 1 && d.rows.length === 1, 'document: ' + JSON.stringify(d.counts));
ok(d.licence === 'ODbL-1.0' && /adsb\.lol/.test(d.attribution) && d.history.length === 1 && kv.get('gpsjam:meta').day === '2026-12-30', 'licence, attribution, history and state');
const again = await M.jobGpsjam({ ...deps, day: '2026-12-30', openDump: openOk });
ok(again.skipped === true, 'a published day is not read twice');
// A truncated dump keeps the last good document and fails the run.
const before = JSON.stringify(docs.gpsjam);
const tiny = tar(entry('traces/0/trace_full_1.json', trace('t', [pt(30.5, 40.5, 1)])));
const bad = await M.jobGpsjam({ ...deps, day: '2026-12-31', openDump: async () => chunked(tiny) });
ok(/no complete dump/.test(bad.run_failed) && JSON.stringify(docs.gpsjam) === before && kv.get('gpsjam:meta').day === '2026-12-30', 'a truncated dump holds the last good document: ' + bad.run_failed);
const none = await M.jobGpsjam({ ...deps, day: '2026-12-31', openDump: async () => null });
ok(/not published/.test(none.run_failed), 'not yet published fails the run with the reason');
// The schedule runs the job once a day at 05:19.
ok(M.plan(new Date('2026-12-31T05:19:00Z')).includes('gpsjam') && !M.plan(new Date('2026-12-31T06:19:00Z')).includes('gpsjam') && !M.plan(new Date('2026-12-31T05:04:00Z')).includes('gpsjam'), 'scheduled at 05:19 UTC only');
ok(M.GPS_TERMS.licence === 'ODbL-1.0', 'terms');
console.log(`PASS ${pass} checks (GPS interference job)`);
