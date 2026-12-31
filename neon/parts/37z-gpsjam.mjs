// ---------------------------------------------------------------- GPS interference map (adsb.lol traces), daily
// Where aircraft report poor navigation accuracy, computed by us from adsb.lol's daily whole-sky dump (readsb trace files,
// ODbL 1.0; credit "Contains information from adsb.lol"). Nothing is taken from GPSJam, whose files carry no reuse terms;
// only the method it publishes is followed: the share of aircraft with a poor NACp reading in an area, with one aircraft
// taken off the bad count so a single faulty transponder does not light a cell.
//   * One release a day on github.com/adsblol/globe_history_2026, built at about 03:30 UTC for the day before:
//     tag v<YYYY.MM.DD>-planes-readsb-prod-0 (staging when prod was down), the tar split in 2 GB parts .tar.aa, .tar.ab ...
//     About 3.2 GiB a day. The job streams it (download, tar, gunzip, parse) and keeps nothing on disk: only the cell counts.
//   * A trace point carries nac_p in its detail object (index 8) on some points only; an aircraft counts in a cell when it
//     has at least one reading there at 10,000 ft or higher, and as bad when any of those readings is below 7. NACp 7 and up
//     is better than 0.5 nautical miles. Readings on the ground and below 10,000 ft are ignored: on a real dump (30 December
//     2026) takeoff and approach readings of NACp 0 made every big airport cell red (Miami 34 %, Atlanta, Phoenix, New York),
//     and at 10,000 ft and above those cells hold 0 to 6 bad aircraft while the Baltic, Moscow, Black Sea, Gulf and Ankara cells stay red.
//   * Cells are 1 degree of latitude by 1 degree of longitude; a cell is shown when at least 10 aircraft reported in it.
//     Level: high above 10 % bad, medium above 2 %, otherwise low.
// A new day replaces the published document only when its dump looks complete (GPS.MIN_AIRCRAFT aircraft files);
// otherwise the last good document stays and the run fails with the reason.
export const GPS = {
  BASE: 'https://github.com/adsblol/globe_history_2026/releases/download', KINDS: ['prod', 'staging'], MAX_PARTS: 8,
  CELL_DEG: 1, MIN_AIRCRAFT: 10, BAD_BELOW: 7, MIN_ALT_FT: 10000, HIGH: 0.10, MEDIUM: 0.02, MIN_FILES: 20000, KEEP_DAYS: 30, BUDGET_MS: 50 * 60 * 1000,
};
export const GPS_TERMS = {
  licence: 'ODbL-1.0', licence_url: 'https://opendatacommons.org/licenses/odbl/1-0/', attribution: 'Contains information from adsb.lol, made available under the ODbL 1.0',
  attribution_url: 'https://www.adsb.lol/', method: 'Share of aircraft reporting NACp below 7 at 10,000 ft or higher per 1 degree cell, one aircraft subtracted, at least 10 aircraft; computed by this site, not copied from GPSJam',
};
export const gpsTag = (day, kind) => `v${String(day).replace(/-/g, '.')}-planes-readsb-${kind}-0`;
export const gpsPartUrl = (day, kind, i) => { const tag = gpsTag(day, kind); return `${GPS.BASE}/${tag}/${tag}.tar.${String.fromCharCode(97, 97 + i)}`; };
export const gpsYesterday = (now = new Date()) => new Date(now.getTime() - 86400000).toISOString().slice(0, 10);

// ---------------------------------------------------------------- dump stream and tar reader
// Concatenated parts as one byte stream. A first part that is missing (404) gives null; a later missing part ends the
// stream; any other failure throws.
export async function openGpsDump(day, kind, fetchFn = fetch, ua = 'threat-feeds-collector/1.0 (GPS interference layer, adsb.lol open data)') {
  const first = await fetchFn(gpsPartUrl(day, kind, 0), { headers: { 'user-agent': ua }, redirect: 'follow' });
  if (first.status === 404) return null;
  if (!first.ok) throw new Error(`adsb.lol dump ${kind} part a: HTTP ${first.status}`);
  return (async function* () {
    let r = first;
    for (let i = 0; i < GPS.MAX_PARTS; i++) {
      if (i) {
        r = await fetchFn(gpsPartUrl(day, kind, i), { headers: { 'user-agent': ua }, redirect: 'follow' });
        if (r.status === 404) return;
        if (!r.ok) throw new Error(`adsb.lol dump ${kind} part ${i}: HTTP ${r.status}`);
      }
      for await (const chunk of r.body) yield Buffer.from(chunk);
    }
  })();
}
class ByteReader {
  constructor(it) { this.it = it[Symbol.asyncIterator](); this.buf = Buffer.alloc(0); this.done = false; }
  async fill(n) {
    while (this.buf.length < n && !this.done) {
      const r = await this.it.next();
      if (r.done) { this.done = true; break; }
      this.buf = this.buf.length ? Buffer.concat([this.buf, r.value]) : r.value;
    }
  }
  async read(n) { await this.fill(n); const out = this.buf.subarray(0, n); this.buf = this.buf.subarray(n); return out; }
  async skip(n) {
    while (n > 0) {
      if (!this.buf.length) { await this.fill(1); if (!this.buf.length) return; }
      const k = Math.min(n, this.buf.length); this.buf = this.buf.subarray(k); n -= k;
    }
  }
}
const cstr = (b) => { const z = b.indexOf(0); return b.toString('utf8', 0, z < 0 ? b.length : z); };
// Regular files of a tar stream whose name passes `want`; everything else is skipped without being held in memory.
export async function* tarFiles(chunks, want = () => true) {
  const rd = new ByteReader(chunks);
  let longName = null, paxPath = null;
  for (;;) {
    const h = await rd.read(512);
    if (h.length < 512 || h.every((x) => x === 0)) return;
    let name = cstr(h.subarray(0, 100));
    if (h.toString('latin1', 257, 262) === 'ustar') { const pre = cstr(h.subarray(345, 500)); if (pre) name = pre + '/' + name; }
    const size = parseInt(cstr(h.subarray(124, 136)).trim() || '0', 8) || 0, type = String.fromCharCode(h[156] || 48), pad = (512 - (size % 512)) % 512;
    if (type === 'L' || type === 'x' || type === 'g') {
      const data = (await rd.read(size)).toString('utf8'); await rd.skip(pad);
      if (type === 'L') longName = cstr(Buffer.from(data));
      else if (type === 'x') { const m = data.match(/\d+ path=([^\n]*)\n/); if (m) paxPath = m[1]; }
      continue;
    }
    if (longName) { name = longName; longName = null; }
    if (paxPath) { name = paxPath; paxPath = null; }
    if ((type === '0' || type === '\0') && want(name)) { const data = await rd.read(size); await rd.skip(pad); yield { name, data }; }
    else await rd.skip(size + pad);
  }
}

// ---------------------------------------------------------------- aggregation
export const isTraceFile = (name) => /(^|\/)traces\//.test(name) && /\.json(\.gz)?$/.test(name) && !/trace_recent/.test(name);
export function newGpsAgg() { return { cells: new Map(), files: 0, parsed: 0, unreadable: 0, points: 0, readings: 0 }; }
// One aircraft's trace document ({icao, timestamp, trace: [[secs, lat, lon, alt, gs, track, flags, vrate, detail, ...]]}).
export function addGpsTrace(agg, doc) {
  agg.parsed++;
  const trace = doc && Array.isArray(doc.trace) ? doc.trace : [];
  const seen = new Map();
  for (const p of trace) {
    agg.points++;
    if (!Array.isArray(p) || typeof p[3] !== 'number' || p[3] < GPS.MIN_ALT_FT) continue;   // ground and low-altitude readings are ignored
    const d = p[8];
    if (!d || typeof d !== 'object' || !Number.isInteger(d.nac_p)) continue;
    const lat = +p[1], lon = +p[2];
    if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) continue;
    agg.readings++;
    const k = Math.floor(lat / GPS.CELL_DEG) + ',' + Math.floor(lon / GPS.CELL_DEG);
    if (d.nac_p < GPS.BAD_BELOW) seen.set(k, true); else if (!seen.has(k)) seen.set(k, false);
  }
  for (const [k, bad] of seen) {
    const c = agg.cells.get(k) || { n: 0, b: 0 };
    c.n++; if (bad) c.b++;
    agg.cells.set(k, c);
  }
}
export function addGpsFile(agg, data) {
  agg.files++;
  try {
    const raw = data[0] === 0x1f && data[1] === 0x8b ? gunzipSync(data) : data;
    addGpsTrace(agg, JSON.parse(raw.toString('utf8')));
  } catch { agg.unreadable++; }
}
export const gpsLevel = (n, b) => { const f = Math.max(0, b - 1) / n; return f > GPS.HIGH ? 'high' : f > GPS.MEDIUM ? 'medium' : 'low'; };
// The published rows: [lat, lon (south-west corner of the cell), aircraft, bad aircraft, level].
export function gpsRows(agg) {
  const rows = [];
  for (const [k, c] of agg.cells) {
    if (c.n < GPS.MIN_AIRCRAFT) continue;
    const [la, lo] = k.split(',').map(Number);
    rows.push([la * GPS.CELL_DEG, lo * GPS.CELL_DEG, c.n, c.b, gpsLevel(c.n, c.b)]);
  }
  rows.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  return rows;
}
export function gpsDoc({ day, kind, agg, history, generated = new Date().toISOString() }) {
  const rows = gpsRows(agg);
  const high = rows.filter((r) => r[4] === 'high').length, medium = rows.filter((r) => r[4] === 'medium').length;
  return { generated, day, release: gpsTag(day, kind), cell_deg: GPS.CELL_DEG, min_aircraft: GPS.MIN_AIRCRAFT, bad_nacp_below: GPS.BAD_BELOW, min_alt_ft: GPS.MIN_ALT_FT, levels: { high: GPS.HIGH, medium: GPS.MEDIUM },
    counts: { aircraft_files: agg.files, parsed: agg.parsed, unreadable: agg.unreadable, readings: agg.readings, cells_seen: agg.cells.size, cells_shown: rows.length, high, medium },
    rows, history: history || [], ...GPS_TERMS };
}

// ---------------------------------------------------------------- job
export async function jobGpsjam(opts = {}) {
  const t0 = Date.now(), day = opts.day || gpsYesterday();
  const get_ = opts.kvGet || kvGet, put_ = opts.kvPut || kvPut, pub = opts.putDoc || putDoc, open = opts.openDump || openGpsDump;
  const meta0 = (await get_('gpsjam:meta')) || {};
  if (meta0.day === day && !opts.force) return { skipped: true, reason: 'day ' + day + ' already published', ms: Date.now() - t0 };
  let agg = null, kind = null, tried = [];
  for (const k of GPS.KINDS) {
    const stream = await open(day, k);
    tried.push(k + (stream ? '' : ' (not published)'));
    if (!stream) continue;
    const a = newGpsAgg();
    for await (const f of tarFiles(stream, isTraceFile)) {
      addGpsFile(a, f.data);
      if (Date.now() - t0 > (opts.budgetMs || GPS.BUDGET_MS)) throw new Error('gpsjam: out of time after ' + a.files + ' files');
    }
    if (a.files >= GPS.MIN_FILES) { agg = a; kind = k; break; }
    tried[tried.length - 1] += ` (only ${a.files} aircraft files)`;
  }
  if (!agg) return { day, tried, run_failed: 'no complete dump for ' + day + ': ' + tried.join(', '), ms: Date.now() - t0 };
  const hist = ((await get_('gpsjam:history')) || []).filter((h) => h.day !== day);
  const doc0 = gpsDoc({ day, kind, agg });
  hist.push({ day, aircraft: agg.files, cells: doc0.counts.cells_shown, high: doc0.counts.high, medium: doc0.counts.medium });
  hist.sort((a, b) => (a.day < b.day ? -1 : 1));
  const history = hist.slice(-GPS.KEEP_DAYS);
  const doc = { ...doc0, history };
  await put_('gpsjam:history', history);
  await put_('gpsjam:meta', { day, kind, fetched_at: doc.generated, counts: doc.counts });
  return { day, kind, tried, counts: doc.counts, published: await pub('gpsjam', doc), ms: Date.now() - t0 };
}
