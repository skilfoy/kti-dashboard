// Maritime security (split from 37-intel.mjs, whose helpers it uses).
// ---------------------------------------------------------------- maritime security (G60)
// Public government sources, read in one job:
//   MARAD    U.S. Maritime Administration MSCI advisories: the advisories in force by region and threat, with effective
//            and expiry dates (maritime.dot.gov/msci-advisories; U.S. government work). The site's Akamai edge refused
//            the collector's cloud address with HTTP 403 on 22 October 2026; the job still asks and records the answer.
//   ASAM     NGA Maritime Safety Information Anti-Shipping Activity Messages: dated, positioned reports of hostile acts
//            against ships (msi.nga.mil; U.S. government work). On 22 October 2026 the API answered 404 to the query the
//            MSI web application itself builds, so the service appears withdrawn; the job keeps asking, and probe
//            nga_bundle reads the application's script for any new path.
//   NAVWARN  NGA broadcast navigational warnings in force (NAVAREA IV and XII, HYDROLANT, HYDROPAC, HYDROARC), sorted by
//            their wording into security categories and placed by the positions they give. On 22 October 2026 the list
//            held no warning issued after May 2024, so the staleness check below keeps it off the map. From November 2026
//            the whole MSI portal answered 503 with a maintenance page; while the API does not answer, the job reads the
//            same warnings from NGA's daily memoranda (one plain-text file per area, linked from that page).
//   UKMTO    its incident page sits behind a Cloudflare rule that refused the collector's address with HTTP 403 on
//            22 October 2026; the job still asks and records the answer, so a lifted block shows up in the document.
// Blocked sources are recorded as refused; the job sends its ordinary request and nothing meant to get around a block.
export const MARAD_URL = 'https://www.maritime.dot.gov/msci-advisories';
// The query as the MSI web application builds it (read from its script on 22 October 2026): a filter clause (filter=none
// when no reference, area or subregion is chosen) and both ends of the date range.
export const ASAM_URL = (from, to) => 'https://msi.nga.mil/api/publications/asam?filter=none&minOccurDate=' + from + '&maxOccurDate=' + (to || new Date().toISOString().slice(0, 10)) + '&sort=date&output=json';
export const NAVWARN_URL = 'https://msi.nga.mil/api/publications/broadcast-warn?output=json&status=A';
// NGA's daily memoranda: the broadcast warnings in force for each area as plain text, one file per area. During the MSI
// portal outage that began in November 2026 (every /api/publications route answering 503 with a maintenance page) NGA
// links these files from the maintenance page itself; the download route is where the portal serves them when it is up.
// The job reads them only when the broadcast-warning API does not answer.
export const NGA_MEMO_AREAS = [['IV', '4'], ['XII', '12'], ['LAN', 'A'], ['PAC', 'P'], ['ARC', 'C']];
export const NGA_MEMO_URLS = (code) => ['https://msi.nga.mil/api/publications/apology_objects/DailyMem' + code + '.txt',
  'https://msi.nga.mil/api/publications/download?type=view&key=16920957/SFH00000/DailyMem' + code + '.txt'];
export const UKMTO_URL = { api: 'https://www.ukmto.org/api/incidents', page: 'https://www.ukmto.org/recent-incidents', origin: 'https://www.ukmto.org' };
const pickF = (o, ...ks) => { for (const k of ks) if (o && o[k] != null && o[k] !== '') return o[k]; return null; };
// Advisory titles and positions to the dashboard's theaters; the first match wins, so Houthi and Red Sea wording takes
// an advisory that also names the Gulf of Aden, and piracy advisories for the Gulf of Aden and Somali Basin fall to T-HOA.
const SEA_THEATER = [[/Houthi|Red Sea|Bab el Mandeb/i, 'T-RSY'], [/Black Sea|Sea of Azov/i, 'T-UKR'], [/Persian Gulf|Hormuz|Gulf of Oman/i, 'T-HRM'],
  [/Gulf of Aden|Somali|Indian Ocean|Arabian Sea/i, 'T-HOA'], [/Taiwan/i, 'T-TWN'], [/South China Sea|Spratly|Scarborough/i, 'T-SCS'],
  [/Eastern Mediterranean|Israel|Lebanon|Syria/i, 'T-LEV'], [/Venezuela|Caribbean/i, 'T-VEN'], [/Baltic|North Sea/i, 'T-EUH']];
export const seaTheater = (text) => { for (const [re, t] of SEA_THEATER) if (re.test(String(text || ''))) return t; return null; };
// Boxes [w, s, e, n] for positioned reports, checked in order: the Gulf before the Red Sea box, which reaches east to
// the Gulf of Aden; the Taiwan Strait before the South China Sea.
const SEA_BOX = [['T-TWN', [117, 21, 125, 27]], ['T-SCS', [105, 0, 122, 23]], ['T-KOR', [124, 33, 132, 43.5]], ['T-HRM', [47, 22, 60, 30.5]],
  ['T-RSY', [32, 11, 51.5, 30]], ['T-HOA', [41, -12, 70, 11]], ['T-UKR', [27, 40, 42, 48]], ['T-LEV', [31, 31, 36.5, 37]],
  ['T-EUH', [9, 53, 31, 66.5]], ['T-VEN', [-75, 8, -59, 16]]];
export const seaBox = (lat, lon) => { if (lat == null || lon == null) return null; for (const [t, [w, s, e, n]] of SEA_BOX) if (lon >= w && lon <= e && lat >= s && lat <= n) return t; return null; };
const mdy = (s) => { const m = String(s).match(/^(\d{2})\/(\d{2})\/(\d{4})$/); return m ? `${m[3]}-${m[1]}-${m[2]}` : null; };
export function parseMarad(html, now = Date.now()) {
  const s = String(html || ''), today = isoDay(now), rows = [], seen = new Set();
  const take = (href, id, inner, ctx) => {
    if (seen.has(id)) return;
    seen.add(id);
    const title = ixText(inner), text = ixText(ctx);
    const status = /\bCancell?ed\b/i.test(text) ? 'cancelled' : /\bActive\b/i.test(text) ? 'active' : /\bExpired\b/i.test(text) ? 'expired' : null;
    const dates = (text.match(/\b\d{2}\/\d{2}\/\d{4}\b/g) || []).map(mdy).filter(Boolean);
    const body = title.replace(/^\d{4}-\d{3}\s*-\s*/, '');
    const cut = body.indexOf('-');
    const region = (cut > 0 ? body.slice(0, cut) : body).trim();
    let threat = cut > 0 ? body.slice(cut + 1).trim() : '';
    if (threat.toLowerCase().startsWith(region.toLowerCase() + '-')) threat = threat.slice(region.length + 1).trim();
    const effective = dates[0] || null, expires = dates[1] || null;
    let url = href;
    try { url = new URL(unent(href), MARAD_URL).href; } catch { /* keep */ }
    rows.push({ kind: 'advisory', id, title, region, threat, status, effective, expires,
      in_force: status === 'active' && (!expires || expires >= today), lapsed: status === 'active' && !!expires && expires < today, theater: seaTheater(title), url });
  };
  const A = /<a\b[^>]*href\s*=\s*["']([^"']*\/msci\/(\d{4}-\d{3})[^"']*)["'][^>]*>([\s\S]*?)<\/a>/i;
  for (const tr of s.split(/<tr\b/i).slice(1)) {
    const seg = tr.split(/<\/tr>/i)[0], a = seg.match(A);
    if (a) take(a[1], a[2], a[3], seg);
  }
  if (!rows.length) {
    const re = new RegExp(A.source, 'gi');
    let m;
    while ((m = re.exec(s))) take(m[1], m[2], m[3], m[0]);
  }
  return rows;
}
export function parseAsam(j) {
  const arr = Array.isArray(j) ? j : j && typeof j === 'object' ? (j.asam || j.asams || j.data || Object.values(j).find(Array.isArray)) : null;
  if (!Array.isArray(arr)) return [];
  return arr.map((r) => {
    const lat = ixNum(pickF(r, 'latitude', 'lat')), lon = ixNum(pickF(r, 'longitude', 'lon', 'lng'));
    return { kind: 'asam', id: String(pickF(r, 'reference', 'id') || ''), date: String(pickF(r, 'date', 'occurDate') || '').slice(0, 10), lat, lon,
      navarea: pickF(r, 'navArea', 'navarea'), subreg: pickF(r, 'subreg', 'subregion'), hostility: ixText(pickF(r, 'hostility', 'aggressor') || ''),
      victim: ixText(pickF(r, 'victim') || ''), text: ixText(pickF(r, 'description', 'desc') || '').slice(0, 320), theater: seaBox(lat, lon) };
  }).filter((r) => r.id || r.date);
}
const GNSS = /\b(GPS|GNSS)\b[\s\S]{0,160}\b(INTERFERENCE|JAMMING|SPOOFING|UNRELIABLE|DEGRADED|DENIAL)\b|\b(INTERFERENCE|JAMMING|SPOOFING)\b[\s\S]{0,160}\b(GPS|GNSS)\b/i;
// Security categories read from the warning's own wording, first match wins: hostile acts against shipping, mines and
// explosive ordnance, GNSS interference, then military activity (firing, exercises, missile and rocket launches and their
// debris). Navigation warnings outside these (drilling units, cables, aids to navigation, search and rescue) are counted
// as other and not listed.
export const NAVWARN_CAT = [
  ['hostile', /\b(PIRACY|PIRATES?|ARMED ROBBERY|HIJACK(ED|ING)?|BOARDED|ATTACK(ED|S)?|SUSPICIOUS APPROACH|HOSTILE|UNMANNED (AERIAL|SURFACE) VEHICLES?|UAVS?|USVS?|DRONES?|PROJECTILES?|KIDNAPP(ED|ING))\b/],
  ['mines', /\b(MINES?|MINEFIELDS?|MINE DANGER|UNEXPLODED ORDNANCE|UXO|EXPLOSIVE ORDNANCE|EXPLOSIVE HAZARD)\b/],
  ['gnss', GNSS],
  ['military', /\b(GUNNERY|MISSILES?|ROCKETS?|LIVE FIR(E|ING)|FIRING EXERCISES?|MILITARY (EXERCISES?|OPERATIONS)|NAVAL (EXERCISES?|OPERATIONS)|HAZARDOUS OPERATIONS|SPACE DEBRIS|WEAPONS? (FIRING|TESTING)|AIR DEFEN[CS]E)\b/],
];
export const NAVAREA_LABEL = { 4: 'NAVAREA IV', 12: 'NAVAREA XII', A: 'HYDROLANT', P: 'HYDROPAC', C: 'HYDROARC' };
// NGA writes positions as degrees-minutes(-seconds) with a hemisphere: 19-23.0N 092-03.1W or 35-10-30N 129-05-00E.
const NW_POS = /(\d{1,2})-(\d{1,2}(?:\.\d+)?)(?:-(\d{1,2}(?:\.\d+)?))?\s*([NS])\s*,?\s+(\d{1,3})-(\d{1,2}(?:\.\d+)?)(?:-(\d{1,2}(?:\.\d+)?))?\s*([EW])/g;
export function navPositions(text) {
  const out = [];
  for (const m of String(text || '').matchAll(NW_POS)) {
    const lat = (+m[1] + +m[2] / 60 + (+m[3] || 0) / 3600) * (m[4] === 'S' ? -1 : 1), lon = (+m[5] + +m[6] / 60 + (+m[7] || 0) / 3600) * (m[8] === 'W' ? -1 : 1);
    if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && +m[2] < 60 && +m[6] < 60) out.push([Math.round(lat * 1000) / 1000, Math.round(lon * 1000) / 1000]);
  }
  return out;
}
// One marker per warning: the mean of its positions when they lie within 5 degrees of each other (an area or a track),
// otherwise its first position, flagged spread (a list of separate places).
export function navPoint(pos) {
  if (!pos.length) return null;
  const lats = pos.map((p) => p[0]), lons = pos.map((p) => p[1]);
  const spread = Math.max(...lats) - Math.min(...lats) > 5 || Math.max(...lons) - Math.min(...lons) > 5;
  if (spread) return { lat: pos[0][0], lon: pos[0][1], spread: true };
  const avg = (a) => Math.round((a.reduce((s, x) => s + x, 0) / a.length) * 1000) / 1000;
  return { lat: avg(lats), lon: avg(lons), spread: false };
}
// NGA date-time groups: 101515Z MAY 2024 (day, hour, minute, month, year) to ISO.
const MON = { JAN: '01', FEB: '02', MAR: '03', APR: '04', MAY: '05', JUN: '06', JUL: '07', AUG: '08', SEP: '09', OCT: '10', NOV: '11', DEC: '12' };
export function ngaDtg(s) {
  // The daily memoranda write the year with two digits (181530Z NOV 26), the API with four.
  const m = String(s || '').toUpperCase().match(/(\d{2})(\d{2})(\d{2})Z\s+([A-Z]{3})\s+(\d{4}|\d{2})(?!\d)/);
  return m && MON[m[4]] ? `${m[5].length === 2 ? '20' + m[5] : m[5]}-${MON[m[4]]}-${m[1]}T${m[2]}:${m[3]}:00Z` : null;
}
// A source whose newest record is older than this is reported stale and kept off the map and the theater counts:
// broadcast warnings are issued daily, ASAM reports a few times a month worldwide.
export const SEA_STALE_DAYS = 45;
export const ASAM_STALE_DAYS = 120;
export function parseNavwarn(j) {
  const arr = Array.isArray(j) ? j : j && typeof j === 'object' ? (j['broadcast-warn'] || j.broadcastWarn || j.data || Object.values(j).find(Array.isArray)) : null;
  if (!Array.isArray(arr)) return null;
  const out = { total: arr.length, newest: null, gnss: 0, by_area: {}, by_category: { hostile: 0, mines: 0, gnss: 0, military: 0, other: 0 }, by_theater: {}, rows: [] };
  for (const w of arr) {
    const text = String(pickF(w, 'text', 'msgText') || '');
    const at = ngaDtg(pickF(w, 'issueDate', 'issued'));
    if (at && (!out.newest || at > out.newest)) out.newest = at;
    const up = text.toUpperCase();
    const cat = (NAVWARN_CAT.find(([, re]) => re.test(up)) || ['other'])[0];
    out.by_category[cat]++;
    if (cat === 'other') continue;
    const area = String(pickF(w, 'navArea', 'navarea', 'area') || '?');
    if (cat === 'gnss') { out.gnss++; out.by_area[area] = (out.by_area[area] || 0) + 1; }
    const pos = navPositions(text), pt = navPoint(pos), theater = pt ? seaBox(pt.lat, pt.lon) : null;
    if (theater) { const t = (out.by_theater[theater] = out.by_theater[theater] || { hostile: 0, mines: 0, gnss: 0, military: 0 }); t[cat]++; }
    out.rows.push({ kind: 'navwarn', category: cat, area, area_label: NAVAREA_LABEL[area] || area, id: [pickF(w, 'msgNumber', 'number'), pickF(w, 'msgYear', 'year')].filter((x) => x != null).join('/'),
      issued: String(pickF(w, 'issueDate', 'issued') || '').slice(0, 25), issued_at: at, subregion: pickF(w, 'subregion', 'subreg'), lat: pt ? pt.lat : null, lon: pt ? pt.lon : null,
      spread: pt ? pt.spread : undefined, positions: pos.length, theater, text: ixText(text).slice(0, 320) });
  }
  return out;
}
// A daily memorandum to the records parseNavwarn reads. Each warning opens with its area, number and year
// (HYDROPAC 3456/26(98). or NAVAREA IV 1234/26.); its date-time group is the first one in the warning or on the line
// just above its header. A file that is not plain text (the maintenance page, an error page) gives null.
const MEMO_HEAD = /^[ \t]*(NAVAREA[ \t]+(?:IV|XII)|HYDROLANT|HYDROPAC|HYDROARC)[ \t]+(\d{1,5})\/(\d{2,4})\b/gm;
const MEMO_AREA = { 'NAVAREA IV': '4', 'NAVAREA XII': '12', HYDROLANT: 'A', HYDROPAC: 'P', HYDROARC: 'C' };
const DTG_RE = /\d{6}Z\s+[A-Z]{3}\s+(?:\d{4}|\d{2})(?!\d)/;
export function parseDailyMem(text, area) {
  const s = String(text || '').replace(/\r\n?/g, '\n');
  if (!s.trim() || /<(?:!doctype|html|head|body)\b/i.test(s.slice(0, 2000))) return null;
  const heads = [...s.matchAll(MEMO_HEAD)];
  return heads.map((h, i) => {
    const body = s.slice(h.index, i + 1 < heads.length ? heads[i + 1].index : s.length).trim();
    const above = s.slice(Math.max(0, h.index - 40), h.index).split('\n').filter((l) => l.trim()).pop() || '';
    const dtg = (body.toUpperCase().match(DTG_RE) || above.toUpperCase().match(DTG_RE) || [null])[0];
    const yr = h[3].length === 2 ? 2000 + +h[3] : +h[3];
    return { msgNumber: +h[2], msgYear: yr, navArea: MEMO_AREA[h[1].replace(/[ \t]+/, ' ')] || area || '?', text: body, issueDate: dtg };
  });
}
export function parseUkmto(j) {
  let arr = Array.isArray(j) ? j : j && (j.incidents || j.data || j.items || j.results || j.features || (j.props && j.props.pageProps && (j.props.pageProps.incidents || j.props.pageProps.data)));
  if (arr && !Array.isArray(arr) && Array.isArray(arr.items)) arr = arr.items;
  if (!Array.isArray(arr)) return [];
  const out = [];
  for (const row of arr) {
    const p = row && row.properties ? { ...row.properties, ...(row.geometry && Array.isArray(row.geometry.coordinates) ? { lon: row.geometry.coordinates[0], lat: row.geometry.coordinates[1] } : {}) } : row || {};
    const lat = Number(pickF(p, 'lat', 'latitude', 'Lat', 'Latitude', 'locationLatitude'));
    const lon = Number(pickF(p, 'lon', 'lng', 'longitude', 'Lon', 'Lng', 'Longitude', 'locationLongitude'));
    const date = String(pickF(p, 'date', 'incidentDate', 'incident_date', 'dateOfIncident', 'date_of_incident', 'createdAt', 'Date') || '');
    out.push({ kind: 'ukmto', id: String(pickF(p, 'incidentNumber', 'reference', 'ref', 'id', 'incident_id', 'slug') || ''), title: ixText(pickF(p, 'title', 'name', 'incidentTitle', 'Name') || 'Maritime incident'),
      type: ixText(pickF(p, 'type', 'category', 'incidentType', 'incident_type', 'Type') || ''), date: date.slice(0, 25), lat: isFinite(lat) ? lat : null, lon: isFinite(lon) ? lon : null,
      region: ixText(pickF(p, 'region', 'area', 'location', 'locationName') || ''), url: (() => { const s = pickF(p, 'url', 'link', 'slug'); return s ? (/^https?:/.test(s) ? s : UKMTO_URL.origin + '/recent-incidents/' + String(s).replace(/^\//, '')) : UKMTO_URL.page; })() });
  }
  return out;
}
// UKMTO incident details and strait crossings (3.18.0). UKMTO's own site is closed to the collector, but hormuz.data-tracking.net
// republishes its incident reports (UKMTO, Crown copyright, Open Government Licence v3.0, credit carried in the payload) as a
// compact table: columns in t.c, string-table columns in t.k pointing into s, rows in t.r. The same site counts ships
// crossing the Strait of Hormuz and the Bab el-Mandeb from AIS (CC BY 4.0). Both are keyless and refresh every 30 minutes; one
// request each per hourly run. Its operator is not named, so every run keeps the rows it reads in the document, and the rows
// are shown as relayed reports, apart from the press-reported table. AIS-dark tankers are missed by the crossing counts.
export const HORMUZ_API = 'https://hormuz.data-tracking.net';
export const HORMUZ_URLS = { incidents: HORMUZ_API + '/api/incidents', hormuz: HORMUZ_API + '/api/crossings/daily?days=30', hormuzNow: HORMUZ_API + '/api/summary?hours=24',
  bab: HORMUZ_API + '/api/bab/daily?days=30', babNow: HORMUZ_API + '/api/bab/summary?hours=24' };
export const UKMTO_RELAY_CREDIT = 'UKMTO (ukmto.org), Crown copyright, Open Government Licence v3.0, relayed by hormuz.data-tracking.net';
export const CROSSINGS_CREDIT = 'Ship crossings of the Strait of Hormuz and the Bab el-Mandeb: hormuz.data-tracking.net, CC BY 4.0, counted from AIS';
export const RELAY_STALE_H = 12;
export const UKMTO_DETAIL_DAYS = 90;
const nz = (v) => (v == null || v === '' ? NaN : Number(v));
export function parseUkmtoTable(j) {
  const t = j && j.t, s = j && j.s;
  if (!t || !Array.isArray(t.c) || !Array.isArray(t.r) || !Array.isArray(s)) return null;
  const col = Object.fromEntries(t.c.map((n, i) => [n, i])), isStr = new Set(Array.isArray(t.k) ? t.k : []);
  if (['id', 'type', 'lat', 'lon', 'ts'].some((n) => col[n] == null)) return null;
  const at = (r, n) => { const i = col[n]; if (i == null) return null; const v = r[i]; return isStr.has(i) ? (Number.isInteger(v) ? s[v] ?? null : null) : v; };
  const out = [];
  for (const r of t.r) {
    if (!Array.isArray(r)) continue;
    const ts = nz(at(r, 'ts')), lat = nz(at(r, 'lat')), lon = nz(at(r, 'lon')), id = String(at(r, 'id') || '');
    if (!id || !isFinite(ts) || ts < 1e9) continue;
    const place = ixText(at(r, 'place') || ''), ok = isFinite(lat) && isFinite(lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180;
    out.push({ kind: 'ukmto_detail', id, type: ixText(at(r, 'type') || ''), date: new Date(ts * 1000).toISOString().slice(0, 16) + 'Z', lat: ok ? lat : null, lon: ok ? lon : null,
      vessel_type: ixText(at(r, 'vessel_type') || ''), place, theater: (ok && seaBox(lat, lon)) || seaTheater(place) || null,
      fire: +at(r, 'fire') ? 1 : 0, sunk: +at(r, 'sunk') ? 1 : 0, abandoned: +at(r, 'abandoned') ? 1 : 0, casualty: +at(r, 'casualty') ? 1 : 0, late: +at(r, 'time_late') ? 1 : 0,
      text: ixText(at(r, 'text') || '').slice(0, 420) });
  }
  out.sort((x, y) => String(y.date).localeCompare(String(x.date)));
  return out;
}
const STRAITS = {
  hormuz: { name: 'Strait of Hormuz', a: 'inbound', b: 'outbound', theater: 'T-HRM' },
  bab: { name: 'Bab el-Mandeb', a: 'northbound', b: 'southbound', theater: 'T-RSY' },
};
const isDay = (d) => /^\d{4}-\d{2}-\d{2}$/.test(String(d));
// Hormuz: a flat list of {day, direction, count} with direction in_strait, inbound or outbound. Bab el-Mandeb:
// {days: [{day, northbound, southbound, in_strait, ships, oil_bbl, ...}]}.
export function parseStraitDaily(key, j) {
  const S = STRAITS[key], days = new Map();
  const slot = (d) => { if (!days.has(d)) days.set(d, { a: 0, b: 0, in_strait: 0, ships: null, oil_bbl: null }); return days.get(d); };
  if (key === 'hormuz') {
    if (!Array.isArray(j)) return null;
    for (const r of j) {
      if (!r || !isDay(r.day)) continue;
      const x = slot(r.day), n = Math.max(0, Math.round(nz(r.count)) || 0);
      if (r.direction === 'inbound') x.a += n; else if (r.direction === 'outbound') x.b += n; else if (r.direction === 'in_strait') x.in_strait += n;
    }
  } else {
    const list = j && Array.isArray(j.days) ? j.days : null;
    if (!list) return null;
    for (const r of list) {
      if (!r || !isDay(r.day)) continue;
      const x = slot(r.day);
      x.a = Math.max(0, Math.round(nz(r.northbound)) || 0); x.b = Math.max(0, Math.round(nz(r.southbound)) || 0); x.in_strait = Math.max(0, Math.round(nz(r.in_strait)) || 0);
      x.ships = isFinite(nz(r.ships)) ? Math.round(nz(r.ships)) : null; x.oil_bbl = isFinite(nz(r.oil_bbl)) ? Math.round(nz(r.oil_bbl)) : null;
    }
  }
  return [...days.entries()].sort((x, y) => (x[0] < y[0] ? 1 : -1)).slice(0, 30)
    .map(([day, x]) => ({ kind: 'crossing', id: key + '-' + day, strait: S.name, theater: S.theater, day, a_label: S.a, b_label: S.b, a: x.a, b: x.b, in_strait: x.in_strait, ships: x.ships, oil_bbl: x.oil_bbl }));
}
// The 24-hour summary, one row per strait; "last_poll" is when the operator last read AIS.
export function parseStraitNow(key, j) {
  const S = STRAITS[key];
  if (!j || typeof j !== 'object' || !isFinite(nz(j.total_crossings))) return null;
  const a = key === 'hormuz' ? j.inbound : j.northbound, b = key === 'hormuz' ? j.outbound : j.southbound;
  const oil = key === 'hormuz' ? j.oil_export_barrels : j.oil_barrels, ships = j.total_ships;
  return { kind: 'crossing_now', id: key, strait: S.name, theater: S.theater, hours: 24, total: Math.round(nz(j.total_crossings)), a_label: S.a, b_label: S.b, a: Math.round(nz(a)) || 0, b: Math.round(nz(b)) || 0,
    in_strait: Math.round(nz(j.in_strait)) || 0, ships: isFinite(nz(ships)) ? Math.round(nz(ships)) : null, oil_bbl: isFinite(nz(oil)) ? Math.round(nz(oil)) : null, last_poll: typeof j.last_poll === 'string' ? j.last_poll : null };
}
// IMF PortWatch daily chokepoint transits (3.19.0). PortWatch counts ships passing 28 chokepoints from AIS, with a lag of
// about four days (newest day 27 December when read on 31 December). Keyless ArcGIS feature services; the IMF's statistical
// data terms allow reuse with the credit below, and the pages are not read. The data changes about weekly, so the job asks at most
// every PORTWATCH_REFRESH_H hours and otherwise keeps the rows of the last run. The counts use another method than the AIS
// crossing lines above (Hormuz: 1 to 4 ships a day here, 36 crossings a day there): each series is compared only with itself.
export const PORTWATCH_BASE = 'https://services9.arcgis.com/weJ1QsnbMYJlCHdG/arcgis/rest/services/';
export const PORTWATCH_URLS = {
  list: PORTWATCH_BASE + 'PortWatch_chokepoints_database/FeatureServer/0/query?where=1%3D1&outFields=portid,portname,lat,lon&orderByFields=portid&resultRecordCount=100&f=json',
  daily: PORTWATCH_BASE + 'Daily_Chokepoints_Data/FeatureServer/0/query?where=1%3D1&outFields=date,portid,portname,n_total,n_tanker,n_container,n_dry_bulk,n_cargo,capacity&orderByFields=date%20DESC&resultRecordCount=1400&f=json' };
export const PORTWATCH_CREDIT = 'Sources: UN Global Platform; IMF PortWatch';
export const PORTWATCH_REFRESH_H = 12;
export const PORTWATCH_STALE_DAYS = 10;
// Chokepoints that also get a daily series (30 days): the ones the dashboard's maritime theaters sit on.
export const PORTWATCH_FOCUS = { chokepoint6: 'T-HRM', chokepoint4: 'T-RSY', chokepoint1: 'T-RSY', chokepoint3: null, chokepoint28: 'T-UKR', chokepoint11: 'T-TWN' };
const pwAttrs = (j) => (j && !j.error && Array.isArray(j.features) ? j.features.map((f) => (f && f.attributes) || null).filter(Boolean) : null);
const avg = (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);
const r1 = (x) => (x == null ? null : Math.round(x * 10) / 10);
export function parsePortwatch(listJson, dailyJson) {
  const daily = pwAttrs(dailyJson), list = pwAttrs(listJson) || [];
  if (!daily) return null;
  const pos = new Map(list.filter((x) => x.portid).map((x) => [x.portid, x]));
  const by = new Map();
  for (const r of daily) {
    if (!r.portid || !isDay(r.date) || !isFinite(nz(r.n_total))) continue;
    if (!by.has(r.portid)) by.set(r.portid, { name: r.portname, days: [] });
    by.get(r.portid).days.push(r);
  }
  const rows = [];
  for (const [portid, { name, days }] of by) {
    days.sort((x, y) => (x.date < y.date ? 1 : -1));
    const newest = days[0].date, nd = Date.parse(newest);
    const age = (d) => Math.round((nd - Date.parse(d.date)) / 86400000);
    const w7 = days.filter((d) => age(d) < 7), prior = days.filter((d) => age(d) >= 7 && age(d) < 35);
    const a7 = avg(w7.map((d) => +d.n_total)), ap = avg(prior.map((d) => +d.n_total));
    const p = pos.get(portid) || {}, lat = nz(p.lat), lon = nz(p.lon), top = days[0];
    rows.push({ kind: 'transit', id: portid, port: String(name || p.portname || portid), theater: PORTWATCH_FOCUS[portid] || null, lat: isFinite(lat) ? lat : null, lon: isFinite(lon) ? lon : null, newest,
      n_total: +top.n_total, n_tanker: isFinite(nz(top.n_tanker)) ? +top.n_tanker : null, avg7: r1(a7), avg_prior: r1(ap), days7: w7.length, days_prior: prior.length,
      change_pct: a7 != null && ap != null && prior.length >= 14 && ap >= 1 ? Math.round((a7 / ap - 1) * 100) : null, tanker_avg7: r1(avg(w7.map((d) => +d.n_tanker).filter(isFinite))) });
    if (portid in PORTWATCH_FOCUS) for (const d of days.filter((x) => age(x) < 30)) rows.push({ kind: 'transit_day', id: portid + '-' + d.date, port: String(name || portid), day: d.date, n_total: +d.n_total,
      n_tanker: isFinite(nz(d.n_tanker)) ? +d.n_tanker : null, n_container: isFinite(nz(d.n_container)) ? +d.n_container : null, n_dry_bulk: isFinite(nz(d.n_dry_bulk)) ? +d.n_dry_bulk : null });
  }
  rows.sort((x, y) => (x.kind === y.kind ? (x.kind === 'transit' ? y.n_total - x.n_total : String(y.day).localeCompare(String(x.day))) : x.kind === 'transit' ? -1 : 1));
  return rows;
}
// Press-reported incidents (3.13.0). Since 21 November 2026 none of the four official sources has answered the collector
// (MARAD 403 at the Akamai edge, NGA 503 on the API and the memoranda, UKMTO 403), while the source network keeps
// collecting the maritime trade press and UKMTO's own feed. Entries of the last 14 days whose title or summary reports a
// security incident are placed in a theater by the same wording rules as advisories, else by the feed's theater. They
// are reports, not advisories: counted apart, and listed with the publisher.
export const SEA_PRESS_RE = /\b(attack(?:ed|s)?|hijack\w*|boarded|boarding|pirac\w*|pirates?|armed robbery|robbers?|seiz(?:ed|ure|es)|detain(?:ed|s)?|missiles?|drones?|UAVs?|USVs?|explosions?|explosives?|limpet|sea ?mines?|naval mines?|GNSS|GPS (?:jamming|interference)|jamming|spoof\w*|suspicious approach|skiffs?|UKMTO|JMIC|ReCAAP|Houthis?|stowaways?|shadow fleet|dark fleet|(?:drone|missile|air|naval|bridge|tanker|vessel|ship)[- ]?strikes?|airstrikes?|fired?|fires|ablaze|burn(?:s|ing|ed)|sinks?|sank|sunk|struck|explod\w*|shots?|abandoned|incidents?|warning|projectiles?|hits?[ \w]{0,24}(?:ships?|vessels?|tankers?|carriers?|bulkers?|freighters?|boats?)|(?:ships?|vessels?|tankers?|carriers?|bulkers?|freighters?|boats?)[ \w]{0,24}\bhit\b|struck by)\b/i;
// Places the trade press names that the advisory wording rules do not, checked after them.
const PRESS_PLACES = [[/Hodeida|Yemen|Mokha|Ras Isa|Salif|Eritrea|Jeddah|Yanbu/i, 'T-RSY'], [/\bIran|Bandar Abbas|Fujairah|Khor Fakkan|Kharg|IRGC/i, 'T-HRM'],
  [/Somali|Puntland|\bEyl\b|Mogadishu|Djibouti|Berbera/i, 'T-HOA'], [/Ukrain|Odesa|Odessa|Novorossiysk|Crimea|Sevastopol|Kerch/i, 'T-UKR'],
  [/Philippine|Second Thomas|Paracel|China Coast Guard/i, 'T-SCS'], [/Kinmen|Matsu/i, 'T-TWN'], [/Gulf of Finland|Estlink|Balticconnector|shadow fleet|dark fleet/i, 'T-EUH'],
  [/Haifa|Ashdod|Beirut|Gaza/i, 'T-LEV'], [/North Korea|Yellow Sea/i, 'T-KOR'], [/Guyana/i, 'T-VEN']];
const pressPlace = (text) => { for (const [re, t] of PRESS_PLACES) if (re.test(text)) return t; return null; };
// Headlines that use incident words for something else: weapons programmes, market and insurance stories, meetings,
// and cyber attacks, which the cyber side of the collection carries.
export const SEA_PRESS_NOT = /\b(attack craft|attack submarines?|attack boats? (?:order|contract|programme|program)|cyber[- ]?attacks?|ransomware|insurance|premiums?|freight|rates|prices?|webinar|conference|meeting|summit|award\w*|contracts?|unveil\w*|develop\w*|concept|commission\w*|launch(?:es|ed)? (?:of|new)|order(?:s|ed)? for|sanction\w*|pledg\w*|transfer\w*|packages?|deliver\w*|exports?|imports?|charts?|weekly|market|trade shifts|S&P|SnP|fire[- ]?fighting|fire safety|drill|training|exercises?|crew change|bunker\w*|case|court|trial|lawsuits?|sues?)\b/i;
// Headlines that report a hostile act against a ship (3.17.0), a narrower test than SEA_PRESS_RE: GNSS interference,
// stowaways and the like stay in the press counts but are not listed as ship attacks.
export const SEA_ATTACK_RE = /\b(attack(?:ed|s)?|hijack\w*|boarded|boarding|pirac\w*|pirates?|armed robbery|seiz(?:ed|ure|es)|missiles?|drones?|UAVs?|USVs?|projectiles?|explosions?|limpet|sea ?mines?|naval mines?|UKMTO|struck|shot|shoots?|fired (?:on|at|upon)|rocket|torpedo\w*|ablaze|sinks?|sank|projectiles?|hits?[ \w]{0,24}(?:ships?|vessels?|tankers?|carriers?|bulkers?|freighters?|boats?)|(?:ships?|vessels?|tankers?|carriers?|bulkers?|freighters?|boats?)[ \w]{0,24}\bhit\b|struck by)\b/i;
// A ship attack names a ship, a crew or UKMTO; refinery, port-blast, test and policy stories that use the same words do not.
export const SEA_SHIP_RE = /\b(ships?|vessels?|tankers?|carriers?|bulkers?|freighters?|container ?ships?|cargo|boats?|skiffs?|trawlers?|dhows?|yachts?|ferr(?:y|ies)|crew\w*|seafarers?|mariners?|merchant|shipping|sailors?|UKMTO)\b/i;
export const SEA_NOT_ATTACK = /\b(refiner(?:y|ies)|oil depots?|probe|inquiry|investigation|anniversary|considers?|considering|weigh\w*|plans? to|test(?:s|ed|ing)?|trial|exercise|price|prices|stocks?|shares|insurers?|war[- ]risk|auctions?|aground|quadruples|doubles|triples|wartime high|record (?:levels?|highs?)|worst month|\d{3} incidents|proof of|calls? for|to (?:the )?IMO|wave of attacks|unabated|Middle East war|oil (?:holds|extends|above|rises?|falls?|jumps?|steadies|gains?)|bbl|gains)\b/i;
const CLUSTER_STOP = new Set('shipping gulf maritime attacks attacked security crisis record deepens wave more bulker bulkers container containers vehicle freighter freighters strait hormuz bosphorus suez canal red black baltic arabian persian oman aden yemen yemeni houthi houthis iran iranian iraq saudi israel israeli lebanon russia russian ukraine ukrainian china chinese indian somalia somali libya sudan eritrea gulf africa asia east west north south offshore coastal international global naval navy military mines mine seafarer seafarers killed injured fire crew attack drone ukmto jmic warning advisory oil gas crude price prices with from that this after over near off into amid says said report reports reported hits hit struck strike strikes attack attacked attacks attacking ship ships vessel vessels tanker tankers cargo carrier damaged damage drone drones missile missiles projectile crew crews sea gulf port coast waters police official officials news under says what when where have been will than their'.split(' '));
const clusterTokens = (t) => new Set(String(t).toLowerCase().replace(/[^a-z0-9 ]+/g, ' ').split(' ').filter((w) => w.length >= 4 && !CLUSTER_STOP.has(w)));
// One attack is covered by several outlets, so the press rows are grouped into incidents: the same theater, dates
// within two days of each other and at least two distinctive words in common. Words are compared across languages only
// after translation, so a story in another language stays its own incident.
export function pressIncidents(items = []) {
  const rows = [], seen = new Set();
  for (const it of items) {
    const title = String(it.title || '').replace(/\s+/g, ' ').trim(), text = title + ' ' + String(it.summary || '');
    // The headline must report the incident; the summary only helps place it, after the headline's own place names
    // (3.13.1: "Black Sea firing line" was placed in the Red Sea from its summary).
    if (!title || !SEA_PRESS_RE.test(title) || SEA_PRESS_NOT.test(title)) continue;
    const bareUkmto = /^UKMTO (?:warning|advisory|incident)s?(?:\s*[-–—:]\s*UKMTO)?\s*$/i.test(title);
    // UKMTO's own warnings carry no place in the headline, so the feed's default region is not evidence of where they happened.
    const theater = seaTheater(title) || pressPlace(title) || (bareUkmto ? null : seaTheater(text) || pressPlace(text) || (/^T-[A-Z]{3}$/.test(it.region || '') ? it.region : null));
    if (!theater && !bareUkmto) continue;
    const d = it.published || it.seen_at;
    const date = d ? new Date(d).toISOString().slice(0, 10) : null;
    // UKMTO's own warnings all carry one headline, so the day is part of their identity.
    const key = title.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().slice(0, 80) + (/^UKMTO (?:warning|advisory|incident)\b/i.test(title) ? '|' + (it.link || date) : '');
    if (seen.has(key)) continue;
    seen.add(key);
    rows.push({ kind: 'press', title, date, url: it.link, publisher: it.host || null, theater, lang: it.lang || null, attack: SEA_ATTACK_RE.test(title) && SEA_SHIP_RE.test(title) && !SEA_NOT_ATTACK.test(title) });
  }
  rows.sort((x, y) => String(y.date).localeCompare(String(x.date)));
  const out = [];
  for (const r of rows) {
    const tok = clusterTokens(r.title), day = r.date ? Date.parse(r.date) : NaN;
    const hit = r.attack ? out.find((c) => c.attack && c.theater === r.theater && isFinite(day) && isFinite(c._day) && Math.abs(c._day - day) <= 2 * IX_DAY
      && (() => { const sh = [...tok].filter((w) => c._tok.has(w)); return sh.length >= 2 || sh.some((w) => w.length >= 7); })()) : null;
    if (hit) {
      hit.reports++;
      if (r.publisher && !hit.publishers.includes(r.publisher)) hit.publishers.push(r.publisher);
      if (r.url && hit.links.length < 4 && !hit.links.includes(r.url)) hit.links.push(r.url);
      continue;
    }
    out.push({ ...r, reports: 1, publishers: r.publisher ? [r.publisher] : [], links: r.url ? [r.url] : [], _day: day, _tok: tok });
  }
  return out.map((c) => { const { _day, _tok, ...row } = c; return { ...row, id: 'p' + row.date + '-' + [...row.title].reduce((h, ch) => ((h * 31 + ch.charCodeAt(0)) >>> 0), 7).toString(36) }; });
}
export function maritimeDoc({ marad, asam, navwarn, ukmto, press, details, crossings, transits, portwatch, status, now = Date.now() }) {
  const adv = (marad || []).filter((a) => a.status === 'active');
  const inc = (asam || []).filter((r) => r.date).sort((x, y) => String(y.date).localeCompare(String(x.date)));
  const byTheater = {};
  const d30 = isoDay(now - 30 * IX_DAY);
  const T = (id) => (byTheater[id] = byTheater[id] || { advisories: 0, incidents_90d: 0, incidents_30d: 0, warnings: 0, warn_hostile: 0, warn_mines: 0, warn_gnss: 0, warn_military: 0, press_7d: 0, press_14d: 0, attacks_7d: 0, attacks_14d: 0 });
  const d7 = isoDay(now - 7 * IX_DAY);
  for (const r of (press || []).filter((x) => x.theater)) { const t = T(r.theater); t.press_14d++; if (r.date >= d7) t.press_7d++; if (r.attack) { t.attacks_14d++; if (r.date >= d7) t.attacks_7d++; } }
  for (const a of adv) if (a.in_force && a.theater) T(a.theater).advisories++;
  for (const r of inc) if (r.theater) { const t = T(r.theater); t.incidents_90d++; if (r.date >= d30) t.incidents_30d++; }
  for (const [id, c] of Object.entries((navwarn && navwarn.by_theater) || {})) { const t = T(id); for (const k of ['hostile', 'mines', 'gnss', 'military']) { t['warn_' + k] += c[k] || 0; t.warnings += c[k] || 0; } }
  // Warnings first in priority order, so the row cap drops military notices before hostile acts.
  const rank = { hostile: 0, mines: 1, gnss: 2, military: 3 };
  const warns = ((navwarn && navwarn.rows) || []).slice().sort((x, y) => rank[x.category] - rank[y.category] || (y.lat != null) - (x.lat != null));
  const dcut = isoDay(now - UKMTO_DETAIL_DAYS * IX_DAY), det = (details || []).filter((r) => r.date.slice(0, 10) >= dcut).slice(0, 150);
  const countBy = (k) => det.reduce((o, r) => { const v = r[k] || 'not given'; o[v] = (o[v] || 0) + 1; return o; }, {});
  const xrows = crossings || [];
  const rows = adv.concat(inc.slice(0, 250), warns.slice(0, 220), (ukmto || []).slice(0, 100), (press || []).slice().sort((x, y) => (y.attack - x.attack) || String(y.date).localeCompare(String(x.date))).slice(0, 150), det, xrows, transits || []);
  const official = (status || []).filter((x) => !x.secondary && x.id !== 'PRESS');
  return { source: 'Maritime security: MARAD MSCI advisories, NGA ASAM reports and NGA broadcast navigational warnings (U.S. government works); UKMTO where reachable; incidents reported in the maritime trade press and UKMTO\'s feed, from the source network',
    degraded: official.length > 0 && !official.some((x) => x.ok), press_14d: (press || []).length, attacks_14d: (press || []).filter((r) => r.attack).length,
    terms: 'U.S. government works are not subject to copyright in the United States; UKMTO material is Crown copyright under the Open Government Licence.',
    method: 'Advisories in force are those MARAD lists as active whose expiry date has not passed; an active listing past its expiry is marked lapsed. ASAM reports cover 90 days and are placed in a theater by position. NGA broadcast warnings in force are sorted by their own wording into hostile acts, mines and ordnance, GNSS interference, military activity (firing, exercises, missile and rocket launches) and other navigation notices; each listed warning is placed at the mean of the positions it gives (its first position when they lie more than 5 degrees apart) and in a theater by that point. Warnings are notices of hazards declared by the issuing authority, not reports of incidents. Press-reported incidents are entries of the last 14 days from the maritime trade press and UKMTO\'s feed whose title or summary reports a security incident, placed in a theater by their wording or the feed\'s theater, one per headline; they are reports, counted apart from official advisories and incidents.',
    ukmto_relay: { credit: UKMTO_RELAY_CREDIT, listed: det.length, days: UKMTO_DETAIL_DAYS, by_type: countBy('type'), by_place: countBy('place') }, crossings_credit: CROSSINGS_CREDIT, portwatch: portwatch || null,
    sources: status, by_theater: byTheater, advisories_in_force: adv.filter((a) => a.in_force).length, asam_90d: inc.length,
    gnss: navwarn ? { total_warnings: navwarn.total, gnss: navwarn.gnss, by_area: navwarn.by_area } : null,
    navwarn: navwarn ? { total: navwarn.total, by_category: navwarn.by_category, listed: warns.length, positioned: warns.filter((w) => w.lat != null).length } : null,
    generated: new Date(now).toISOString(), served_from: 'store', count: rows.length, rows };
}
export async function jobMaritime() {
  const t0 = Date.now(), status = [];
  const note = (id, url, r, n, extra) => status.push({ id, url, ok: !!(r.ok && n), status: r.status, n, error: r.ok ? (n ? null : 'parsed no rows') : (r.error || 'HTTP ' + r.status), ...(extra || {}) });
  const from = isoDay(Date.now() - 90 * IX_DAY);
  const J = { as: 'json', timeout: 20000, headers: { accept: 'application/json' } };
  const [m, a, w, u, rel, hz, hzNow, bab, babNow] = await Promise.all([get(MARAD_URL, { timeout: 25000, headers: { accept: 'text/html' } }), get(ASAM_URL(from), { as: 'json', timeout: 25000, headers: { accept: 'application/json' } }),
    get(NAVWARN_URL, { as: 'json', timeout: 25000, headers: { accept: 'application/json' } }), get(UKMTO_URL.api, { as: 'json', timeout: 15000, headers: { accept: 'application/json' } }),
    get(HORMUZ_URLS.incidents, J), get(HORMUZ_URLS.hormuz, J), get(HORMUZ_URLS.hormuzNow, J), get(HORMUZ_URLS.bab, J), get(HORMUZ_URLS.babNow, J)]);
  const marad = m.ok ? parseMarad(m.text) : [];
  note('MARAD', MARAD_URL, m, marad.length, m.status === 403 ? { error: "refused by the site's Akamai edge (HTTP 403)" } : null);
  const asam = a.ok ? parseAsam(a.json) : [];
  // An empty 90-day window could be a quiet sea or a source that stopped publishing; the current and previous year
  // tell the two apart.
  let asamNewest = asam.reduce((x, r) => (r.date > x ? r.date : x), '') || null;
  if (a.ok && !asam.length) {
    const y = new Date().getUTCFullYear();
    for (const yr of [y, y - 1]) {
      const r = await get(`https://msi.nga.mil/api/publications/asam?filter=none&year=${yr}&sort=date&output=json`, { as: 'json', timeout: 25000, headers: { accept: 'application/json' } });
      const rows = r.ok ? parseAsam(r.json) : [];
      asamNewest = rows.reduce((x, q) => (q.date > x ? q.date : x), '') || null;
      if (asamNewest) break;
    }
  }
  const asamStale = !asamNewest || Date.now() - Date.parse(asamNewest) > ASAM_STALE_DAYS * IX_DAY;
  note('ASAM', ASAM_URL(from), a, asam.length, a.ok ? { newest: asamNewest, stale: asamStale || undefined,
    error: asam.length ? null : asamNewest ? `no reports in the 90-day window; newest report ${asamNewest}` + (asamStale ? ' (source not current)' : '') : 'no reports in this or last year' } : null);
  let navAll = w.ok ? parseNavwarn(w.json) : null, navVia = null, memoTried = null;
  // The broadcast-warning API down: the same warnings from NGA's daily memoranda, one file per area. Every fetch's answer
  // is kept (3.10.7), so a run in which the memoranda fail too says how: on 20 November 2026 it recorded only the API's 503.
  if (!navAll) {
    const memo = await Promise.all(NGA_MEMO_AREAS.map(async ([code, area]) => {
      const tried = [];
      for (const url of NGA_MEMO_URLS(code)) {
        const r = await get(url, { timeout: 20000, headers: { accept: 'text/plain' } });
        const rows = r.ok ? parseDailyMem(r.text, area) : null;
        tried.push({ url, status: r.status, error: r.ok ? (rows ? null : 'not a memorandum (HTML or empty)') : (r.error || 'HTTP ' + r.status) });
        if (rows) return { code, url, rows, tried, modified: r.headers && typeof r.headers.get === 'function' ? r.headers.get('last-modified') : null };
      }
      return { code, rows: null, tried };
    }));
    memoTried = memo.map((x) => ({ code: x.code, read: !!x.rows, tried: x.tried }));
    const read = memo.filter((x) => x.rows);
    if (read.length) {
      navAll = parseNavwarn(read.flatMap((x) => x.rows));
      // A memorandum without date-time groups is dated by the newest file, so a current file is not called stale.
      const mod = read.map((x) => Date.parse(x.modified || '')).filter(isFinite);
      if (!navAll.newest && mod.length) navAll.newest = new Date(Math.max(...mod)).toISOString();
      navVia = { via: 'NGA daily memoranda (' + read.map((x) => x.code).join(', ') + ')', api_status: w.status, memo_missing: memo.filter((x) => !x.rows).map((x) => x.code) };
    }
  }
  const navStale = !!navAll && (!navAll.newest || Date.now() - Date.parse(navAll.newest) > SEA_STALE_DAYS * IX_DAY);
  // NGA's broadcast-warning API answered on 22 October 2026 with warnings issued no later than May 2024; a list frozen
  // like that is reported stale and kept out of the map and the counts, since its "in force" status cannot be trusted.
  const navwarn = navStale ? null : navAll;
  note('NAVWARN', NAVWARN_URL, navVia ? { ok: true, status: 200 } : w, navAll && !navStale ? navAll.total : 0, navAll ? { ...(navVia || {}), memo: memoTried || undefined, newest: navAll.newest, stale: navStale || undefined,
    error: navStale ? `stale: the newest warning listed in force was issued ${String(navAll.newest || 'at an unknown date').slice(0, 10)}; the list is not current` : null } : (memoTried ? { memo: memoTried } : null));
  const ukmto = u.ok && u.json ? parseUkmto(u.json) : [];
  note('UKMTO', UKMTO_URL.api, u, ukmto.length, u.status === 403 ? { error: "refused by the site's Cloudflare rule (HTTP 403)" } : null);
  // UKMTO incident details through hormuz.data-tracking.net, and strait crossings from the same site (3.18.0). Neither is an official
  // source: they carry "secondary" so the page's counts of official sources leave them out, as with PRESS.
  const details = rel.ok && rel.json ? parseUkmtoTable(rel.json) : null;
  const built = rel.ok && rel.json && isFinite(nz(rel.json.built)) ? new Date(nz(rel.json.built) * 1000).toISOString() : null;
  const relayStale = !!built && Date.now() - Date.parse(built) > RELAY_STALE_H * 3600000;
  status.push({ id: 'UKMTO-RELAY', url: HORMUZ_URLS.incidents, ok: !!(details && details.length) && !relayStale, stale: relayStale || undefined, secondary: true, status: rel.status, n: details ? details.length : 0, newest: details && details[0] ? details[0].date.slice(0, 10) : null, built,
    via: 'hormuz.data-tracking.net, a republisher of UKMTO incident reports (OGL v3.0)', error: relayStale ? `stale: the relay was last built ${built}` : rel.ok ? (details && details.length ? null : 'parsed no incidents (table format changed?)') : (rel.error || 'HTTP ' + rel.status) });
  const cross = [];
  const nowRows = [];
  for (const [key, daily, now] of [['hormuz', hz, hzNow], ['bab', bab, babNow]]) {
    const d = daily.ok ? parseStraitDaily(key, daily.json) : null, n = now.ok ? parseStraitNow(key, now.json) : null;
    if (d) cross.push(...d);
    if (n) nowRows.push(n);
  }
  const lastPoll = nowRows.map((r) => Date.parse(r.last_poll || '')).filter(isFinite).sort((x, y) => y - x)[0];
  const crossStale = !!lastPoll && Date.now() - lastPoll > RELAY_STALE_H * 3600000;
  status.push({ id: 'CROSSINGS', url: HORMUZ_API + '/api/summary', ok: !!(cross.length && nowRows.length) && !crossStale, stale: crossStale || undefined, secondary: true, status: hzNow.status, n: cross.length + nowRows.length, newest: lastPoll ? new Date(lastPoll).toISOString().slice(0, 10) : null,
    via: 'hormuz.data-tracking.net, ship crossings counted from AIS (CC BY 4.0)', error: crossStale ? 'stale: the counts were last polled ' + new Date(lastPoll).toISOString() : cross.length && nowRows.length ? null : 'no crossing counts: ' + [['Hormuz', hz, hzNow], ['Bab el-Mandeb', bab, babNow]].map(([nm, d, n]) => `${nm} ${d.status || 0}/${n.status || 0}`).join(', ') });
  // IMF PortWatch daily transits (3.19.0), asked at most every PORTWATCH_REFRESH_H hours: otherwise the last run's rows are kept.
  let prevDoc = null;
  try { prevDoc = await getDoc('maritime'); } catch (e) { prevDoc = null; }
  const pwPrev = prevDoc && prevDoc.portwatch && prevDoc.portwatch.fetched ? prevDoc.portwatch : null;
  const pwPrevRows = pwPrev ? (prevDoc.rows || []).filter((r) => r.kind === 'transit' || r.kind === 'transit_day') : [];
  let transits = [], pwMeta = null, pwNote = null, pwFresh = false;
  if (pwPrev && pwPrevRows.length && pwPrev.ok && Date.now() - Date.parse(pwPrev.fetched) < PORTWATCH_REFRESH_H * 3600000) {
    transits = pwPrevRows; pwMeta = pwPrev;
    pwNote = (prevDoc.sources || []).find((x) => x.id === 'PORTWATCH') || null;
  } else {
    const [pl, pd] = await Promise.all([get(PORTWATCH_URLS.list, J), get(PORTWATCH_URLS.daily, J)]);
    const rows = pd.ok ? parsePortwatch(pl.ok ? pl.json : null, pd.json) : null;
    const newest = rows && rows.length ? rows.reduce((x, r) => (r.newest && r.newest > x ? r.newest : x), '') : null;
    const stale = !!newest && Date.now() - Date.parse(newest) > PORTWATCH_STALE_DAYS * 86400000;
    const err = rows && rows.length ? (stale ? `stale: the newest day is ${newest}` : null) : pd.ok ? (pd.json && pd.json.error ? 'ArcGIS error ' + String(pd.json.error.message || pd.json.error.code || '').slice(0, 100) : 'parsed no rows') : (pd.error || 'HTTP ' + pd.status);
    pwNote = { id: 'PORTWATCH', url: PORTWATCH_BASE + 'Daily_Chokepoints_Data/FeatureServer/0', ok: !!(rows && rows.length) && !stale, stale: stale || undefined, secondary: true, status: pd.status, n: rows ? rows.filter((r) => r.kind === 'transit').length : 0, newest, via: 'IMF PortWatch (UN Global Platform), counted from AIS, about four days behind', error: err };
    if (rows && rows.length && !stale) { pwFresh = true; transits = rows; pwMeta = { fetched: new Date().toISOString(), newest, ok: true, credit: PORTWATCH_CREDIT, refresh_hours: PORTWATCH_REFRESH_H }; }
    else if (pwPrevRows.length && pwPrev && Date.now() - Date.parse(pwPrev.fetched) < 7 * 86400000) {
      transits = pwPrevRows; pwMeta = { ...pwPrev, ok: false }; pwNote = { ...pwNote, error: (err || 'no answer') + '; rows kept from the run of ' + pwPrev.fetched.slice(0, 16) + 'Z' };
    }
  }
  if (pwNote) status.push(pwNote);
  let press = [];
  try {
    const items = await sql(`SELECT link, coalesce(title_en, title) AS title, left(summary, 400) AS summary, host, region, lang, published, seen_at FROM ti.item
      WHERE (category = 'maritime' OR host IN ('ukmto.org', 'www.ukmto.org')) AND seen_at > now() - interval '14 days' ORDER BY seen_at DESC LIMIT 3000`);
    press = pressIncidents(items);
    status.push({ id: 'PRESS', url: '/api/search?category=maritime', ok: press.length > 0, status: 200, n: press.length, newest: press.length ? press[0].date : null,
      via: `${new Set(press.map((r) => r.publisher)).size} publishers in the source network, ${items.length} maritime entries read`, error: press.length ? null : 'no incident reported in 14 days of maritime entries' });
  } catch (e) { status.push({ id: 'PRESS', url: '/api/search?category=maritime', ok: false, status: 0, n: 0, error: String(e.message || e).slice(0, 160) }); }
  // No source answered: the run fails with every source's answer kept whole in its record (the thrown message used to be
  // cut at 600 characters, before the memoranda's answers).
  if (!marad.length && !asam.length && !navAll && !ukmto.length && !press.length && !(details && details.length) && !cross.length && !pwFresh) return { run_failed: 'maritime: no source answered: ' + status.map((x) => `${x.id} ${x.status || 0}`).join(', '), sources: status, published: null };
  const doc = maritimeDoc({ marad, asam: asamStale ? [] : asam, navwarn, ukmto, press, details: relayStale ? [] : details, crossings: crossStale ? [] : cross.concat(nowRows), transits, portwatch: pwMeta, status });
  doc.stale_sources = status.filter((x) => x.stale).map((x) => ({ id: x.id, newest: x.newest || null }));
  await recordVolume([['marad', marad.length], ['asam', asam.length], ['navwarn_security', navwarn ? navwarn.rows.length : 0], ['maritime_press', press.length]]);
  return { sources: status.map((x) => x.id + ':' + (x.ok ? x.n : 'fail ' + x.status)), published: await putDoc('maritime', doc), ms: Date.now() - t0 };
}

