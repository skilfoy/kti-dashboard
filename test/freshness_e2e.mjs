// Browser check of data age, the kept last good copy, the one time range and the layer finder, with the live service
// faked in the browser. Needs Chromium and a built site (pipeline/site_build.py).
//   node test/freshness_e2e.mjs [--url http://localhost:4173]
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require('playwright');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => { const i = process.argv.indexOf(k); return i > 0 ? process.argv[i + 1] : d; };
let URL_ = arg('--url', '');
let server = null;
if (!URL_) {
  const port = 4800 + Math.floor(Math.random() * 500);
  server = spawn(process.execPath, [path.join(ROOT, 'test', 'dev_server.mjs'), '--port', String(port)], { stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((r) => server.stdout.once('data', r));
  URL_ = `http://localhost:${port}`;
}
const problems = [];
const check = (c, m) => { if (!c) problems.push(m); };
const ago = (min) => new Date(Date.now() - min * 60000).toISOString();
const day = (back) => new Date(Date.now() - back * 864e5).toISOString().slice(0, 10);

const answers = {
  '/api/threatmap': { generated: ago(0), served_from: 'store', layers: { c2: { name: 'Feodo', ok: true, listed: 2 }, ioc: { name: 'ThreatFox', ok: true, listed: 1 }, src: { name: 'DShield', ok: true, listed: 1 } },
    rows: [
      { kind: 'node', layer: 'c2', ip: '198.51.100.1', port: 443, lat: 50, lon: 30, cc: 'UA', family: 'x', first_seen: ago(3000), last_seen: ago(30) },
      { kind: 'node', layer: 'c2', ip: '198.51.100.2', port: 443, lat: 40, lon: -100, cc: 'US', family: 'x', first_seen: ago(9000), last_seen: ago(3 * 1440) },
      { kind: 'node', layer: 'ioc', ip: '198.51.100.3', port: 80, lat: 51, lon: 10, cc: 'DE', family: 'y', first_seen: ago(120), last_seen: ago(120) },
      { kind: 'node', layer: 'src', ip: '198.51.100.4', port: 0, lat: 35, lon: 139, cc: 'JP', family: 'scanning' },
    ] },
  '/api/gdelt-events': { generated: ago(0), latest: ago(10), hours: 24, rows: [
    { kind: 'flow', src_lat: 50, src_lon: 30, dst_lat: 48, dst_lon: 35, root: 19, code: '190', n: 3, m: 9, articles: 3, h: 0 },
    { kind: 'flow', src_lat: 40, src_lon: -100, dst_lat: 33, dst_lon: 44, root: 18, code: '180', n: 2, m: 4, articles: 2, h: 5 },
    { kind: 'flow', src_lat: 30, src_lon: 31, dst_lat: 31, dst_lon: 34, root: 17, code: '170', n: 2, m: 4, articles: 2, h: 20 },
  ] },
  '/api/history': { generated: ago(0), rows: [
    { cc: 'UA', name: 'Ukraine', start_at: ago(50), end_at: null, level: 'critical', ongoing: true },
    { cc: 'IR', name: 'Iran', start_at: ago(5 * 1440), end_at: ago(4 * 1440), level: 'warning', ongoing: false },
  ] },
  '/api/ransomware': { generated: ago(0), rows: [
    { victim: 'A', cc: 'US', date: day(0), added: day(0), url: 'https://example.org/a' },
    { victim: 'B', cc: 'DE', date: day(10), added: day(10), url: 'https://example.org/b' },
  ] },
};
// The collector's health answer: infra last stored 200 minutes ago against a 30-minute rhythm (late); ioda 10 minutes ago.
answers['/api/health'] = { service: 'threat-feeds', at: ago(0), upstreams: {}, collector: { ok: true, checked_at: ago(5),
  feeds: [{ feed: 'feodo', ok: true, state: 'up' }, { feed: 'urlhaus', ok: true, state: 'up' }, { feed: 'epss', ok: false, state: 'down' }, { feed: 'ukmto', ok: false, state: 'known_gap', gap: 'blocks bots' }],
  jobs: [{ job: 'infra', ok: true, last_run: ago(20), last_ok: ago(200), runs_24h: 48 }, { job: 'ioda', ok: true, last_run: ago(10), last_ok: ago(10), runs_24h: 96 }, { job: 'gdelt', ok: false, last_run: ago(5), last_ok: ago(40), runs_24h: 96, error: 'x' }] } };
answers['/api/report'] = { id: 'R-1', type: 'brief', q: 'test', status: 'done', model: 'm', created_at: ago(300), started_at: ago(299), done_at: ago(298), body: 'Body', steps: [], corpus: {},
  sources: [{ n: 1, title: 'A', url: 'https://example.org/a', published: ago(298 + 180) }, { n: 2, title: 'B', url: 'https://example.org/b', published: ago(298 + 60 * 30) }, { n: 3, title: 'C', url: 'https://example.org/c' }] };
let down = false;
const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1400, height: 900 } })).newPage();
page.on('pageerror', (e) => problems.push('pageerror: ' + e.message));
await page.route('**/api/**', (route) => {
  const u = new URL(route.request().url());
  const body = answers[u.pathname];
  if (down) return route.abort();
  if (!body) return route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"offline in this test"}' });
  return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
});
await page.goto(URL_ + '/', { waitUntil: 'load' });
await page.waitForFunction(() => window.dash && window.dash.data('live_threatmap').status === 'ok' && window.dash.data('live_gdelt').status === 'ok', null, { timeout: 30000 });
await page.click('#tab-map');
await page.waitForTimeout(1500);

const counts = () => page.evaluate(() => ({ nodes: TI.pew.nodes().length, flows: TI.pew.flows().length, outages: TI.pew.outages().length, attacks: TI.pew.attacksAll().length }));
const setRange = async (r) => { await page.click(`[data-range="${r}"]`); await page.waitForTimeout(200); };
let c = await counts();
check(c.nodes === 4 && c.flows === 3 && c.outages === 2 && c.attacks === 2, 'all: every record shows ' + JSON.stringify(c));
await setRange('1h'); c = await counts();
check(c.nodes === 2 && c.flows === 1 && c.outages === 1 && c.attacks === 1, '1 h: the newest, ongoing and undated records stay ' + JSON.stringify(c));
await setRange('6h'); c = await counts();
check(c.nodes === 3 && c.flows === 2 && c.outages === 1, '6 h ' + JSON.stringify(c));
await setRange('24h'); c = await counts();
check(c.nodes === 3 && c.flows === 3 && c.outages === 1 && c.attacks === 1, '24 h ' + JSON.stringify(c));
await setRange('7d'); c = await counts();
check(c.nodes === 4 && c.outages === 2 && c.attacks === 1, '7 days ' + JSON.stringify(c));
await setRange('30d'); c = await counts();
check(c.attacks === 2, '30 days brings back the attack from ten days ago ' + JSON.stringify(c));
await setRange('7d');
check(await page.evaluate(() => document.querySelector('[data-range="7d"]').getAttribute('aria-pressed') === 'true' && document.querySelector('[data-range="1h"]').getAttribute('aria-pressed') === 'false'), 'the chosen range is pressed');
check(await page.evaluate(() => /last 7 days/.test(document.getElementById('map-range-note').textContent)), 'the note names the range');
await page.reload({ waitUntil: 'load' });
await page.waitForFunction(() => window.dash && window.dash.data('live_threatmap').status === 'ok', null, { timeout: 30000 });
check(await page.evaluate(() => TI.pew.opt.range === '7d'), 'the range is remembered');
await page.click('#tab-map');
await page.waitForTimeout(800);
await setRange('all');

// Layer finder.
await page.fill('#map-layer-find', 'fire');
const shown = await page.evaluate(() => [...document.querySelectorAll('[data-layerpick] .ti-chip')].filter((b) => !b.hidden).map((b) => b.id));
check(shown.join() === 'map-fires', 'the finder narrows to the matching layer: ' + shown.join());
const before = await page.evaluate(() => TI.pew.opt.fires);
await page.press('#map-layer-find', 'Enter');
check(await page.evaluate((b) => TI.pew.opt.fires === !b, before), 'Enter switches the one layer left');
await page.fill('#map-layer-find', '');
check(await page.evaluate(() => [...document.querySelectorAll('[data-layerpick] .ti-chip')].every((b) => !b.hidden)), 'clearing the finder shows every layer');

// Data age, then a failed refresh keeps the last good copy.
const age = () => page.evaluate(() => { const e = document.querySelector('#map-out-card .ti-age'); return e ? { text: e.textContent, state: e.dataset.state } : null; });
await page.evaluate(() => TI.freshness.sweep());
let a = await age();
check(a && a.state === 'ok' && /^Collector stored 10 min ago$/.test(a.text), 'a card shows when the collector stored its data: ' + JSON.stringify(a));
const mapAge = await page.evaluate(() => { const e = document.querySelector('#map-fam-card .ti-age'); return e ? { text: e.textContent, state: e.dataset.state } : null; });
check(mapAge && mapAge.state === 'late' && /^Collector stored 3 h ago, late$/.test(mapAge.text), 'a stalled job reads as late data though the page just fetched it: ' + JSON.stringify(mapAge));
const foot = await page.evaluate(() => document.getElementById('ti-coverage').textContent);
check(/2 of 4 source feeds answering/.test(foot) && /1 down, 1 known gap/.test(foot) && /1 late, 1 failed/.test(foot) && /Checked 5 min ago/.test(foot), 'the footer counts feeds and jobs: ' + foot);
const rowsBefore = await page.evaluate(() => dash.data('live_outages').rows.length);
down = true;
await page.evaluate(() => TI.refreshLive());
await page.waitForTimeout(800);
await page.evaluate(() => TI.freshness.sweep());
a = await age();
check(a && a.state === 'kept' && /^Last good copy/.test(a.text), 'a failed refresh says the card holds the last good copy: ' + JSON.stringify(a));
check(await page.evaluate(() => dash.data('live_outages').rows.length) === rowsBefore, 'the last good rows stay on the page');
check(await page.evaluate(() => document.getElementById('ti-refresh-note').textContent.includes('last good copy')), 'the header note counts them');
down = false;
await page.evaluate(() => TI.refreshLive());
await page.waitForTimeout(800);
await page.evaluate(() => TI.freshness.sweep());
a = await age();
check(a && a.state === 'ok', 'the next good answer clears it: ' + JSON.stringify(a));

// The last good copy survives a reload while the service is down.
await page.waitForTimeout(500);
down = true;
await page.reload({ waitUntil: 'load' });
await page.waitForFunction(() => window.dash && window.dash.data('live_threatmap').status !== 'loading', null, { timeout: 30000 });
await page.waitForTimeout(500);
const back = await page.evaluate(() => { const d = dash.data('live_threatmap'); return { status: d.status, kept: d.kept, n: d.rows.length, err: d.lastError }; });
check(back.status === 'ok' && back.kept && back.n > 3 && /browser kept/.test(back.err), 'a reload with the service down shows the copy this browser kept: ' + JSON.stringify(back));
down = false;

// A model report says how old its newest source was.
await page.goto(URL_ + '/#search?report=R-1', { waitUntil: 'load' });
await page.waitForFunction(() => /newest source/.test((document.getElementById('report-meta') || {}).textContent || ''), null, { timeout: 15000 }).catch(() => {});
const rm = await page.evaluate(() => (document.getElementById('report-meta') || {}).textContent || '');
check(/newest source 3 h old when written, 8 h old now; 1 of its sources are undated/.test(rm), 'the report names its newest source age: ' + rm);

// On a phone the age marks wrap and never push the page sideways.
{
  const ph = await (await browser.newContext({ viewport: { width: 390, height: 844 } })).newPage();
  await ph.route('**/api/**', (route) => {
    const body = answers[new URL(route.request().url()).pathname];
    return body ? route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) }) : route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"offline in this test"}' });
  });
  await ph.goto(URL_ + '/', { waitUntil: 'load' });
  await ph.waitForFunction(() => window.dash && window.dash.data('live_health').status === 'ok', null, { timeout: 30000 });
  for (const t of ['brief', 'map', 'theaters', 'sources']) {
    await ph.click('#tab-' + t);
    await ph.waitForTimeout(900);
    await ph.evaluate(() => TI.freshness.sweep());
    const over = await ph.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    check(over <= 1, `390px ${t}: page scrolls sideways by ${over}px`);
  }
}
await browser.close();
if (server) server.kill();
if (problems.length) { console.error('FAIL\n- ' + problems.join('\n- ')); process.exit(1); }
console.log('PASS freshness, time range and layer finder');
