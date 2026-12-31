// Offline test for neon/parts/37u-status.mjs (cloud, identity and security-vendor service status): the three feed
// parsers on fixtures shaped like each vendor's answer, link and title handling, the document's last-good rule and the
// job against a stubbed fetch and store. Run from the working root: node test/status_test.mjs .   (after collector_build.py)
// Fixtures are synthetic, built from the documented shapes (Statuspage v2 summary, Google Cloud incidents.json, RSS 2.0
// and Atom); they were not captured from the live feeds.
import assert from 'node:assert';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const ROOT = path.resolve(process.argv[2] || '.');
const M = await import(pathToFileURL(path.join(ROOT, 'neon', 'collector.mjs')).href);
let pass = 0;
const ok = (c, m) => { assert.ok(c, m); pass++; };
const F = Object.fromEntries(M.STATUS_FEEDS.map((f) => [f.id, f]));
const NOW = Date.parse('2026-12-31T12:00:00Z');

ok(M.STATUS_FEEDS.length === 6 && M.STATUS_FEEDS.every((f) => /^https:\/\//.test(f.url) && /^https:\/\//.test(f.page) && f.hosts.length), 'six feeds, each https with link hosts');
ok(new Set(M.STATUS_FEEDS.map((f) => f.id)).size === 6, 'feed ids are unique');

// ---- Statuspage
const SP = { page: { name: 'X' }, status: { indicator: 'minor', description: 'Partially Degraded Service' },
  components: [{ name: 'API', status: 'degraded_performance' }, { name: 'Web', status: 'operational' }, { name: 'Group', group: true, status: 'operational' }, { name: 'DNS', status: 'partial_outage' }],
  incidents: [{ name: 'Elevated API errors', status: 'investigating', impact: 'minor', shortlink: 'https://stspg.io/abc', created_at: '2026-12-31T11:00:00Z' },
    { name: 'Old thing', status: 'resolved', impact: 'minor', shortlink: 'https://www.githubstatus.com/incidents/x' }] };
let p = M.parseStatuspage(SP, F.github);
ok(p.state === 'degraded' && p.components === 3 && p.affected_n === 2 && p.affected.includes('DNS') && p.active === 1, 'minor indicator is degraded; groups and resolved incidents are not counted ' + JSON.stringify(p));
ok(p.notices[0].url === F.github.page, 'a link off the vendor domain (stspg.io) is replaced by the status page');
ok(M.parseStatuspage({ status: { indicator: 'none', description: 'All Systems Operational' }, components: [{ name: 'A', status: 'operational' }], incidents: [] }, F.github).state === 'operational', 'none is operational');
ok(M.parseStatuspage({ status: { indicator: 'none', description: 'ok' }, components: [{ name: 'A', status: 'major_outage' }], incidents: [] }, F.github).state === 'outage', 'a component in major outage beats a lagging indicator');
ok(M.parseStatuspage({ status: { indicator: 'critical', description: 'x' } }, F.github).state === 'outage' && M.parseStatuspage({ status: { indicator: 'maintenance', description: 'x' } }, F.github).state === 'maintenance', 'critical is outage, maintenance is maintenance');
ok(M.parseStatuspage({}, F.github) === null && M.parseStatuspage(null, F.github) === null && M.parseStatuspage({ status: {} }, F.github) === null, 'a body without a status indicator is refused');
ok(M.parseStatuspage({ status: { indicator: 'weird' } }, F.github).state === 'unknown', 'an unknown indicator is unknown, never operational');

// ---- Cloudflare-shaped answer: edge locations are counted apart (counts taken from the live summary of 31 December 2026, names synthetic)
const edgeComps = [];
for (let i = 0; i < 293; i++) edgeComps.push({ name: `City${i} (A${String(i).padStart(2, '0')})`.replace(/A(\d+)/, (m, d) => 'AB' + String.fromCharCode(65 + (i % 26))), status: 'operational' });
for (let i = 0; i < 28; i++) edgeComps.push({ name: `Part${i} (PA${String.fromCharCode(65 + (i % 26))})`, status: 'partial_outage' });
for (let i = 0; i < 29; i++) edgeComps.push({ name: `Maint${i} (MA${String.fromCharCode(65 + (i % 26))})`, status: 'under_maintenance' });
const CF = { status: { indicator: 'minor', description: 'Partially Degraded Service' },
  components: [...edgeComps, { name: 'WARP', status: 'degraded_performance' }, { name: 'CDN', status: 'operational' }],
  incidents: [{ name: 'Incorrect geo location for some WARP users', status: 'investigating', impact: 'minor', shortlink: 'https://www.cloudflarestatus.com/incidents/x', created_at: '2026-12-18T07:25:49Z' }] };
p = M.parseStatuspage(CF, F.cloudflare);
ok(p.state === 'notice' && /28 of 350 edge locations/.test(p.extra) && /29 components under maintenance/.test(p.extra) && p.affected.join() === 'WARP' && p.active === 1, 'Cloudflare: a minor incident and a few edge locations is a notice, with the counts kept ' + JSON.stringify([p.state, p.extra, p.affected]));
ok(M.parseStatuspage({ ...CF, status: { indicator: 'major', description: 'Major Service Outage' } }, F.cloudflare).state === 'outage', 'a major indicator is still an outage');
ok(M.parseStatuspage({ ...CF, incidents: [{ ...CF.incidents[0], impact: 'major' }] }, F.cloudflare).state === 'degraded', 'a major-impact incident keeps the row degraded');
ok(M.parseStatuspage({ ...CF, components: [...CF.components, { name: 'DNS', status: 'partial_outage' }] }, F.cloudflare).state === 'degraded', 'a core component in partial outage keeps the row degraded');
ok(M.parseStatuspage({ ...CF, components: CF.components.map((c, i) => (i < 150 && c.status === 'operational' ? { ...c, status: 'partial_outage' } : c)) }, F.cloudflare).state === 'degraded', 'a quarter or more of the edge in outage keeps the row degraded');
ok(M.parseStatuspage(CF, F.github).state === 'degraded', 'feeds without edge locations (GitHub) keep the vendor indicator');

// ---- Google Cloud
const G = [{ number: '1', begin: '2026-12-31T10:00:00Z', external_desc: 'Increased errors in Cloud Storage', status_impact: 'SERVICE_DISRUPTION', service_name: 'Cloud Storage', uri: 'incidents/abc' },
  { number: '2', begin: '2026-12-30T10:00:00Z', end: '2026-12-30T12:00:00Z', external_desc: 'Resolved one', status_impact: 'SERVICE_OUTAGE', service_name: 'Compute Engine', uri: 'incidents/old' },
  { number: '3', begin: '2026-12-31T11:00:00Z', external_desc: 'Info only', status_impact: 'SERVICE_INFORMATION', service_name: 'BigQuery', uri: 'incidents/info' }];
p = M.parseGcp(G, F.gcp, NOW);
ok(p.state === 'degraded' && p.active === 2 && p.affected.length === 2 && /^Cloud Storage: Increased/.test(p.notices[0].title) && p.notices[0].url === 'https://status.cloud.google.com/incidents/abc', 'open incidents only, worst first, link resolved ' + JSON.stringify(p.notices[0]));
ok(M.parseGcp([...G, { begin: '2026-12-31T09:00:00Z', external_desc: 'Down', status_impact: 'SERVICE_OUTAGE', service_name: 'GKE', uri: 'incidents/g' }], F.gcp, NOW).state === 'outage', 'an open SERVICE_OUTAGE is an outage');
ok(M.parseGcp([G[1]], F.gcp, NOW).state === 'operational' && M.parseGcp([], F.gcp, NOW).state === 'operational', 'no open incident is operational');
ok(M.parseGcp({ error: 1 }, F.gcp, NOW) === null, 'a non-array body is refused');

// ---- RSS and Atom notices
const rss = (items) => `<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>${items}</channel></rss>`;
const item = (t, l, d) => `<item><title>${t}</title><link>${l}</link><pubDate>${d}</pubDate></item>`;
p = M.parseNoticeFeed(rss(item('Recent incident', 'https://status.okta.com/incident/1', 'Wed, 31 Dec 2026 06:00:00 GMT') + item('Old incident', 'https://status.okta.com/incident/0', 'Mon, 29 Dec 2026 06:00:00 GMT')), F.okta, NOW);
ok(p.state === 'notice' && p.active === 1 && p.feed_items === 2 && p.notices[0].title === 'Recent incident', 'one item inside 24 hours is a notice');
ok(M.parseNoticeFeed(rss(item('Old incident', 'https://status.okta.com/incident/0', 'Mon, 29 Dec 2026 06:00:00 GMT')), F.okta, NOW).state === 'quiet', 'only old items is quiet, not operational');
ok(M.parseNoticeFeed(rss(''), F.azure, NOW).state === 'quiet', 'an empty feed is quiet');
ok(M.parseNoticeFeed(rss(item('Phish', 'https://evil.example/x', 'Wed, 31 Dec 2026 06:00:00 GMT')), F.zscaler, NOW).notices[0].url === F.zscaler.page, 'an off-domain item link is replaced by the status page');
ok(M.parseNoticeFeed(rss(item('Plain', 'http://status.okta.com/x', 'Wed, 31 Dec 2026 06:00:00 GMT')), F.okta, NOW).notices[0].url === F.okta.page, 'an http link is replaced by the status page');
ok(M.parseNoticeFeed(rss(item('Future', 'https://status.okta.com/f', 'Sun, 05 Jan 2027 06:00:00 GMT')), F.okta, NOW).state === 'quiet', 'a future-dated item is not a notice');
ok(M.parseNoticeFeed('<html>Just a moment...</html>', F.azure, NOW) === null, 'an HTML answer (a challenge page) is refused');
const atom = `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Atom notice</title><link rel="alternate" href="https://trust.zscaler.com/zscaler.net/posts/1"/><updated>2026-12-31T09:30:00Z</updated></entry></feed>`;
ok(M.parseNoticeFeed(atom, F.zscaler, NOW).notices[0].title === 'Atom notice' && M.parseNoticeFeed(atom, F.zscaler, NOW).notices[0].url.endsWith('/posts/1'), 'Atom entries are read');
ok(M.parseNoticeFeed(rss(item('x'.repeat(400), 'https://status.okta.com/1', 'Wed, 31 Dec 2026 06:00:00 GMT')), F.okta, NOW).notices[0].title.length === M.STATUS_TITLE_MAX, 'titles are cut to the limit');

// ---- the document
const good = (f) => ({ ok: true, p: f === 'github' ? M.parseStatuspage(SP, F.github) : { state: 'operational', summary: 'fine', components: null, affected: [], affected_n: 0, notices: [], active: 0 } });
const reads = Object.fromEntries(M.STATUS_FEEDS.map((f) => [f.id, good(f.id)]));
let d = M.statusDoc(reads, null, NOW);
ok(d.count === 6 && d.answered === 6 && d.rows[0].id === 'github' && d.rows[0].state === 'degraded', 'worst state first');
ok(d.attribution.includes('CC BY 4.0') && d.window_h === 24 && d.rows.every((r) => r.url && r.feed_url && r.checked_at === '2026-12-31T12:00:00.000Z'), 'attribution, window and links on every row');
const reads2 = { ...reads, okta: { ok: false, error: 'HTTP 503' }, gcp: { ok: false, error: 'HTTP 0 aborted' } };
const prev = { rows: [{ id: 'okta', state: 'quiet', ok_at: '2026-12-31T11:45:00.000Z' }, { id: 'gcp', state: 'unknown', last_state: 'operational', ok_at: '2026-12-31T10:00:00.000Z' }] };
d = M.statusDoc(reads2, prev, NOW);
const okta = d.rows.find((r) => r.id === 'okta'), gcp = d.rows.find((r) => r.id === 'gcp');
ok(okta.state === 'unknown' && okta.last_state === 'quiet' && okta.ok_at === '2026-12-31T11:45:00.000Z' && okta.error === 'HTTP 503', 'a failed read is unknown with the last good state beside it');
ok(gcp.state === 'unknown' && gcp.last_state === 'operational', 'unknown stays unknown across runs and keeps the last real state');
ok(d.answered === 4 && d.by_state.unknown === 2, 'counts');
ok(M.statusDoc({}, null, NOW).rows.every((r) => r.state === 'unknown'), 'no reads at all: every row unknown');

// ---- the job, with the network and the store stubbed
const realFetch = globalThis.fetch;
const bodies = { 'www.cloudflarestatus.com': JSON.stringify(SP), 'www.githubstatus.com': JSON.stringify(SP), 'status.cloud.google.com': JSON.stringify(G),
  'azure.status.microsoft': rss(''), 'feeds.feedburner.com': rss(''), 'trust.zscaler.com': 'blocked' };
let mode = 'ok';
globalThis.fetch = async (url) => {
  const host = new URL(String(url)).hostname;
  if (mode === 'down') return new Response('x', { status: 503 });
  if (host === 'trust.zscaler.com' && mode === 'ok') return new Response('<html>challenge</html>', { status: 200 });
  return new Response(bodies[host] || '', { status: 200 });
};
try {
  const r = await M.readStatusFeed(F.github, NOW);
  ok(r.state === 'degraded', 'readStatusFeed over a stubbed fetch');
  let threw = '';
  try { await M.readStatusFeed(F.zscaler, NOW); } catch (e) { threw = e.message; }
  ok(/unexpected answer/.test(threw), 'a 200 that is not a feed is an error: ' + threw);
  mode = 'down';
  threw = '';
  try { await M.readStatusFeed(F.github, NOW); } catch (e) { threw = e.message; }
  ok(/HTTP 503/.test(threw), 'an HTTP error is an error: ' + threw);
  const j = await M.jobStatus();
  ok(j.run_failed && /no status feed answered/.test(j.run_failed), 'every feed down fails the run');
} finally { globalThis.fetch = realFetch; }

// ---- wiring
ok(typeof M.plan === 'function' && M.plan(new Date('2026-12-31T12:04:00Z')).includes('status') && M.plan(new Date('2026-12-31T12:19:00Z')).includes('status') && M.plan(new Date('2026-12-31T12:34:00Z')).includes('status') && !M.plan(new Date('2026-12-31T12:49:00Z')).includes('status'), 'status runs in the :04, :19 and :34 slots');
console.log(`status tests: ${pass} checks passed`);
