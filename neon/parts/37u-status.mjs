// ---------------------------------------------------------------- service status (3.20.0)
// Whether the cloud, identity and security-vendor services the dashboard's readers depend on are up, read from each
// vendor's own public status feed. One document ("status"), every 15 minutes, no database table: a failed read keeps
// the vendor's last good state and marks it unknown, so a feed that goes dark never shows as "operational".
//
// What is kept: the vendor's overall state, its own component names and notice titles (cut to 140 characters), links
// back to its status page and times. Incident bodies and updates are not copied.
//
// Feeds (terms read 31 December 2026; none states a licence or a bar on reading it):
//   github, cloudflare   Atlassian Statuspage v2 summary.json. Both vendors document these as their public API
//                        (githubstatus.com/api, cloudflarestatus.com/api); Cloudflare asks for an identifying
//                        User-Agent with a contact URL, which fetchT sends, and for polling instead of scraping.
//   gcp                  Google Cloud Service Health incidents.json. The Google Cloud documentation names the JSON
//                        history file and the RSS feed as public and open to integrations; its text is CC BY 4.0, so
//                        the document carries the credit.
//   azure, okta, zscaler RSS or Atom feeds the vendors publish for this purpose (Microsoft Learn names the Azure status
//                        feed; Okta's support article names its feed; Zscaler Trust lists its feed). A feed lists
//                        notices, not states: the row says "notice" while an item is under 24 hours old and "quiet"
//                        otherwise, which is not the same as "operational".
// Not added, and why (docs/service-status.md): AWS (its guide calls the RSS format unstable and points to EventBridge,
// which needs an account), Duo, CrowdStrike and Microsoft Entra (no public feed found), Auth0 (feeds are per tenant).
export const STATUS_WINDOW_H = 24;
export const STATUS_TITLE_MAX = 140;
export const STATUS_FEEDS = [
  { id: 'cloudflare', name: 'Cloudflare', group: 'Cloud and edge', type: 'statuspage', url: 'https://www.cloudflarestatus.com/api/v2/summary.json', page: 'https://www.cloudflarestatus.com/', hosts: ['cloudflarestatus.com'],
    // Cloudflare lists one component per edge location, named with its airport code in brackets ("Bangkok (BKK)"). A few of them
    // are always in partial outage or maintenance, so they are counted apart and do not set the row's state by themselves.
    edge: /\([A-Z]{3}\)\s*$/ },
  { id: 'github', name: 'GitHub', group: 'Cloud and edge', type: 'statuspage', url: 'https://www.githubstatus.com/api/v2/summary.json', page: 'https://www.githubstatus.com/', hosts: ['githubstatus.com'] },
  { id: 'gcp', name: 'Google Cloud', group: 'Cloud and edge', type: 'gcp', url: 'https://status.cloud.google.com/incidents.json', page: 'https://status.cloud.google.com/', hosts: ['cloud.google.com'] },
  { id: 'azure', name: 'Microsoft Azure', group: 'Cloud and edge', type: 'rss', url: 'https://azure.status.microsoft/en-us/status/feed/', page: 'https://azure.status.microsoft/status', hosts: ['azure.status.microsoft', 'status.azure.com', 'azure.microsoft.com'] },
  { id: 'okta', name: 'Okta', group: 'Identity', type: 'rss', url: 'https://feeds.feedburner.com/OktaStatusRSS', page: 'https://status.okta.com/', hosts: ['okta.com'] },
  { id: 'zscaler', name: 'Zscaler', group: 'Security vendors', type: 'rss', url: 'https://trust.zscaler.com/rss-feed', page: 'https://trust.zscaler.com/', hosts: ['zscaler.com', 'zscaler.net', 'zscalerone.net', 'zscalertwo.net', 'zscalerthree.net', 'zscloud.net', 'zscalerbeta.net'] },
];
export const STATUS_ATTRIBUTION = 'Status as each vendor publishes it; every row links to the vendor\'s own status page. Google Cloud Service Health text is CC BY 4.0 (Google). Titles are the vendors\' own words, cut to ' + STATUS_TITLE_MAX + ' characters.';
// Worst first, for the panel's sort and the document's counts.
export const STATUS_RANK = { outage: 5, degraded: 4, notice: 3, maintenance: 2, unknown: 1, quiet: 0, operational: 0 };

const stClip = (s, n = STATUS_TITLE_MAX) => { const t = String(s == null ? '' : s).replace(/\s+/g, ' ').trim(); return t.length > n ? t.slice(0, n - 1).trimEnd() + '\u2026' : t; };
// A link from a feed is kept only when it is https on one of the vendor's own domains; otherwise the row's link is the
// vendor's status page.
export function statusLink(raw, feed) {
  try {
    const u = new URL(String(raw || ''));
    if (u.protocol !== 'https:') return feed.page;
    return feed.hosts.some((h) => u.hostname === h || u.hostname.endsWith('.' + h)) ? u.href : feed.page;
  } catch { return feed.page; }
}
const stIso = (v) => { const t = typeof v === 'number' ? v * (v < 1e12 ? 1000 : 1) : Date.parse(v); return isFinite(t) ? new Date(t).toISOString() : null; };

// Statuspage v2 summary: status.indicator (none, minor, major, critical, maintenance), components (operational,
// degraded_performance, partial_outage, major_outage, under_maintenance) and the unresolved incidents.
export function parseStatuspage(j, feed) {
  if (!j || typeof j !== 'object' || !j.status || typeof j.status.indicator !== 'string') return null;
  const ind = j.status.indicator;
  const comps = (Array.isArray(j.components) ? j.components : []).filter((c) => c && !c.group && c.name && c.status);
  const isEdge = (c) => !!feed.edge && feed.edge.test(String(c.name));
  const core = comps.filter((c) => !isEdge(c)), edge = comps.filter(isEdge);
  const hit = (c) => c.status === 'partial_outage' || c.status === 'major_outage' || c.status === 'degraded_performance';
  const bad = core.filter(hit);
  const maint = comps.filter((c) => c.status === 'under_maintenance').length;
  const edgeHit = edge.filter((c) => c.status === 'partial_outage' || c.status === 'major_outage').length;
  const incidents = (Array.isArray(j.incidents) ? j.incidents : []).filter((i) => i && i.name && i.status !== 'resolved' && i.status !== 'postmortem');
  let state = ind === 'none' ? 'operational' : ind === 'minor' ? 'degraded' : ind === 'major' || ind === 'critical' ? 'outage' : ind === 'maintenance' ? 'maintenance' : 'unknown';
  // The overall indicator can lag the components: a component in major outage is an outage for the row. Edge locations do not count here.
  if (state === 'operational' && core.some((c) => c.status === 'major_outage')) state = 'outage';
  else if (state === 'operational' && bad.length) state = 'degraded';
  // A feed with edge locations: a minor indicator held up only by minor incidents and a few locations is a notice, not degraded service.
  // The counts stay in the row's "extra" text.
  if (feed.edge && state === 'degraded' && ind === 'minor' && !core.some((c) => c.status === 'partial_outage' || c.status === 'major_outage')
    && incidents.every((i) => !i.impact || i.impact === 'none' || i.impact === 'minor') && (!edge.length || edgeHit / edge.length < 0.25)) state = 'notice';
  const extra = [];
  if (edge.length) extra.push(`${edgeHit} of ${edge.length} edge locations in partial or major outage`);
  if (maint) extra.push(`${maint} component${maint === 1 ? '' : 's'} under maintenance`);
  return { state, summary: stClip(j.status.description || ''), extra: extra.join('; ') || null, components: comps.length, affected: bad.slice(0, 6).map((c) => stClip(c.name, 60)), affected_n: bad.length,
    notices: incidents.slice(0, 3).map((i) => ({ title: stClip(i.name), url: statusLink(i.shortlink, feed), since: stIso(i.created_at || i.updated_at), impact: String(i.impact || '') })), active: incidents.length };
}

// Google Cloud incidents.json: one object per incident with begin, end (absent while it runs), status_impact
// (SERVICE_INFORMATION, SERVICE_DISRUPTION, SERVICE_OUTAGE), service_name, external_desc and uri.
export function parseGcp(j, feed, now = Date.now()) {
  if (!Array.isArray(j)) return null;
  const open = j.filter((i) => i && !i.end && i.external_desc && (!i.begin || Date.parse(i.begin) <= now + 3600000));
  const impact = (i) => String(i.status_impact || '');
  const state = open.some((i) => impact(i) === 'SERVICE_OUTAGE') ? 'outage' : open.some((i) => impact(i) === 'SERVICE_DISRUPTION') ? 'degraded' : open.length ? 'notice' : 'operational';
  const rank = (i) => (impact(i) === 'SERVICE_OUTAGE' ? 2 : impact(i) === 'SERVICE_DISRUPTION' ? 1 : 0);
  open.sort((a, b) => rank(b) - rank(a) || Date.parse(b.begin || 0) - Date.parse(a.begin || 0));
  const services = [...new Set(open.map((i) => stClip(i.service_name, 60)).filter(Boolean))];
  return { state, summary: open.length ? `${open.length} open incident${open.length === 1 ? '' : 's'}` : 'No open incident', components: null, affected: services.slice(0, 6), affected_n: services.length,
    notices: open.slice(0, 3).map((i) => ({ title: stClip((i.service_name ? i.service_name + ': ' : '') + i.external_desc), url: statusLink(i.uri ? new URL(i.uri, 'https://status.cloud.google.com/').href : '', feed), since: stIso(i.begin), impact: impact(i) })), active: open.length };
}

// RSS or Atom items: a notice while its date is inside the window. An item without a date is not counted (it cannot be
// placed in time), and the row says how many items the feed held.
export function parseNoticeFeed(xml, feed, now = Date.now()) {
  const items = parseFeedItems(xml);
  if (!items) return null;
  const cut = now - STATUS_WINDOW_H * 3600000;
  const recent = items.filter((i) => i.published && Date.parse(i.published) >= cut && Date.parse(i.published) <= now + 3600000).sort((a, b) => Date.parse(b.published) - Date.parse(a.published));
  return { state: recent.length ? 'notice' : 'quiet', summary: recent.length ? `${recent.length} notice${recent.length === 1 ? '' : 's'} in ${STATUS_WINDOW_H} hours` : `No notice in ${STATUS_WINDOW_H} hours`, components: null, affected: [], affected_n: 0,
    notices: recent.slice(0, 3).map((i) => ({ title: stClip(i.title), url: statusLink(i.link, feed), since: i.published, impact: '' })), active: recent.length, feed_items: items.length };
}

export async function readStatusFeed(feed, now = Date.now()) {
  const asJson = feed.type !== 'rss';
  const r = await get(feed.url, { as: asJson ? 'json' : 'text', timeout: 12000, headers: { accept: asJson ? 'application/json' : 'application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8' } });
  if (!r.ok) throw new Error('HTTP ' + r.status + (r.error ? ' ' + String(r.error).slice(0, 80) : ''));
  const p = feed.type === 'statuspage' ? parseStatuspage(r.json, feed) : feed.type === 'gcp' ? parseGcp(r.json, feed, now) : parseNoticeFeed(r.text, feed, now);
  if (!p) throw new Error('unexpected answer');
  return p;
}

// Builds the document from this run's reads and the previous document (for last-good state). Pure.
export function statusDoc(reads, prev, now = Date.now()) {
  const was = new Map(((prev && prev.rows) || []).map((r) => [r.id, r]));
  const iso = new Date(now).toISOString();
  const rows = STATUS_FEEDS.map((f) => {
    const base = { kind: 'service', id: f.id, name: f.name, group: f.group, feed_type: f.type, url: f.page, feed_url: f.url, checked_at: iso };
    const rd = reads[f.id];
    if (rd && rd.ok) return { ...base, state: rd.p.state, summary: rd.p.summary, extra: rd.p.extra ?? null, active: rd.p.active, components: rd.p.components, affected: rd.p.affected, affected_n: rd.p.affected_n, notices: rd.p.notices, feed_items: rd.p.feed_items ?? null, ok_at: iso, error: null };
    const old = was.get(f.id) || {};
    // Never shown as healthy on a failed read: the state is unknown, and the last good one is kept beside it.
    return { ...base, state: 'unknown', summary: 'Feed did not answer', extra: null, active: null, components: old.components ?? null, affected: [], affected_n: 0, notices: [], feed_items: null,
      last_state: old.state === 'unknown' ? old.last_state || null : old.state || null, ok_at: old.ok_at || null, error: stClip(rd ? rd.error : 'not read', 100) };
  });
  const by = {};
  for (const r of rows) by[r.state] = (by[r.state] || 0) + 1;
  rows.sort((a, b) => (STATUS_RANK[b.state] || 0) - (STATUS_RANK[a.state] || 0) || a.name.localeCompare(b.name));
  return { source: 'Vendor status feeds: Cloudflare, GitHub, Google Cloud, Microsoft Azure, Okta, Zscaler', generated: iso, served_from: 'store', count: rows.length, answered: rows.filter((r) => !r.error).length,
    by_state: by, window_h: STATUS_WINDOW_H, attribution: STATUS_ATTRIBUTION,
    note: 'Statuspage feeds (Cloudflare, GitHub) and Google Cloud report a state. Azure, Okta and Zscaler publish notices only: "notice" means one is under 24 hours old, "quiet" means none is, and neither says the service is healthy. "unknown" means the feed did not answer this run.', rows };
}

export async function jobStatus(opts = {}) {
  const t0 = Date.now();
  const reads = {};
  await Promise.all(STATUS_FEEDS.map(async (f) => {
    try { reads[f.id] = { ok: true, p: await readStatusFeed(f) }; } catch (e) { reads[f.id] = { ok: false, error: String((e && e.message) || e) }; }
  }));
  let prev = null;
  try { prev = await getDoc('status'); } catch { /* first run, or the store did not answer: no last-good state */ }
  const doc = statusDoc(reads, prev);
  const failed = STATUS_FEEDS.filter((f) => !reads[f.id].ok).map((f) => f.id + ': ' + reads[f.id].error);
  if (failed.length === STATUS_FEEDS.length) return { run_failed: 'no status feed answered: ' + failed.join('; '), ms: Date.now() - t0 };
  const published = await putDoc('status', doc);
  return { answered: doc.answered, of: doc.count, by_state: doc.by_state, failed, published, ms: Date.now() - t0 };
}
