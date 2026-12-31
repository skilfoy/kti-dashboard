// ---------------------------------------------------------------- travel advisories and the public breach list (3.21.0)
// Two keyless public reads, each published as a document the site reads:
//   advisories  the U.S. State Department's travel advisories, one row per country: level 1 to 4 (exercise normal
//               precautions, increased caution, reconsider travel, do not travel), when it was published and last
//               updated, the summary and the link. Read every six hours. U.S. government work, public domain; the
//               card still names the Department. The level is the Department's advice to U.S. travellers, not a
//               measure of what is happening in the country, and not an input of the country scores.
//   breaches    Have I Been Pwned's public list of breaches (https://haveibeenpwned.com/api/v3/breaches): name, domain,
//               dates, accounts, data classes. Read daily. CC BY 4.0: the credit "Have I Been Pwned" with a link is
//               required, so the document carries it and every page that shows the list prints it.
// A failed read keeps the last good document (the job throws and nothing is published). No key is needed for either;
// HIBP asks for a user-agent, so the reads declare the collector and the public data-sources page, with no personal contact.
export const ADVISORY = {
  JSON_URL: 'https://cadataapi.state.gov/api/TravelAdvisories', RSS_URL: 'https://travel.state.gov/_res/rss/TAsTWs.xml', PAGE_URL: 'https://travel.state.gov/content/travel/en/traveladvisories/traveladvisories.html',
  OWNER: 'U.S. Department of State, Bureau of Consular Affairs', LICENCE: 'U.S. government work, public domain', SUMMARY_CHARS: 600,
  LEVELS: { 1: 'Exercise normal precautions', 2: 'Exercise increased caution', 3: 'Reconsider travel', 4: 'Do not travel' },
};
export const ADVISORY_UA = 'threat-feeds-collector/1.0 (travel advisories and breach list, open data; +https://intel.kilfoycyber.com/data-sources)';
export const BREACH = {
  URL: 'https://haveibeenpwned.com/api/v3/breaches', PAGE_URL: 'https://haveibeenpwned.com/PwnedWebsites', ATTRIBUTION: 'Have I Been Pwned', ATTRIBUTION_URL: 'https://haveibeenpwned.com',
  LICENCE: 'CC BY 4.0', RECENT_DAYS: 90, RECENT_MAX: 200, LARGEST: 25, DESC_CHARS: 300,
};
const advCc = (x) => { const s = String(x || '').trim().toUpperCase(); return /^[A-Z]{2}$/.test(s) ? s : null; };
const advDate = (x) => { const ms = Date.parse(String(x || '')); return isFinite(ms) ? new Date(ms).toISOString() : null; };
export const plainText = (html, n) => {
  const t = String(html == null ? '' : html).replace(/<(script|style)[\s\S]*?<\/\1>/gi, ' ').replace(/<br\s*\/?>|<\/p>|<\/li>/gi, ' ').replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0*39;|&apos;/g, "'").replace(/&#(\d+);/g, (m, d) => String.fromCodePoint(+d))
    .replace(/\s+/g, ' ').trim();
  return t.length > n ? t.slice(0, n - 1).replace(/\s+\S*$/, '') + '…' : t;
};
// "Afghanistan - Level 4: Do Not Travel" -> { country: 'Afghanistan', level: 4 }. A title with no level (a worldwide alert) is not a country row.
export function parseAdvisoryTitle(title) {
  const m = /^(.*?)\s+[-–—]\s+Level\s+([1-4])\b/i.exec(String(title || '').trim());
  return m ? { country: m[1].trim(), level: +m[2] } : null;
}
function advisoryRow(title, link, ccs, published, updated, summary) {
  const t = parseAdvisoryTitle(title);
  if (!t) return null;
  return { kind: 'advisory', cc: ccs.map(advCc).find(Boolean) || null, country: t.country, level: t.level, level_text: ADVISORY.LEVELS[t.level], title: String(title).trim(),
    published_at: advDate(published), updated_at: advDate(updated) || advDate(published), summary: plainText(summary, ADVISORY.SUMMARY_CHARS), link: link || ADVISORY.PAGE_URL };
}
// The JSON API answers an array of { Title, Link, Category: [country tags], Summary (HTML), id, Published, Updated }.
export function parseAdvisoriesJson(j) {
  const arr = Array.isArray(j) ? j : (j && (j.items || j.data)) || [];
  const out = [];
  for (const a of arr) {
    if (!a) continue;
    const r = advisoryRow(a.Title || a.title, a.Link || a.link, [].concat(a.Category || a.category || []), a.Published || a.published || a.pubDate, a.Updated || a.updated, a.Summary || a.summary);
    if (r) out.push(r);
  }
  return out;
}
// The older RSS feed carries the same titles, links, dates and a country tag per item.
export function parseAdvisoriesRss(xml) {
  const out = [], tag = (s, n) => { const m = new RegExp(`<${n}(?:\\s[^>]*)?>([\\s\\S]*?)</${n}>`, 'i').exec(s); return m ? m[1].replace(/^<!\[CDATA\[|\]\]>$/g, '').trim() : ''; };
  for (const it of String(xml || '').match(/<item[\s>][\s\S]*?<\/item>/gi) || []) {
    const cats = [...it.matchAll(/<category[^>]*>([\s\S]*?)<\/category>/gi)].map((m) => m[1].replace(/^<!\[CDATA\[|\]\]>$/g, '').trim());
    const r = advisoryRow(tag(it, 'title'), tag(it, 'link'), cats, tag(it, 'pubDate'), null, tag(it, 'description'));
    if (r) out.push(r);
  }
  return out;
}
// One row per country (a country can appear twice while a reissue is in flight: the newest update wins), with the level the
// previous document held so a change shows.
export function mergeAdvisories(rows, prev, now = new Date().toISOString()) {
  const by = new Map();
  for (const r of rows) {
    const k = r.cc || r.country;
    const o = by.get(k);
    if (!o || String(r.updated_at || '') > String(o.updated_at || '')) by.set(k, r);
  }
  const before = new Map(((prev && prev.rows) || []).filter((x) => x.kind === 'advisory').map((x) => [x.cc || x.country, x]));
  return [...by.values()].map((r) => {
    const p = before.get(r.cc || r.country);
    const changed = p && p.level !== r.level;
    return { ...r, prev_level: changed ? p.level : (p ? p.prev_level ?? null : null), level_changed_at: changed ? now : (p ? p.level_changed_at || null : null) };
  }).sort((a, b) => b.level - a.level || a.country.localeCompare(b.country));
}
export async function jobAdvisories() {
  const t0 = Date.now();
  const headers = { accept: 'application/json', 'user-agent': ADVISORY_UA };
  let how = 'json', rows = [], err = [];
  const j = await get(ADVISORY.JSON_URL, { as: 'json', timeout: 30000, headers });
  if (j.ok) { try { rows = parseAdvisoriesJson(j.json); } catch (e) { err.push('json unreadable: ' + String(e.message || e).slice(0, 100)); } } else err.push(`json ${j.error || 'HTTP ' + j.status}`);
  if (!rows.length) {
    how = 'rss';
    const r = await get(ADVISORY.RSS_URL, { timeout: 30000, headers: { ...headers, accept: 'application/rss+xml, text/xml, */*' } });
    if (r.ok) { try { rows = parseAdvisoriesRss(r.text); } catch (e) { err.push('rss unreadable: ' + String(e.message || e).slice(0, 100)); } } else err.push(`rss ${r.error || 'HTTP ' + r.status}`);
  }
  // A short list means a partial answer: keep the last good document rather than publish it.
  if (rows.length < 100) throw new Error(`State Department advisories: ${rows.length} country rows read (about 200 expected); ${err.join('; ') || 'answer too short'}`);
  const prev = await getDoc('advisories').catch(() => null);
  const merged = mergeAdvisories(rows, prev);
  const lv = (n) => merged.filter((x) => x.level === n).length;
  const doc = { source: 'U.S. Department of State travel advisories', owner: ADVISORY.OWNER, licence: ADVISORY.LICENCE, attribution: ADVISORY.OWNER, attribution_url: ADVISORY.PAGE_URL,
    note: 'The Department\'s advice to U.S. travellers: levels run from 1, exercise normal precautions, to 4, do not travel. It is not a measure of conditions in the country.',
    generated: new Date().toISOString(), served_from: 'store', configured: true, read_by: how,
    counts: { countries: merged.length, level1: lv(1), level2: lv(2), level3: lv(3), level4: lv(4), changed: merged.filter((x) => x.prev_level != null).length, no_cc: merged.filter((x) => !x.cc).length },
    count: merged.length, rows: merged };
  return { read: rows.length, rows: merged.length, how, level4: lv(4), published: await putDoc('advisories', doc), ms: Date.now() - t0 };
}

// ---------------------------------------------------------------- Have I Been Pwned breach list
// Fabricated breaches and spam lists are left out; so are sensitive ones (HIBP withholds those from public search), which are
// counted in the document and not listed. Retired breaches stay in the total and are marked.
export function parseBreaches(j, now = Date.now()) {
  const L = BREACH, out = [];
  for (const b of Array.isArray(j) ? j : []) {
    if (!b || !b.Name) continue;
    const added = advDate(b.AddedDate);
    out.push({ name: b.Name, title: b.Title || b.Name, domain: b.Domain || null, breach_date: b.BreachDate || null, added_at: added, modified_at: advDate(b.ModifiedDate),
      accounts: Number.isFinite(+b.PwnCount) ? +b.PwnCount : null, data_classes: Array.isArray(b.DataClasses) ? b.DataClasses.map(String) : [],
      verified: !!b.IsVerified, fabricated: !!b.IsFabricated, sensitive: !!b.IsSensitive, retired: !!b.IsRetired, spam: !!b.IsSpamList, malware: !!b.IsMalware,
      passwords: Array.isArray(b.DataClasses) && b.DataClasses.some((d) => /password/i.test(d)), description: plainText(b.Description, L.DESC_CHARS),
      link: `${L.PAGE_URL}#${encodeURIComponent(b.Name)}` });
  }
  return out;
}
export function breachDoc(all, now = Date.now()) {
  const L = BREACH, listed = all.filter((b) => !b.fabricated && !b.spam), shown = listed.filter((b) => !b.sensitive);
  const cut = now - L.RECENT_DAYS * 86400000, since = (days) => listed.filter((b) => b.added_at && Date.parse(b.added_at) > now - days * 86400000);
  const recent = shown.filter((b) => b.added_at && Date.parse(b.added_at) >= cut).sort((a, b) => b.added_at.localeCompare(a.added_at)).slice(0, L.RECENT_MAX).map((b) => ({ kind: 'recent', ...b }));
  const largest = shown.slice().sort((a, b) => (b.accounts || 0) - (a.accounts || 0)).slice(0, L.LARGEST).map((b) => ({ kind: 'largest', ...b }));
  const sum = (a) => a.reduce((s, b) => s + (b.accounts || 0), 0);
  const classes = new Map();
  for (const b of since(L.RECENT_DAYS)) for (const c of b.data_classes) classes.set(c, (classes.get(c) || 0) + 1);
  const topClasses = [...classes.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 12).map(([name, breaches]) => ({ kind: 'class', name, breaches }));
  return { source: 'Have I Been Pwned public breach list', attribution: L.ATTRIBUTION, attribution_url: L.ATTRIBUTION_URL, licence: L.LICENCE, window_days: L.RECENT_DAYS,
    note: 'A breach is listed when Have I Been Pwned loaded it; its date is the breach, and it was often found long after. Fabricated breaches, spam lists and sensitive breaches are not listed.',
    generated: new Date(now).toISOString(), served_from: 'store', configured: true,
    counts: { breaches: listed.length, accounts: sum(listed), added_30d: since(30).length, accounts_30d: sum(since(30)), added_90d: since(90).length, accounts_90d: sum(since(90)),
      with_passwords_90d: since(90).filter((b) => b.passwords).length, sensitive_unlisted: listed.length - shown.length, retired: listed.filter((b) => b.retired).length,
      excluded_fabricated_or_spam: all.length - listed.length },
    count: recent.length + largest.length + topClasses.length, rows: [...recent, ...largest, ...topClasses] };
}
export async function jobBreaches() {
  const t0 = Date.now();
  const r = await get(BREACH.URL, { as: 'json', timeout: 45000, headers: { accept: 'application/json', 'user-agent': ADVISORY_UA } });
  if (!r.ok) throw new Error(`Have I Been Pwned breach list: ${r.error || 'HTTP ' + r.status}`);
  const all = parseBreaches(r.json);
  // The list holds about 1,000 breaches; far fewer means a partial answer.
  if (all.length < 300) throw new Error(`Have I Been Pwned breach list: ${all.length} breaches read (about 1,000 expected)`);
  const doc = breachDoc(all);
  return { read: all.length, listed: doc.counts.breaches, recent: doc.rows.filter((x) => x.kind === 'recent').length, published: await putDoc('breaches', doc), ms: Date.now() - t0 };
}
