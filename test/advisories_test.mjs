// Offline test of the travel advisory and breach list jobs (neon/parts/37v-advisories.mjs): fixture answers shaped like
// the State Department JSON and RSS and Have I Been Pwned's /api/v3/breaches, real Postgres (PGlite) behind a fake Neon SQL
// endpoint, an in-memory bucket, no network. Covers the title parser, JSON and RSS reads and the fall back between them,
// one row per country, level changes against the previous document, the short-answer guard that keeps the last good
// document, breach filtering (fabricated, spam, sensitive), the 90-day and largest lists, the credit, and the schedule.
// node test/advisories_test.mjs <repository root>   (after python3 pipeline/collector_build.py .)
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

const DAY = 86400000, now = Date.now(), at = (d) => new Date(now - d * DAY).toISOString();
// 120 invented countries (two-letter tags AA..), levels cycling 1 to 4, plus a worldwide alert that is not a country row.
const tag = (i) => String.fromCharCode(65 + Math.floor(i / 26) % 26) + String.fromCharCode(65 + (i % 26));
const lvText = { 1: 'Exercise Normal Precautions', 2: 'Exercise Increased Caution', 3: 'Reconsider Travel', 4: 'Do Not Travel' };
let level = (i) => (i % 4) + 1;
const advJson = () => [...Array.from({ length: 120 }, (_, i) => ({ Title: `Country${i} - Level ${level(i)}: ${lvText[level(i)]}`, Link: `https://travel.state.gov/c${i}.html`, Category: [tag(i), 'Advisory'],
  Summary: `<p>Exercise <b>caution</b> in Country${i} due to crime &amp; unrest.</p><ul><li>Do not travel to X.</li></ul>`, id: `id${i}`, Published: at(30), Updated: at(1) })),
  { Title: 'Worldwide Caution', Link: 'https://travel.state.gov/w.html', Category: ['WW'], Summary: 'x', Published: at(3), Updated: at(3) }];
const advRss = () => '<rss><channel>' + Array.from({ length: 110 }, (_, i) => `<item><title>Country${i} - Level ${level(i)}: ${lvText[level(i)]}</title><link>https://travel.state.gov/c${i}.html</link><pubDate>Mon, 29 Dec 2026 10:00:00 GMT</pubDate><category domain="Country-Tag">${tag(i)}</category><description><![CDATA[<p>Summary ${i}</p>]]></description></item>`).join('') + '</channel></rss>';
const br = (name, o = {}) => ({ Name: name, Title: name + ' Inc', Domain: name.toLowerCase() + '.example', BreachDate: '2026-10-01', AddedDate: at(10), ModifiedDate: at(10), PwnCount: 1000, Description: `<a href="x">${name}</a> was breached &amp; data leaked.`,
  DataClasses: ['Email addresses', 'Passwords'], IsVerified: true, IsFabricated: false, IsSensitive: false, IsRetired: false, IsSpamList: false, IsMalware: false, ...o });
let breaches = [...Array.from({ length: 400 }, (_, i) => br('Old' + i, { AddedDate: at(200 + i), PwnCount: 10 + i, DataClasses: ['Email addresses'] })),
  br('Fresh1', { AddedDate: at(2), PwnCount: 5000000 }), br('Fresh2', { AddedDate: at(20), PwnCount: 70, DataClasses: ['Email addresses', 'Phone numbers'] }),
  br('Fake', { AddedDate: at(1), IsFabricated: true }), br('Spam', { AddedDate: at(1), IsSpamList: true }), br('Secret', { AddedDate: at(1), IsSensitive: true }),
  br('Huge', { AddedDate: at(300), PwnCount: 999999999 })];
const state = { json: 'ok', rss: 'ok', hibp: 'ok' }, calls = [], bucket = new Map();
const resp = (status, body) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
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
    return bucket.has(key) ? new Response(bucket.get(key), { status: 200 }) : resp(404, 'NoSuchKey');
  }
  calls.push({ u, ua: Object.fromEntries(Object.entries(opts.headers || {}).map(([k, v]) => [k.toLowerCase(), v]))['user-agent'] });
  if (u === 'https://cadataapi.state.gov/api/TravelAdvisories') return state.json === 'ok' ? resp(200, advJson()) : state.json === 'short' ? resp(200, advJson().slice(0, 20)) : resp(503, 'down');
  if (u === 'https://travel.state.gov/_res/rss/TAsTWs.xml') return state.rss === 'ok' ? resp(200, advRss()) : resp(503, 'down');
  if (u === 'https://haveibeenpwned.com/api/v3/breaches') return state.hibp === 'ok' ? resp(200, breaches) : state.hibp === 'short' ? resp(200, breaches.slice(0, 50)) : resp(429, 'slow down');
  throw new Error('unexpected network request ' + u);
};
const M = await import(path.join(ROOT, 'neon', 'collector.mjs'));
const doc = (n) => JSON.parse(zlib.gunzipSync(bucket.get(`ti-docs/docs/${n}.json.gz`)).toString());

// ---------------------------------------------------------------- pure pieces
{
  const t = M.parseAdvisoryTitle('Korea, South - Level 2: Exercise Increased Caution');
  ok(t.country === 'Korea, South' && t.level === 2, 'title parser ' + JSON.stringify(t));
  ok(M.parseAdvisoryTitle('Worldwide Caution') === null && M.parseAdvisoryTitle('Iran - Level 5') === null, 'a title with no level 1 to 4 is not a country row');
  ok(M.plainText('<p>Hi &amp; <b>bye</b></p><ul><li>one</li><li>two</li></ul>', 100) === 'Hi & bye one two', 'HTML is stripped to text');
  ok(M.plainText('word '.repeat(200), 50).length <= 50 && M.plainText('word '.repeat(200), 50).endsWith('…'), 'long text is cut on a word');
  const rows = M.parseAdvisoriesJson(advJson());
  ok(rows.length === 120 && rows[0].cc === 'AA' && rows[0].level === 1 && rows[3].level_text === 'Do not travel' && /^Exercise caution in Country0 due to crime & unrest\./.test(rows[0].summary), 'JSON rows ' + JSON.stringify(rows[0]));
  const rss = M.parseAdvisoriesRss(advRss());
  ok(rss.length === 110 && rss[5].cc === tag(5) && rss[5].summary === 'Summary 5' && rss[5].published_at === '2026-12-29T10:00:00.000Z', 'RSS rows ' + JSON.stringify(rss[5]));
  const merged = M.mergeAdvisories([{ ...rows[0], updated_at: at(5), level: 2 }, rows[0], rows[1]], null);
  ok(merged.length === 2 && merged.find((x) => x.cc === 'AA').level === 1, 'one row per country, newest update wins');
  const withPrev = M.mergeAdvisories([{ ...rows[1], level: 4 }], { rows: [{ ...rows[1], level: 2, level_changed_at: null, prev_level: null }] }, '2026-12-31T00:00:00.000Z');
  ok(withPrev[0].prev_level === 2 && withPrev[0].level_changed_at === '2026-12-31T00:00:00.000Z', 'a level change is recorded');
  const same = M.mergeAdvisories([{ ...rows[1], level: 4 }], { rows: withPrev }, '2027-01-01T00:00:00.000Z');
  ok(same[0].prev_level === 2 && same[0].level_changed_at === '2026-12-31T00:00:00.000Z', 'an unchanged level keeps its earlier change');
}

// ---------------------------------------------------------------- advisories job
{
  const r = await M.runJob('advisories');
  ok(r.ok !== false && r.how === 'json' && r.rows === 120, 'job runs on the JSON answer ' + JSON.stringify(r));
  const d = doc('advisories');
  ok(d.configured && d.count === 120 && d.counts.level4 === 30 && d.counts.level1 === 30 && d.counts.no_cc === 0 && d.attribution_url.startsWith('https://travel.state.gov'), 'document counts ' + JSON.stringify(d.counts));
  ok(d.rows[0].level === 4 && d.rows.every((x) => x.kind === 'advisory' && x.link), 'level 4 first, every row linked');
  ok(calls.every((c) => /threat-feeds-collector/.test(c.ua || '') && !/@/.test(c.ua || '')), 'the user-agent names the collector and carries no personal contact');
  level = (i) => (i === 0 ? 4 : (i % 4) + 1);
  await db.exec(`UPDATE ti.lease SET until = now() - interval '1 minute' WHERE job = 'advisories'`);
  await M.runJob('advisories');
  const d2 = doc('advisories'), c0 = d2.rows.find((x) => x.cc === 'AA');
  ok(c0.level === 4 && c0.prev_level === 1 && c0.level_changed_at && d2.counts.changed === 1, 'country 0 rose from 1 to 4 and is marked');
  state.json = 'down'; await db.exec(`UPDATE ti.lease SET until = now() - interval '1 minute' WHERE job = 'advisories'`);
  const r3 = await M.runJob('advisories');
  ok(r3.ok !== false && r3.how === 'rss' && doc('advisories').read_by === 'rss' && doc('advisories').count === 110, 'JSON down: the RSS feed answers ' + JSON.stringify(r3));
  state.rss = 'down'; await db.exec(`UPDATE ti.lease SET until = now() - interval '1 minute' WHERE job = 'advisories'`);
  const before = doc('advisories').generated;
  const r4 = await M.runJob('advisories');
  ok(r4.ok === false && /country rows read/.test(r4.error || '') && doc('advisories').generated === before, 'both down: the job fails and the last good document stays ' + JSON.stringify(r4));
  state.json = 'short'; await db.exec(`UPDATE ti.lease SET until = now() - interval '1 minute' WHERE job = 'advisories'`);
  const r5 = await M.runJob('advisories');
  ok(r5.ok === false && doc('advisories').generated === before, 'a short answer is not published');
}

// ---------------------------------------------------------------- breaches job
{
  const r = await M.runJob('breaches');
  ok(r.ok !== false && r.read === 406, 'job reads the list ' + JSON.stringify(r));
  const d = doc('breaches'), recent = d.rows.filter((x) => x.kind === 'recent'), largest = d.rows.filter((x) => x.kind === 'largest');
  ok(d.attribution === 'Have I Been Pwned' && d.attribution_url === 'https://haveibeenpwned.com' && d.licence === 'CC BY 4.0', 'the credit and licence are in the document');
  ok(recent.map((x) => x.name).join() === 'Fresh1,Fresh2' && largest[0].name === 'Huge' && largest.length === 25, 'recent 90 days newest first, largest all time ' + recent.map((x) => x.name));
  ok(!d.rows.some((x) => ['Fake', 'Spam', 'Secret'].includes(x.name)), 'fabricated, spam and sensitive breaches are not listed');
  ok(d.counts.breaches === 404 && d.counts.sensitive_unlisted === 1 && d.counts.excluded_fabricated_or_spam === 2 && d.counts.added_30d === 3 && d.counts.added_90d === 3 && d.counts.with_passwords_90d === 2, 'counts ' + JSON.stringify(d.counts));
  const cl = d.rows.filter((x) => x.kind === 'class');
  ok(cl[0].name === 'Email addresses' && cl[0].breaches === 3 && recent[0].description === 'Fresh1 was breached & data leaked.' && recent[0].link.endsWith('#Fresh1'), 'data classes and plain-text description');
  state.hibp = 'short'; await db.exec(`UPDATE ti.lease SET until = now() - interval '1 minute' WHERE job = 'breaches'`);
  const g = doc('breaches').generated, r2 = await M.runJob('breaches');
  ok(r2.ok === false && /breaches read/.test(r2.error || '') && doc('breaches').generated === g, 'a short list is not published');
  state.hibp = 'down'; await db.exec(`UPDATE ti.lease SET until = now() - interval '1 minute' WHERE job = 'breaches'`);
  const r3 = await M.runJob('breaches');
  ok(r3.ok === false && /429/.test(r3.error || '') && doc('breaches').generated === g, 'HTTP 429 keeps the last good document');
}

// ---------------------------------------------------------------- schedule
ok(M.plan(new Date('2026-12-31T03:19:00Z')).includes('advisories') && M.plan(new Date('2026-12-31T09:19:00Z')).includes('advisories') && !M.plan(new Date('2026-12-31T04:19:00Z')).includes('advisories')
  && !M.plan(new Date('2026-12-31T03:34:00Z')).includes('advisories'), 'advisories every six hours at :19 (03, 09, 15, 21)');
ok(M.plan(new Date('2026-12-31T04:19:00Z')).includes('breaches') && !M.plan(new Date('2026-12-31T05:19:00Z')).includes('breaches') && !M.plan(new Date('2026-12-31T04:34:00Z')).includes('breaches'), 'breaches once a day at 04:19');
console.log(`PASS ${pass} checks (travel advisories and breach list)`);
