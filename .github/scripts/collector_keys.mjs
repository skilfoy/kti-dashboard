// Collector keys sync (3.15.0), run by .github/workflows/collector-keys.yml. Neon has no console page for a function's
// environment variables, so the API keys the collector reads are kept as environment secrets of collector-production
// on GitHub and copied into the Neon function from there:
//
//   1. Read   which allowlisted secrets this run was given, and which variable names the function holds now (names only:
//             the Neon API never returns values).
//   2. Plan   a secret whose variable the function lacks is added; one it already holds is replaced only when the run asks
//             for update_existing (rotation); names listed in `remove` are deleted (revocation). A secret not given, or
//             one equal to an empty string, changes nothing.
//   3. Check  each value about to be written against its own service (an authenticated read that answers differently
//             with and without a valid key). A refused key (HTTP 401 or 403) is not written; any other answer is written
//             and reported as unverified, so an outage at the service cannot hold back a good key.
//   4. Wait   for a quiet moment, 7 to 12 minutes after a trigger minute with no lease held (as the collector deploy does),
//             so the function restarts between scheduled runs.
//   5. Write  one environment-only deploy; Neon keeps every variable it is not given.
//   6. Verify the new deployment completed, lists every name it listed before plus the added ones, and no longer lists the
//             removed ones.
//
// No value is printed, written to a file or sent anywhere but its own service and the Neon API. DRY_RUN=1 does steps 1
// to 4 and prints the plan. The secret KTI_GITHUB_TOKEN installs as GITHUB_TOKEN, because GitHub reserves secret names
// that begin with GITHUB_.
import { appendFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { neon, admin, waitForWindow, leasesHeld, CONFIG } from './collector_deploy.mjs';

// secret: the GitHub environment secret; name: the variable the collector reads; check: the service check (null when
// the service offers no authenticated read to test against); pair: a variable that must be set with it.
export const KEYS = [
  // The identifier is the name given to the token when it was created, so it can be short.
  { secret: 'HACKERONE_API_USERNAME', name: 'HACKERONE_API_USERNAME', check: 'hackerone', pair: 'HACKERONE_API_TOKEN', min: 1, use: 'open-source disclosure watch (Hacktivity)' },
  { secret: 'HACKERONE_API_TOKEN', name: 'HACKERONE_API_TOKEN', check: 'hackerone', pair: 'HACKERONE_API_USERNAME', use: 'open-source disclosure watch (Hacktivity)' },
  { secret: 'KTI_GITHUB_TOKEN', name: 'GITHUB_TOKEN', check: 'github', use: 'GitHub API reads (OSS-Fuzz project list), 5,000 requests an hour instead of 60' },
  { secret: 'GFW_API_TOKEN', name: 'GFW_API_TOKEN', check: 'gfw', use: 'Global Fishing Watch maritime activity job' },
  { secret: 'CLOUDFLARE_RADAR_TOKEN', name: 'CLOUDFLARE_RADAR_TOKEN', check: 'cloudflare', use: 'Cloudflare Radar outages, traffic anomalies and BGP events job' },
  // Keys installed by hand before 3.15.0, listed so a rotation can go through the same path.
  { secret: 'ABUSECH_AUTH_KEY', name: 'ABUSECH_AUTH_KEY', check: 'abusech', use: 'ThreatFox and URLhaus' },
  { secret: 'FIRMS_MAP_KEY', name: 'FIRMS_MAP_KEY', check: 'firms', use: 'NASA FIRMS thermal anomalies' },
  { secret: 'OPENROUTER_API_KEY', name: 'OPENROUTER_API_KEY', check: 'openrouter', use: 'machine triage and translation' },
  { secret: 'CLOQ_API_KEY', name: 'CLOQ_API_KEY', check: null, use: 'cl0q enrichment' },
  // Optional search and page-reading providers for agentic reports (37i-report.mjs); free tiers.
  { secret: 'TAVILY_API_KEY', name: 'TAVILY_API_KEY', check: 'tavily', use: 'agentic reports: web search' },
  { secret: 'BRAVE_API_KEY', name: 'BRAVE_API_KEY', check: 'brave', use: 'agentic reports: web search' },
  { secret: 'JINA_API_KEY', name: 'JINA_API_KEY', check: 'jina', use: 'agentic reports: page reading' },
];
// Variables this workflow never writes or removes, whatever it is asked.
export const PROTECTED = ['DATABASE_URL', 'TI_BUCKET', 'TI_CODE_SHA256', 'TI_CODE_SHA256_PREV', 'SEC_USER_AGENT'];

// ---------------------------------------------------------------- decisions (pure, tested)
// A value as pasted: surrounding whitespace dropped; anything with inner whitespace or control characters, shorter than
// `min` characters (8 unless the key says otherwise) or longer than 1,024 is refused (a paste that caught a second line
// or a label, or a truncated one).
export function cleanValue(v, min = 8) {
  const s = String(v == null ? '' : v).trim();
  if (!s) return { ok: false, empty: true };
  // eslint-disable-next-line no-control-regex
  if (/[\s\u0000-\u001f\u007f]/.test(s)) return { ok: false, why: 'contains whitespace or a control character (a second line or a label pasted with it?)' };
  if (s.length < min) return { ok: false, why: `shorter than ${min} characters` };
  if (s.length > 1024) return { ok: false, why: 'longer than 1,024 characters' };
  return { ok: true, value: s };
}
export function parseRemove(text) {
  return [...new Set(String(text || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean))];
}
// The plan for one run. env: the secrets given (by secret name); present: the variable names the function holds now.
export function planKeys({ env, present, updateExisting = false, remove = [] }) {
  const have = new Set(present), out = { add: [], update: [], keep: [], absent: [], invalid: [], remove: [], refused: [], warnings: [] };
  const known = new Map(KEYS.map((k) => [k.name, k]));
  for (const k of KEYS) {
    const c = cleanValue(env[k.secret], k.min);
    if (c.empty) { out.absent.push(k.secret); continue; }
    if (!c.ok) { out.invalid.push({ secret: k.secret, why: c.why }); continue; }
    if (!have.has(k.name)) out.add.push({ ...k, value: c.value });
    else if (updateExisting) out.update.push({ ...k, value: c.value });
    else out.keep.push(k.name);
  }
  for (const n of remove) {
    if (PROTECTED.includes(n) || !known.has(n)) { out.refused.push({ name: n, why: PROTECTED.includes(n) ? 'protected: the collector cannot run without it' : 'not a key this workflow manages' }); continue; }
    if (out.add.some((a) => a.name === n) || out.update.some((a) => a.name === n)) { out.refused.push({ name: n, why: 'also given a value in this run' }); continue; }
    if (have.has(n)) out.remove.push(n);
  }
  // A HackerOne identifier without its token (or the reverse) authenticates nothing: the job reads Hacktivity anonymously
  // until both are set.
  const after = new Set([...present.filter((n) => !out.remove.includes(n)), ...out.add.map((a) => a.name)]);
  for (const k of KEYS) if (k.pair && after.has(k.name) && !after.has(k.pair)) out.warnings.push(`${k.name} is set without ${k.pair}; Hacktivity stays anonymous until both are set`);
  return out;
}
// Environment for the Neon deploy: values to write and empty strings for removals.
export function environmentOf(writes, removals) {
  const e = {};
  for (const w of writes) e[w.name] = w.value;
  for (const n of removals) e[n] = '';
  return e;
}
// What the new deployment must show: completed; every earlier name except the removed ones; every written name.
export function judgeKeys({ deployment, before, written, removed }) {
  const why = [];
  if (!deployment || deployment.status !== 'completed') why.push(`environment deploy not completed (${deployment ? deployment.status : 'no answer'})`);
  const names = new Set((deployment && deployment.environment) || []);
  const lost = before.filter((n) => !removed.includes(n) && !names.has(n));
  if (lost.length) why.push('environment lost ' + lost.join(', '));
  const missing = written.filter((n) => !names.has(n));
  if (missing.length) why.push('not listed after the deploy: ' + missing.join(', '));
  const kept = removed.filter((n) => names.has(n));
  if (kept.length) why.push('still listed after removal: ' + kept.join(', '));
  return why;
}
// A service's answer to the check: valid, refused (401 or 403, or a body that names the key as bad) or unverified.
export function judgeCheck(kind, r) {
  if (!r || !r.status) return { state: 'unverified', note: (r && r.error) || 'no answer' };
  const st = r.status, j = r.json, t = String(r.text || '').slice(0, 400);
  if (st === 401 || st === 403) return { state: 'refused', note: `HTTP ${st}` };
  if (kind === 'github' && st === 200) {
    const lim = j && j.resources && j.resources.core && j.resources.core.limit;
    return lim > 60 ? { state: 'valid', note: `core limit ${lim} an hour` } : { state: 'refused', note: `core limit ${lim}: the token was not accepted` };
  }
  if (kind === 'abusech' && st === 200) {
    const q = j && j.query_status;
    if (q === 'ok' || q === 'no_result' || q === 'no_results') return { state: 'valid', note: 'query_status ' + q };
    if (/auth|key|unknown/i.test(String(q || ''))) return { state: 'refused', note: 'query_status ' + q };
    return { state: 'unverified', note: 'query_status ' + q };
  }
  if (kind === 'firms' && st === 200) return /invalid/i.test(t) ? { state: 'refused', note: 'FIRMS reports the MAP_KEY invalid' } : { state: 'valid', note: 'mapkey_status answered' };
  if (kind === 'cloudflare' && st === 200) return j && j.success === true ? { state: 'valid', note: 'Radar answered' } : { state: 'unverified', note: 'HTTP 200 without success: true' };
  if (st >= 200 && st < 300) return { state: 'valid', note: `HTTP ${st}` };
  return { state: 'unverified', note: `HTTP ${st}` };
}

// ---------------------------------------------------------------- service checks (each sends only its own key)
async function call(http, url, opts = {}) {
  try {
    const r = await http(url, { ...opts, signal: AbortSignal.timeout(20000) });
    const text = await r.text();
    let json = null; try { json = JSON.parse(text); } catch { /* not JSON */ }
    return { status: r.status, text, json };
  } catch (e) { return { status: 0, error: String((e && e.name === 'TimeoutError') ? 'timeout' : (e && e.message) || e) }; }
}
export function checkRequest(kind, v) {
  const ua = { 'user-agent': 'kti-collector-keys (+https://intel.kilfoycyber.com)' };
  switch (kind) {
    case 'hackerone': return { url: 'https://api.hackerone.com/v1/hackers/me/reports?page%5Bsize%5D=1', opts: { headers: { ...ua, accept: 'application/json', authorization: 'Basic ' + Buffer.from(`${v.HACKERONE_API_USERNAME}:${v.HACKERONE_API_TOKEN}`).toString('base64') } } };
    case 'github': return { url: 'https://api.github.com/rate_limit', opts: { headers: { ...ua, accept: 'application/vnd.github+json', authorization: 'Bearer ' + v.GITHUB_TOKEN } } };
    case 'gfw': return { url: 'https://gateway.api.globalfishingwatch.org/v3/vessels/search?query=7831410&datasets%5B0%5D=public-global-vessel-identity%3Alatest&limit=1', opts: { headers: { ...ua, accept: 'application/json', authorization: 'Bearer ' + v.GFW_API_TOKEN } } };
    case 'cloudflare': return { url: 'https://api.cloudflare.com/client/v4/radar/annotations/outages?limit=1&format=json', opts: { headers: { ...ua, accept: 'application/json', authorization: 'Bearer ' + v.CLOUDFLARE_RADAR_TOKEN } } };
    case 'abusech': return { url: 'https://threatfox-api.abuse.ch/api/v1/', opts: { method: 'POST', headers: { ...ua, 'content-type': 'application/json', 'auth-key': v.ABUSECH_AUTH_KEY }, body: JSON.stringify({ query: 'get_iocs', days: 1 }) } };
    case 'firms': return { url: 'https://firms.modaps.eosdis.nasa.gov/mapserver/mapkey_status/?MAP_KEY=' + encodeURIComponent(v.FIRMS_MAP_KEY), opts: { headers: ua } };
    case 'openrouter': return { url: 'https://openrouter.ai/api/v1/key', opts: { headers: { ...ua, authorization: 'Bearer ' + v.OPENROUTER_API_KEY } } };
    case 'tavily': return { url: 'https://api.tavily.com/search', opts: { method: 'POST', headers: { ...ua, 'content-type': 'application/json', authorization: 'Bearer ' + v.TAVILY_API_KEY }, body: JSON.stringify({ query: 'CISA KEV', max_results: 1 }) } };
    case 'brave': return { url: 'https://api.search.brave.com/res/v1/web/search?q=CISA%20KEV&count=1', opts: { headers: { ...ua, accept: 'application/json', 'x-subscription-token': v.BRAVE_API_KEY } } };
    case 'jina': return { url: 'https://r.jina.ai/https://example.com', opts: { headers: { ...ua, accept: 'text/plain', authorization: 'Bearer ' + v.JINA_API_KEY } } };
    default: return null;
  }
}
// Checks for the writes of this run. HackerOne's pair is checked together when both values are in hand (one written, the
// other given in this run); a half given alone is checked against nothing.
export async function runChecks(writes, env, http = fetch) {
  const byName = Object.fromEntries(writes.map((w) => [w.name, w.value]));
  for (const k of KEYS) if (!(k.name in byName)) { const c = cleanValue(env[k.secret], k.min); if (c.ok) byName[k.name] = c.value; }
  const out = {}, done = new Map();
  for (const w of writes) {
    if (!w.check) { out[w.name] = { state: 'unverified', note: 'no check for this service' }; continue; }
    if (w.check === 'hackerone' && !(byName.HACKERONE_API_USERNAME && byName.HACKERONE_API_TOKEN)) { out[w.name] = { state: 'unverified', note: 'the other half of the pair was not given in this run' }; continue; }
    if (!done.has(w.check)) {
      const req = checkRequest(w.check, byName);
      done.set(w.check, req ? judgeCheck(w.check, await call(http, req.url, req.opts)) : { state: 'unverified', note: 'no check' });
    }
    out[w.name] = done.get(w.check);
  }
  return out;
}

// ---------------------------------------------------------------- the run
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
export async function syncKeys({ env = process.env, http = fetch, wait = sleep, now = () => Date.now(), log = console.log } = {}) {
  const dry = env.DRY_RUN === '1';
  const need = ['NEON_API_KEY', 'VERCEL_TOKEN', 'VERCEL_AUTOMATION_BYPASS_SECRET'].filter((k) => !env[k]);
  if (need.length) { log(`::error::Collector keys: environment secrets not set: ${need.join(', ')}`); return { ok: false, error: 'missing ' + need.join(', ') }; }
  const N = neon(env, http);
  const fn = await N.get();
  const before = (fn.current_deployment && fn.current_deployment.environment) || [];
  const p = planKeys({ env, present: before, updateExisting: env.UPDATE_EXISTING === 'true', remove: parseRemove(env.REMOVE) });
  log(`function ${CONFIG.slug} lists ${before.length} variables: ${before.join(', ')}`);
  for (const a of p.add) log(`add      ${a.name}${a.secret !== a.name ? ` (from secret ${a.secret})` : ''}: ${a.use}`);
  for (const a of p.update) log(`replace  ${a.name}${a.secret !== a.name ? ` (from secret ${a.secret})` : ''}`);
  for (const n of p.keep) log(`keep     ${n} (already set; run with update_existing to replace it)`);
  for (const n of p.remove) log(`remove   ${n}`);
  for (const r of p.refused) log(`::warning::not removed: ${r.name}: ${r.why}`);
  for (const i of p.invalid) log(`::error::secret ${i.secret} not used: its value ${i.why}`);
  for (const w of p.warnings) log(`::warning::${w}`);
  const writes0 = [...p.add, ...p.update];
  // 3. Service checks; a refused key is dropped from the write.
  const checks = await runChecks(writes0, env, http);
  const writes = [];
  for (const w of writes0) {
    const c = checks[w.name];
    if (c.state === 'refused') log(`::error::${w.name} refused by its service (${c.note}); not written`);
    else { if (c.state === 'unverified') log(`::warning::${w.name} could not be verified (${c.note}); written anyway`); else log(`checked  ${w.name}: ${c.note}`); writes.push(w); }
  }
  const failed = p.invalid.length + writes0.length - writes.length;
  if (!writes.length && !p.remove.length) {
    log(failed ? 'nothing written: every value given was refused or malformed' : 'nothing to change');
    return { ok: !failed, changed: false, plan: summary(p, checks) };
  }
  // 4. A quiet moment.
  let host = null;
  for (let k = 0; k < 6 && !host; k++) { host = await latestProduction(env, http); if (!host) await wait(10000); }
  if (!host) throw new Error('no READY production deployment of the site to read op=status from');
  const A = admin(env, host, http);
  for (let k = 0; ; k++) {
    const w = waitForWindow(now());
    if (w) { log(`waiting ${Math.round(w / 1000)} s for the window after the next trigger`); if (dry) break; await wait(w); }
    const st = await A('op=status', 30000), held = leasesHeld(st.json, now());
    if (!held.length) { log('quiet: no lease held'); break; }
    if (k >= 40) throw new Error('no quiet moment in 40 tries; leases held: ' + held.join(', '));
    log('leases held: ' + held.join(', '));
    if (dry) break;
    await wait(30000);
  }
  const written = writes.map((w) => w.name);
  if (dry) { log(`[dry run] would deploy the environment with ${written.length} value(s) (${written.join(', ') || 'none'}) and ${p.remove.length} removal(s)`); return { ok: true, dry_run: true, plan: summary(p, checks) }; }
  // 5. Write, 6. verify.
  const d = await N.deploy({ environment: environmentOf(writes, p.remove) });
  let cur = await N.get();
  for (let k = 0; k < 12 && cur.current_deployment.id !== d.id; k++) { await wait(5000); cur = await N.get(); }
  for (let k = 0; k < 12 && cur.current_deployment.status !== 'completed'; k++) { await wait(5000); cur = await N.get(); }
  const why = judgeKeys({ deployment: cur.current_deployment, before, written, removed: p.remove });
  log(`deployment ${cur.current_deployment.id} ${cur.current_deployment.status}; lists ${(cur.current_deployment.environment || []).join(', ')}`);
  if (why.length) throw new Error(why.join('; '));
  log(`done: ${written.length} written, ${p.remove.length} removed. The collector reads them from its next scheduled run.`);
  return { ok: !failed, changed: true, deployment: cur.current_deployment.id, written, removed: p.remove, plan: summary(p, checks) };
}
// The latest READY production deployment's host, for op=status.
async function latestProduction(env, http) {
  const u = `https://api.vercel.com/v6/deployments?projectId=${CONFIG.vercelProject}&teamId=${CONFIG.vercelTeam}&target=production&state=READY&limit=1`;
  const r = await http(u, { headers: { authorization: 'Bearer ' + env.VERCEL_TOKEN } });
  if (!r.ok) throw new Error('Vercel deployments: HTTP ' + r.status);
  const d = ((await r.json()).deployments || [])[0];
  return d ? d.url : null;
}
// The plan without values, for the job summary and the issue.
function summary(p, checks) {
  return { add: p.add.map((a) => a.name), update: p.update.map((a) => a.name), keep: p.keep, remove: p.remove, absent: p.absent, invalid: p.invalid.map((i) => i.secret),
    refused: p.refused, warnings: p.warnings, checks };
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  syncKeys().then((r) => {
    const s = r.plan || {};
    const md = ['## Collector keys', '', `- Added: ${(s.add || []).join(', ') || 'none'}`, `- Replaced: ${(s.update || []).join(', ') || 'none'}`, `- Already set (kept): ${(s.keep || []).join(', ') || 'none'}`,
      `- Removed: ${(s.remove || []).join(', ') || 'none'}`, `- Not given: ${(s.absent || []).join(', ') || 'none'}`, `- Malformed (not used): ${(s.invalid || []).join(', ') || 'none'}`,
      ...Object.entries(s.checks || {}).map(([n, c]) => `- Check ${n}: ${c.state} (${c.note})`), ...(s.warnings || []).map((w) => `- Warning: ${w}`), r.dry_run ? '- Dry run: nothing written' : ''].join('\n');
    if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, md + '\n');
    if (!r.ok) process.exit(1);
  }).catch((e) => { console.error('::error::' + String((e && e.message) || e)); process.exit(1); });
}
