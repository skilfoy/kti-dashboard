// Offline test of the collector keys sync (.github/scripts/collector_keys.mjs and its workflow): value hygiene, the plan
// (add, keep, rotate, remove, protected names, the HackerOne pair), the service checks, the post-deploy judgement, and
// whole runs against fake Neon, Vercel, operator and service endpoints. Every fake answer is checked for the absence of
// the values it must never see.
// node test/keys_test.mjs <repository root>
import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';

const ROOT = path.resolve(process.argv[2] || '.');
const K = await import(path.join(ROOT, '.github', 'scripts', 'collector_keys.mjs'));
let pass = 0;
const ok = (c, m) => { assert.ok(c, m); pass++; };

// ---------------------------------------------------------------- values
ok(K.cleanValue('  abcdefgh1234 \n').value === 'abcdefgh1234', 'surrounding whitespace dropped');
ok(K.cleanValue('').empty && K.cleanValue(undefined).empty && K.cleanValue('   ').empty, 'empty and unset are "not given"');
ok(!K.cleanValue('abcd efgh1234').ok && /whitespace/.test(K.cleanValue('abcdefgh\n1234').why), 'inner whitespace or a second line refused');
ok(!K.cleanValue('short').ok && K.cleanValue('kil', 1).ok, 'length floor per key (HackerOne identifiers may be short)');
ok(!K.cleanValue('x'.repeat(1025)).ok, 'length ceiling');
ok(JSON.stringify(K.parseRemove(' A, B  C,,A ')) === '["A","B","C"]', 'remove list parsed and deduplicated');

// ---------------------------------------------------------------- plan
const present = ['ABUSECH_AUTH_KEY', 'CLOQ_API_KEY', 'DATABASE_URL', 'FIRMS_MAP_KEY', 'OPENROUTER_API_KEY', 'SEC_USER_AGENT', 'TI_BUCKET', 'TI_CODE_SHA256', 'TI_CODE_SHA256_PREV'];
{
  const p = K.planKeys({ env: { GFW_API_TOKEN: 'gfw-token-0001', KTI_GITHUB_TOKEN: 'github_pat_0001', FIRMS_MAP_KEY: 'firmskey0001', HACKERONE_API_USERNAME: 'kti' }, present });
  ok(p.add.map((a) => a.name).sort().join() === 'GFW_API_TOKEN,GITHUB_TOKEN,HACKERONE_API_USERNAME', 'missing keys added; KTI_GITHUB_TOKEN installs as GITHUB_TOKEN');
  ok(p.keep.join() === 'FIRMS_MAP_KEY' && !p.update.length, 'a held key is kept without update_existing');
  ok(p.absent.includes('CLOUDFLARE_RADAR_TOKEN') && p.absent.includes('HACKERONE_API_TOKEN'), 'secrets not given are listed as absent');
  ok(p.warnings.some((w) => /HACKERONE_API_USERNAME is set without HACKERONE_API_TOKEN/.test(w)), 'half a HackerOne pair warns');
}
{
  const p = K.planKeys({ env: { FIRMS_MAP_KEY: 'firmskey0002' }, present, updateExisting: true });
  ok(p.update.map((a) => a.name).join() === 'FIRMS_MAP_KEY' && !p.add.length, 'update_existing rotates a held key');
}
{
  const p = K.planKeys({ env: { CLOQ_API_KEY: 'cloqkey00001' }, present: [...present, 'CLOUDFLARE_RADAR_TOKEN'], remove: ['CLOUDFLARE_RADAR_TOKEN', 'DATABASE_URL', 'TI_CODE_SHA256', 'NOT_A_KEY', 'GFW_API_TOKEN'] });
  ok(p.remove.join() === 'CLOUDFLARE_RADAR_TOKEN', 'a managed, present key is removed; an absent one is ignored');
  ok(p.refused.map((r) => r.name).sort().join() === 'DATABASE_URL,NOT_A_KEY,TI_CODE_SHA256', 'protected and unknown names refused');
}
{
  const p = K.planKeys({ env: { GFW_API_TOKEN: 'gfw token' }, present });
  ok(p.invalid.length === 1 && !p.add.length, 'a malformed value is reported and not planned');
}
ok(JSON.stringify(K.environmentOf([{ name: 'A', value: 'v1' }], ['B'])) === '{"A":"v1","B":""}', 'deploy environment: values and empty strings for removals');

// ---------------------------------------------------------------- judgements
{
  const before = ['A', 'B', 'TI_CODE_SHA256'];
  ok(!K.judgeKeys({ deployment: { status: 'completed', environment: ['A', 'TI_CODE_SHA256', 'C'] }, before, written: ['C'], removed: ['B'] }).length, 'clean write and removal');
  ok(/lost A/.test(K.judgeKeys({ deployment: { status: 'completed', environment: ['B', 'C', 'TI_CODE_SHA256'] }, before, written: ['C'], removed: [] }).join()), 'a lost variable fails');
  ok(/not listed after the deploy: C/.test(K.judgeKeys({ deployment: { status: 'completed', environment: before }, before, written: ['C'], removed: [] }).join()), 'a missing write fails');
  ok(/still listed after removal: B/.test(K.judgeKeys({ deployment: { status: 'completed', environment: before }, before, written: [], removed: ['B'] }).join()), 'a kept removal fails');
  ok(/not completed \(failed\)/.test(K.judgeKeys({ deployment: { status: 'failed', environment: before }, before, written: [], removed: [] }).join()), 'a failed deploy fails');
}
ok(K.judgeCheck('gfw', { status: 401 }).state === 'refused' && K.judgeCheck('cloudflare', { status: 403 }).state === 'refused', '401 and 403 refuse');
ok(K.judgeCheck('github', { status: 200, json: { resources: { core: { limit: 5000 } } } }).state === 'valid' && K.judgeCheck('github', { status: 200, json: { resources: { core: { limit: 60 } } } }).state === 'refused', 'GitHub: the core limit shows the token was used');
ok(K.judgeCheck('cloudflare', { status: 200, json: { success: true } }).state === 'valid', 'Cloudflare: success true');
ok(K.judgeCheck('firms', { status: 200, text: 'Invalid MAP_KEY.' }).state === 'refused' && K.judgeCheck('firms', { status: 200, text: '{"transaction_limit":5000}' }).state === 'valid', 'FIRMS answers 200 either way; the body decides');
ok(K.judgeCheck('abusech', { status: 200, json: { query_status: 'ok' } }).state === 'valid' && K.judgeCheck('abusech', { status: 200, json: { query_status: 'unknown_auth_key' } }).state === 'refused', 'abuse.ch query status');
ok(K.judgeCheck('gfw', { status: 503 }).state === 'unverified' && K.judgeCheck('gfw', { status: 0, error: 'timeout' }).state === 'unverified', 'an outage at the service leaves the key unverified, not refused');
ok(K.checkRequest('cloudflare', { CLOUDFLARE_RADAR_TOKEN: 't' }).url.includes('/radar/annotations/outages') && K.checkRequest('hackerone', { HACKERONE_API_USERNAME: 'u', HACKERONE_API_TOKEN: 'p' }).opts.headers.authorization === 'Basic ' + Buffer.from('u:p').toString('base64'), 'check requests');

// ---------------------------------------------------------------- whole runs
const SECRETS = { NEON_API_KEY: 'neon-api-key-000', VERCEL_TOKEN: 'vercel-token-000', VERCEL_AUTOMATION_BYPASS_SECRET: 'bypass-secret-000' };
function fakes({ names = present, services = {}, leases = [], deployStatus = 'completed', dropOnDeploy = [] } = {}) {
  const S = { names: [...names], deploys: [], calls: [], id: 82 };
  const res = (status, body) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  const http = async (url, opts = {}) => {
    const u = String(url);
    S.calls.push({ url: u, headers: opts.headers || {}, body: opts.body });
    if (u.startsWith('https://console.neon.tech/api/v2/') && u.endsWith('/functions/ti') && (!opts.method || opts.method === 'GET')) {
      return res(200, { function: { slug: 'ti', current_deployment: { id: S.id, status: S.deploys.length ? deployStatus : 'completed', environment: [...S.names] } } });
    }
    if (u.endsWith('/functions/ti/deployments') && opts.method === 'POST') {
      const env = JSON.parse(opts.body.get('environment'));
      S.deploys.push(env);
      for (const [k, v] of Object.entries(env)) { if (v === '') S.names = S.names.filter((n) => n !== k); else if (!S.names.includes(k)) S.names.push(k); }
      S.names = S.names.filter((n) => !dropOnDeploy.includes(n));
      S.id += 1;
      return res(200, { deployment: { id: S.id, status: 'running' } });
    }
    if (u.startsWith('https://api.vercel.com/v6/deployments')) return res(200, { deployments: [{ url: 'kti-abc.vercel.app', state: 'READY' }] });
    if (u.startsWith('https://kti-abc.vercel.app/api/admin?op=status')) return res(200, { version: 'v', leases });
    for (const [host, ans] of Object.entries(services)) if (u.includes(host)) return typeof ans === 'function' ? ans(u, opts) : res(ans.status, ans.body || {});
    return res(404, { error: 'unexpected ' + u });
  };
  return { S, http };
}
const quiet = () => Date.parse('2026-11-29T10:12:00Z');
const silent = () => {};
{
  const values = { GFW_API_TOKEN: 'gfw-token-0001', CLOUDFLARE_RADAR_TOKEN: 'cf-radar-0001', HACKERONE_API_USERNAME: 'h1ident7', HACKERONE_API_TOKEN: 'h1-token-0001', KTI_GITHUB_TOKEN: 'github_pat_0001' };
  const { S, http } = fakes({ services: {
    'gateway.api.globalfishingwatch.org': { status: 200, body: { entries: [] } },
    'api.cloudflare.com': { status: 200, body: { success: true, result: {} } },
    'api.hackerone.com': (u, o) => new Response('{}', { status: o.headers.authorization === 'Basic ' + Buffer.from('h1ident7:h1-token-0001').toString('base64') ? 200 : 401 }),
    'api.github.com': { status: 200, body: { resources: { core: { limit: 5000 } } } },
  } });
  const logs = [];
  const r = await K.syncKeys({ env: { ...SECRETS, ...values }, http, wait: async () => {}, now: quiet, log: (m) => logs.push(m) });
  ok(r.ok && r.changed && r.written.sort().join() === 'CLOUDFLARE_RADAR_TOKEN,GFW_API_TOKEN,GITHUB_TOKEN,HACKERONE_API_TOKEN,HACKERONE_API_USERNAME', 'five keys written in one deploy');
  ok(S.deploys.length === 1 && S.deploys[0].GITHUB_TOKEN === 'github_pat_0001' && !('KTI_GITHUB_TOKEN' in S.deploys[0]), 'one environment-only deploy, GitHub token under its collector name');
  ok(Object.keys(S.deploys[0]).every((k) => !['DATABASE_URL', 'TI_CODE_SHA256', 'TI_CODE_SHA256_PREV', 'TI_BUCKET'].includes(k)), 'protected variables never sent');
  ok(Object.values(values).every((v) => !logs.join('\n').includes(v)), 'no value in the log');
  // Each value went only to its own service and to Neon.
  const leak = S.calls.filter((c) => !c.url.startsWith('https://console.neon.tech/')).filter((c) => {
    const text = c.url + JSON.stringify(c.headers) + (typeof c.body === 'string' ? c.body : '');
    const own = c.url.includes('globalfishingwatch') ? ['gfw-token-0001'] : c.url.includes('cloudflare') ? ['cf-radar-0001'] : c.url.includes('hackerone') ? [] : c.url.includes('api.github.com') ? ['github_pat_0001'] : [];
    return Object.values(values).filter((v) => !own.includes(v)).some((v) => text.includes(v));
  });
  ok(!leak.length, 'no value sent to another service: ' + leak.map((c) => c.url).join(', '));
}
{
  // A refused key is not written; the run reports failure, the good key still goes in.
  const { S, http } = fakes({ services: { 'gateway.api.globalfishingwatch.org': { status: 401 }, 'api.cloudflare.com': { status: 200, body: { success: true } } } });
  const r = await K.syncKeys({ env: { ...SECRETS, GFW_API_TOKEN: 'gfw-bad-0001', CLOUDFLARE_RADAR_TOKEN: 'cf-radar-0001' }, http, wait: async () => {}, now: quiet, log: silent });
  ok(!r.ok && r.changed && r.written.join() === 'CLOUDFLARE_RADAR_TOKEN' && !('GFW_API_TOKEN' in S.deploys[0]), 'refused GFW token left out, Cloudflare written, run fails');
}
{
  // Nothing new: no deploy.
  const { S, http } = fakes({ services: {} });
  const r = await K.syncKeys({ env: { ...SECRETS, FIRMS_MAP_KEY: 'firmskey0001' }, http, wait: async () => {}, now: quiet, log: silent });
  ok(r.ok && !r.changed && !S.deploys.length, 'a held key with no rotation asked: no deploy');
}
{
  // Rotation of an unverifiable key, and a removal.
  const { S, http } = fakes({ names: [...present, 'CLOUDFLARE_RADAR_TOKEN'], services: {} });
  const r = await K.syncKeys({ env: { ...SECRETS, CLOQ_API_KEY: 'cloqkey00002', UPDATE_EXISTING: 'true', REMOVE: 'CLOUDFLARE_RADAR_TOKEN' }, http, wait: async () => {}, now: quiet, log: silent });
  ok(r.ok && S.deploys[0].CLOQ_API_KEY === 'cloqkey00002' && S.deploys[0].CLOUDFLARE_RADAR_TOKEN === '' && !S.names.includes('CLOUDFLARE_RADAR_TOKEN'), 'rotation and removal in one deploy');
}
{
  // Leases held: waits, then writes once quiet.
  let n = 0;
  const { S, http } = fakes({ services: { 'api.cloudflare.com': { status: 200, body: { success: true } } } });
  const held = [{ job: 'gdelt', holder: 'cron', until: '2026-11-29T10:13:00Z' }];
  const http2 = async (u, o) => (String(u).includes('op=status') && n++ < 2 ? new Response(JSON.stringify({ leases: held }), { status: 200 }) : http(u, o));
  const waits = [];
  const r = await K.syncKeys({ env: { ...SECRETS, CLOUDFLARE_RADAR_TOKEN: 'cf-radar-0001' }, http: http2, wait: async (ms) => { waits.push(ms); }, now: quiet, log: silent });
  ok(r.ok && S.deploys.length === 1 && waits.filter((w) => w === 30000).length === 2, 'waits out held leases before the write');
}
{
  // A deploy that loses a variable fails loudly.
  const { http } = fakes({ services: { 'api.cloudflare.com': { status: 200, body: { success: true } } }, dropOnDeploy: ['FIRMS_MAP_KEY'] });
  let err = null;
  try { await K.syncKeys({ env: { ...SECRETS, CLOUDFLARE_RADAR_TOKEN: 'cf-radar-0001' }, http, wait: async () => {}, now: quiet, log: silent }); } catch (e) { err = e; }
  ok(err && /environment lost FIRMS_MAP_KEY/.test(err.message), 'a lost variable fails the run');
}
{
  // Dry run: plan and checks, no deploy.
  const { S, http } = fakes({ services: { 'api.cloudflare.com': { status: 200, body: { success: true } } } });
  const r = await K.syncKeys({ env: { ...SECRETS, CLOUDFLARE_RADAR_TOKEN: 'cf-radar-0001', DRY_RUN: '1' }, http, wait: async () => {}, now: quiet, log: silent });
  ok(r.ok && r.dry_run && !S.deploys.length, 'dry run writes nothing');
}
{
  const r = await K.syncKeys({ env: { GFW_API_TOKEN: 'gfw-token-0001' }, http: async () => { throw new Error('no call expected'); }, log: silent });
  ok(!r.ok && /NEON_API_KEY/.test(r.error), 'missing deploy secrets stop the run before any call');
}

// ---------------------------------------------------------------- the workflow
{
  const y = fs.readFileSync(path.join(ROOT, '.github', 'workflows', 'collector-keys.yml'), 'utf8');
  ok(/environment: collector-production/.test(y) && /group: collector-production-deploy/.test(y), 'runs in collector-production, never alongside a collector deploy');
  for (const k of K.KEYS) ok(y.includes(`${k.secret}: \${{ secrets.${k.secret} }}`), `workflow passes ${k.secret}`);
  ok(!/\$\{\{\s*(inputs|github\.event\.inputs)\.[a-z_]+\s*\}\}/.test(y.split('run: node')[1] || ''), 'inputs reach the script through env, not the run line');
  ok(!/echo .*secrets\./.test(y), 'no secret echoed');
}
console.log(`collector keys: ${pass} checks passed`);
