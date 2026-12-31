const { cors } = require('./_lib');

// Read-only Model Context Protocol server (3.20.0), at POST /mcp (rewritten to /api/index?route=mcp). A visitor connects
// their own AI client to https://<site>/mcp; the site runs no model. Stateless streamable HTTP: one JSON-RPC message (or a
// batch) per POST, one JSON answer, no session.
//
// Every tool is a GET of one of the site's own public /api routes, made against the canonical public address (not the
// request's Host header, so a forged Host cannot aim the function elsewhere). That keeps three properties:
//   - the CDN caches each answer the way it caches a browser's, so repeated questions never reach the collector;
//   - the collector's own limits, input checks and error answers apply unchanged;
//   - nothing here can write, run a job or reach /api/admin.
// Limits (per warm function instance, so best effort; a Vercel firewall rate rule is the hard floor): 60 requests a minute and
// 20 tool calls a minute per visitor address, 12 tool calls in flight, answers cut to 60 KB.
const BASE = () => String(process.env.TI_PUBLIC_URL || 'https://intel.kilfoycyber.com').replace(/\/+$/, '');
const VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
const MAX_TEXT = 60000, MAX_BODY = 20000, MAX_BATCH = 5, MAX_INFLIGHT = 12;
const RATE = { requests: 60, calls: 20, windowMs: 60000 };

const ENTITY = '^(actor|extortion|malware|tool|campaign|vendor|product|cve|country):[A-Za-z0-9:._\\-]{1,120}$';
const str = (description, extra = {}) => ({ type: 'string', description, ...extra });
const int = (description, min, max) => ({ type: 'integer', description, minimum: min, maximum: max });
const TYPES_CONTEXT = ['lanes', 'ofac', 'fires', 'maritime', 'leaksites', 'lists', 'blogs', 'links', 'unit42', 'genioc', 'lanesreg', 'ransompay', 'sec8k', 'cables'];

// name -> { description, schema, path(args) -> [path, query] | throws Error(message) }
const TOOLS = {
  search_headlines: {
    description: 'Full-text search of the headlines and advisories the source network collected in the last 45 days. Each hit carries a machine-assigned category and region label (unreviewed) and its publisher link.',
    schema: { type: 'object', required: ['q'], properties: { q: str('Search words, 2 to 200 characters', { minLength: 2, maxLength: 200 }), days: int('Look back this many days (1-45, default 30)', 1, 45), category: str('Category label to keep'), region: str('Theater or region label to keep'), limit: int('Hits to return (1-50, default 20)', 1, 50), offset: int('Skip this many hits', 0, 5000) } },
    build: (a) => ['/api/search', { q: need(a.q, 2, 200, 'q'), days: num(a.days, 1, 45, 30), category: opt(a.category, 80), region: opt(a.region, 80), limit: num(a.limit, 1, 50, 20), offset: num(a.offset, 0, 5000, 0) }],
  },
  get_change_alerts: {
    description: 'Change alerts of the last 30 days from the platform\'s standing watches (new CISA KEV additions for a watched vendor, first co-mentions, rising entities). Machine leads from entry titles, unreviewed.',
    schema: { type: 'object', properties: { pir: str('Priority intelligence requirement, e.g. PIR-2', { pattern: '^PIR-[0-9]{1,2}$' }) } },
    build: (a) => ['/api/alerts', { pir: a.pir == null ? '' : pat(a.pir, /^PIR-[0-9]{1,2}$/i, 'pir') }],
  },
  watch_entities: {
    description: 'What changed for up to 25 entities (actors, malware, vendors, CVEs, countries): new entries, first co-mentions, KEV additions. Entity ids look like actor:G0007 or cve:CVE-2026-1111; find ids with entity_graph.',
    schema: { type: 'object', required: ['ids'], properties: { ids: { type: 'array', items: str('Entity id', { pattern: ENTITY }), minItems: 1, maxItems: 25 }, since: str('ISO time; only changes after it') } },
    build: (a) => ['/api/watch', { ids: ids(a.ids), since: a.since == null ? '' : pat(a.since, /^\d{4}-\d\d-\d\d(T[\d:.]+Z?)?$/, 'since') }],
  },
  entity_graph: {
    description: 'The entity graph. With no argument: rising and new entities and the strongest co-mentions. With id: one entity (aliases, mentions per day, co-mentioned entities, latest entries). With a and b: the entries naming both. With q (and optional t, the type): find entities by name or alias.',
    schema: { type: 'object', properties: { id: str('Entity id', { pattern: ENTITY }), a: str('First entity id', { pattern: ENTITY }), b: str('Second entity id', { pattern: ENTITY }), q: str('Name or alias to look up', { minLength: 2, maxLength: 80 }), t: str('Entity type filter for q', { maxLength: 12 }), days: int('Window for the entity and pair views (7-400, default 90)', 7, 400) } },
    build: (a) => {
      const days = num(a.days, 7, 400, 90);
      if (a.id != null) return ['/api/graph', { id: pat(a.id, new RegExp(ENTITY), 'id'), days }];
      if (a.a != null || a.b != null) return ['/api/graph', { a: pat(a.a, new RegExp(ENTITY), 'a'), b: pat(a.b, new RegExp(ENTITY), 'b'), days }];
      if (a.q != null) return ['/api/graph', { q: need(a.q, 2, 80, 'q'), t: opt(a.t, 12) }];
      return ['/api/graph', {}];
    },
  },
  lookup_indicator: {
    description: 'Look up one public indicator (ASN, IP address, domain, file hash or actor name) in the collector\'s open-source analyzers. Private and reserved addresses are refused.',
    schema: { type: 'object', required: ['type', 'q'], properties: { type: { type: 'string', enum: ['asn', 'ip', 'domain', 'hash', 'actor'] }, q: str('The value', { minLength: 1, maxLength: 253 }) } },
    build: (a) => { if (!['asn', 'ip', 'domain', 'hash', 'actor'].includes(a.type)) throw new Error('type must be asn, ip, domain, hash or actor'); return ['/api/enrich', { type: a.type, q: need(a.q, 1, 253, 'q') }]; },
  },
  get_foresight: {
    description: 'Threatcasting futures per theater: drafted scenarios, the signposts met so far and their readings. A reading counts signposts; it is not a forecast.',
    schema: { type: 'object', properties: { theater: str('Theater id such as T-HRM', { pattern: '^T-[A-Z]{2,4}$' }) } },
    build: (a) => ['/api/foresight', { theater: a.theater == null ? '' : pat(a.theater, /^T-[A-Z]{2,4}$/, 'theater') }],
  },
  get_context_feed: {
    description: 'One reference or context feed: ' + TYPES_CONTEXT.join(', ') + '. Examples: fires (thermal anomalies), maritime (ship attacks and warnings), leaksites, ofac (recent sanctions actions), lanes (conflict temperatures), cables.',
    schema: { type: 'object', required: ['type'], properties: { type: { type: 'string', enum: TYPES_CONTEXT } } },
    build: (a) => { if (!TYPES_CONTEXT.includes(a.type)) throw new Error('type must be one of ' + TYPES_CONTEXT.join(', ')); return ['/api/context', { type: a.type }]; },
  },
  get_history: {
    description: 'Stored history series: conflict, infra, uptime or outages.',
    schema: { type: 'object', required: ['kind'], properties: { kind: { type: 'string', enum: ['conflict', 'infra', 'uptime', 'outages'] } } },
    build: (a) => { if (!['conflict', 'infra', 'uptime', 'outages'].includes(a.kind)) throw new Error('kind must be conflict, infra, uptime or outages'); return ['/api/history', { kind: a.kind }]; },
  },
  get_ransomware_claims: {
    description: 'Ransomware leak-site claims: recentvictims, groups or recentcyberattacks (press-reported attacks).',
    schema: { type: 'object', properties: { type: { type: 'string', enum: ['recentvictims', 'groups', 'recentcyberattacks'] } } },
    build: (a) => { const t = a.type == null ? 'recentvictims' : a.type; if (!['recentvictims', 'groups', 'recentcyberattacks'].includes(t)) throw new Error('type must be recentvictims, groups or recentcyberattacks'); return ['/api/ransomware', { type: t }]; },
  },
  get_known_exploited: {
    description: 'CISA Known Exploited Vulnerabilities catalogue.',
    schema: { type: 'object', properties: {} },
    build: () => ['/api/cisa-kev', {}],
  },
  get_epss: {
    description: 'FIRST EPSS exploit-prediction scores: for one CVE, or the highest-scored when cve is omitted.',
    schema: { type: 'object', properties: { cve: str('CVE id', { pattern: '^CVE-\\d{4}-\\d{4,7}$' }), limit: int('Rows when no cve is given (1-100)', 1, 100) } },
    build: (a) => ['/api/epss', { cve: a.cve == null ? '' : pat(a.cve, /^CVE-\d{4}-\d{4,7}$/i, 'cve'), limit: a.cve == null ? num(a.limit, 1, 100, 25) : '' }],
  },
  service_status: {
    description: 'Whether the site\'s upstream feeds and the collector are up, with each feed\'s uptime and the collector\'s job runs. Use it to judge how fresh the other answers are.',
    schema: { type: 'object', properties: {} },
    build: () => ['/api/health', {}],
  },
};

function need(v, min, max, name) { const s = typeof v === 'string' ? v.trim() : ''; if (s.length < min || s.length > max) throw new Error(`${name} must be ${min} to ${max} characters`); return s; }
function opt(v, max) { return v == null ? '' : String(v).trim().slice(0, max); }
function num(v, min, max, def) { if (v == null) return def; const n = Number(v); if (!Number.isInteger(n) || n < min || n > max) throw new Error(`value must be a whole number from ${min} to ${max}`); return n; }
function pat(v, rx, name) { const s = typeof v === 'string' ? v.trim() : ''; if (!rx.test(s)) throw new Error(`${name} is not in the expected form`); return s; }
function ids(v) { if (!Array.isArray(v) || !v.length || v.length > 25) throw new Error('ids must list 1 to 25 entity ids'); return v.map((x) => pat(x, new RegExp(ENTITY), 'id')).join(','); }

// ---- limits ----
const seen = new Map();
let inflight = 0;
function hit(ip, kind) {
  const now = Date.now();
  if (seen.size > 5000) for (const [k, v] of seen) if (now - v.at > RATE.windowMs) seen.delete(k);
  let e = seen.get(ip);
  if (!e || now - e.at > RATE.windowMs) { e = { at: now, requests: 0, calls: 0 }; seen.set(ip, e); }
  e[kind]++;
  return e[kind] > RATE[kind] ? Math.max(1, Math.ceil((e.at + RATE.windowMs - now) / 1000)) : 0;
}
const ipOf = (req) => String((req.headers && (req.headers['x-real-ip'] || String(req.headers['x-forwarded-for'] || '').split(',')[0])) || 'unknown').trim().slice(0, 64);

// ---- answers ----
// Cut an answer to MAX_TEXT: shrink its longest row list first and say so, so a client never receives half a JSON document.
function fit(text) {
  if (text.length <= MAX_TEXT) return text;
  let doc;
  try { doc = JSON.parse(text); } catch { return text.slice(0, MAX_TEXT) + '\n[answer cut at ' + MAX_TEXT + ' characters]'; }
  const lists = () => {
    const out = [];
    const walk = (o, path) => { if (!o || typeof o !== 'object') return; for (const [k, v] of Object.entries(o)) { if (Array.isArray(v) && v.length > 1) out.push([o, k, v.length]); else if (v && typeof v === 'object' && !Array.isArray(v) && path.length < 2) walk(v, [...path, k]); } };
    walk(doc, []);
    return out.sort((x, y) => y[2] - x[2]);
  };
  const dropped = {};
  for (let i = 0; i < 60; i++) {
    const s = JSON.stringify(doc);
    if (s.length <= MAX_TEXT - 300) { doc._truncated = { reason: 'answer exceeded ' + MAX_TEXT + ' characters; lists were shortened', rows_dropped: dropped }; return JSON.stringify(doc); }
    const l = lists()[0];
    if (!l) break;
    const [o, k, n] = l, keep = Math.floor(n * 0.7);
    o[k] = o[k].slice(0, keep);
    dropped[k] = (dropped[k] || 0) + (n - keep);
  }
  return JSON.stringify({ _truncated: { reason: 'answer too large to return' } });
}

async function runTool(name, args) {
  const t = Object.prototype.hasOwnProperty.call(TOOLS, name) ? TOOLS[name] : null;
  if (!t) return { code: -32602, message: 'Unknown tool: ' + String(name).slice(0, 60) };
  let path, query;
  try {
    if (args != null && (typeof args !== 'object' || Array.isArray(args))) throw new Error('arguments must be an object');
    [path, query] = t.build(args || {});
  } catch (e) { return { result: { isError: true, content: [{ type: 'text', text: 'Invalid arguments: ' + e.message }] } }; }
  const qs = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== '' && v != null).map(([k, v]) => [k, String(v)])).toString();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), name === 'lookup_indicator' ? 45000 : 28000);
  try {
    const r = await fetch(BASE() + path + (qs ? '?' + qs : ''), { signal: ctrl.signal, headers: { accept: 'application/json', 'user-agent': 'threat-feeds-mcp/1.0 (+https://github.com/skilfoy/kti-dashboard)' } });
    const text = await r.text();
    if (!r.ok) return { result: { isError: true, content: [{ type: 'text', text: `The site's ${path} answered HTTP ${r.status}: ${text.slice(0, 400)}` }] } };
    return { result: { content: [{ type: 'text', text: fit(text) }] } };
  } catch (e) {
    return { result: { isError: true, content: [{ type: 'text', text: 'The site did not answer: ' + (e && e.name === 'AbortError' ? 'timeout' : String((e && e.message) || e).slice(0, 200)) }] } };
  } finally { clearTimeout(timer); }
}

const INSTRUCTIONS = 'Read-only access to Kilfoy Threat Intelligence, a cyber and physical-world intelligence dashboard: headlines and advisories (45 days), ransomware claims, vulnerabilities, ship attacks, internet outages, fires, sanctions, an entity graph and standing-watch alerts. Labels on headlines are machine-made and unreviewed; every answer carries its own generation time, so check it before calling anything current. Start with service_status or search_headlines.';

async function dispatch(msg, ip) {
  const id = msg && msg.id;
  const isCall = id !== undefined && id !== null;
  const err = (code, message) => (isCall ? { jsonrpc: '2.0', id, error: { code, message } } : null);
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') return { jsonrpc: '2.0', id: isCall ? id : null, error: { code: -32600, message: 'Invalid request' } };
  switch (msg.method) {
    case 'initialize': {
      const want = msg.params && msg.params.protocolVersion;
      return { jsonrpc: '2.0', id, result: { protocolVersion: VERSIONS.includes(want) ? want : VERSIONS[0], capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'kilfoy-threat-intelligence', title: 'Kilfoy Threat Intelligence (read-only)', version: '1.0.0' }, instructions: INSTRUCTIONS } };
    }
    case 'ping': return isCall ? { jsonrpc: '2.0', id, result: {} } : null;
    case 'tools/list':
      return { jsonrpc: '2.0', id, result: { tools: Object.entries(TOOLS).map(([name, t]) => ({ name, description: t.description, inputSchema: t.schema, annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } })) } };
    case 'tools/call': {
      if (!isCall) return null;
      const wait = hit(ip, 'calls');
      if (wait) return { jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: `Rate limit: ${RATE.calls} tool calls a minute. Try again in ${wait} seconds.` }] } };
      if (inflight >= MAX_INFLIGHT) return { jsonrpc: '2.0', id, result: { isError: true, content: [{ type: 'text', text: 'The server is busy. Try again in a few seconds.' }] } };
      inflight++;
      try {
        const out = await runTool(msg.params && msg.params.name, msg.params && msg.params.arguments);
        return out.code ? { jsonrpc: '2.0', id, error: { code: out.code, message: out.message } } : { jsonrpc: '2.0', id, result: out.result };
      } finally { inflight--; }
    }
    default:
      if (msg.method.startsWith('notifications/')) return null;
      return err(-32601, 'Method not found: ' + msg.method.slice(0, 60));
  }
}

function readBody(req) {
  if (req.body !== undefined && req.body !== null) return Promise.resolve(typeof req.body === 'string' ? req.body : Buffer.isBuffer(req.body) ? req.body.toString('utf8') : JSON.stringify(req.body));
  return new Promise((resolve, reject) => {
    let n = 0; const parts = [];
    req.on('data', (c) => { n += c.length; if (n > MAX_BODY) { reject(new Error('too large')); req.destroy && req.destroy(); } else parts.push(c); });
    req.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
    req.on('error', reject);
  });
}

module.exports = async (req, res) => {
  cors(res);
  res.setHeader('Access-Control-Allow-Methods', 'POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id');
  res.setHeader('Cache-Control', 'no-store');
  const send = (code, body) => { if (body === undefined) return res.status(code).end(); res.setHeader('Content-Type', 'application/json; charset=utf-8'); return res.status(code).send(JSON.stringify(body)); };
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') { res.setHeader('Allow', 'POST, OPTIONS'); return send(405, { error: 'This is an MCP endpoint: send JSON-RPC with POST. A description of the tools is at /llms.txt and /openapi.json.' }); }
  const ip = ipOf(req);
  const wait = hit(ip, 'requests');
  if (wait) { res.setHeader('Retry-After', String(wait)); return send(429, { jsonrpc: '2.0', id: null, error: { code: -32000, message: `Rate limit: ${RATE.requests} requests a minute. Try again in ${wait} seconds.` } }); }
  let msg;
  try { msg = JSON.parse(await readBody(req)); } catch { return send(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
  if (Array.isArray(msg)) {
    if (!msg.length || msg.length > MAX_BATCH) return send(400, { jsonrpc: '2.0', id: null, error: { code: -32600, message: `A batch holds 1 to ${MAX_BATCH} messages` } });
    const out = (await Promise.all(msg.map((m) => dispatch(m, ip)))).filter(Boolean);
    return out.length ? send(200, out) : send(202);
  }
  const out = await dispatch(msg, ip);
  return out ? send(200, out) : send(202);
};

module.exports.TOOLS = TOOLS;
