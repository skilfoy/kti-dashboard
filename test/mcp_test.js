// Offline test of the read-only MCP server (api/_mcp.js): protocol, tool arguments, limits and answers, with a mocked site.
// node test/mcp_test.js <repository root>
const path = require('path');
const assert = require('assert/strict');
const TF = path.resolve(process.argv[2] || '.');
let pass = 0;
const ok = (c, m) => { assert.ok(c, m); pass++; };
process.env.TI_PUBLIC_URL = 'https://site.example.test/';
const calls = [];
let mode = 'ok';
global.fetch = async (url) => {
  calls.push(String(url));
  if (mode === 'down') return new Response('{"error":"down"}', { status: 502 });
  if (mode === 'big') return new Response(JSON.stringify({ generated: 'now', rows: Array.from({ length: 4000 }, (_, i) => ({ i, t: 'headline number ' + i + ' '.repeat(10) })) }), { status: 200 });
  if (mode === 'slow') return new Promise(() => {});
  return new Response(JSON.stringify({ generated: '2026-12-31T00:00:00Z', url: String(url) }), { status: 200 });
};
const handler = require(path.join(TF, 'api', '_mcp.js'));
function post(body, ip = '203.0.113.5', method = 'POST') {
  const raw = typeof body === 'string' ? body : JSON.stringify(body);
  return new Promise((resolve) => {
    const res = { headers: {}, setHeader(k, v) { this.headers[k] = v; }, status(c) { this.code = c; return this; },
      send(b) { let j = null; try { j = JSON.parse(b); } catch { /* */ } resolve({ code: this.code, headers: this.headers, body: j }); }, end() { resolve({ code: this.code, headers: this.headers }); } };
    handler({ method, headers: { 'x-real-ip': ip, host: 'evil.example' }, body: raw, url: '/mcp' }, res);
  });
}
const rpc = (method, params, id = 1) => ({ jsonrpc: '2.0', id, method, params });
const call = (name, args, ip) => post(rpc('tools/call', { name, arguments: args }), ip);
const text = (r) => r.body.result.content[0].text;

(async () => {
  let r = await post(rpc('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } }));
  ok(r.code === 200 && r.body.result.protocolVersion === '2025-03-26' && r.body.result.capabilities.tools && r.body.result.instructions, 'initialize echoes a supported version');
  r = await post(rpc('initialize', { protocolVersion: '1999-01-01' }));
  ok(r.body.result.protocolVersion === '2025-06-18', 'unknown version falls back to the newest');
  r = await post({ jsonrpc: '2.0', method: 'notifications/initialized' });
  ok(r.code === 202, 'notification gets 202');
  r = await post(rpc('ping'));
  ok(r.code === 200 && r.body.result && Object.keys(r.body.result).length === 0, 'ping');
  r = await post(rpc('tools/list'));
  const tools = r.body.result.tools;
  ok(tools.length === 12 && tools.every((t) => t.annotations.readOnlyHint === true && t.inputSchema.type === 'object' && t.description), 'twelve read-only tools with schemas');
  const oa = require(path.join(TF, 'public', 'openapi.json'));
  ok(Object.keys(oa.paths).length >= 12 && oa.openapi.startsWith('3.1'), 'openapi file parses');
  r = await post(rpc('nope'));
  ok(r.body.error.code === -32601, 'unknown method');
  r = await post('{bad');
  ok(r.code === 400 && r.body.error.code === -32700, 'parse error');
  r = await post('', '203.0.113.9', 'GET');
  ok(r.code === 405 && r.headers.Allow, 'GET refused with Allow');
  r = await post(null, '203.0.113.9', 'OPTIONS');
  ok(r.code === 204 && /POST/.test(r.headers['Access-Control-Allow-Methods']), 'CORS preflight');

  // Tools go to the configured address, never the Host header, and carry validated arguments.
  calls.length = 0;
  r = await call('search_headlines', { q: 'ransomware', days: 7, limit: 5 });
  ok(!r.body.result.isError && calls.length === 1 && calls[0] === 'https://site.example.test/api/search?q=ransomware&days=7&category=&region=&limit=5&offset=0'.replace('category=&region=&', ''), 'search URL: ' + calls[0]);
  ok(!calls.some((u) => u.includes('evil.example')), 'Host header is ignored');
  r = await call('search_headlines', { q: 'x' });
  ok(r.body.result.isError && /q must be/.test(text(r)), 'short query refused');
  r = await call('search_headlines', { q: 'ok query', days: 400 });
  ok(r.body.result.isError, 'days out of range refused');
  r = await call('entity_graph', { id: 'actor:G0007', days: 30 });
  ok(calls.at(-1) === 'https://site.example.test/api/graph?id=actor%3AG0007&days=30', 'graph id: ' + calls.at(-1));
  r = await call('entity_graph', { id: 'actor:G0007/../../admin' });
  ok(r.body.result.isError, 'bad entity id refused');
  r = await call('entity_graph', {});
  ok(calls.at(-1) === 'https://site.example.test/api/graph', 'graph summary');
  r = await call('watch_entities', { ids: ['actor:G0007', 'cve:CVE-2026-1111'] });
  ok(calls.at(-1).includes('ids=actor%3AG0007%2Ccve%3ACVE-2026-1111'), 'watch ids joined');
  r = await call('watch_entities', { ids: [] });
  ok(r.body.result.isError, 'empty ids refused');
  r = await call('lookup_indicator', { type: 'ip', q: '8.8.8.8' });
  ok(calls.at(-1).startsWith('https://site.example.test/api/enrich?type=ip&q=8.8.8.8'), 'enrich');
  r = await call('lookup_indicator', { type: 'file', q: 'x' });
  ok(r.body.result.isError, 'bad indicator type refused');
  r = await call('get_context_feed', { type: 'admin' });
  ok(r.body.result.isError, 'context type allow-list');
  r = await call('get_context_feed', { type: 'maritime' });
  ok(calls.at(-1) === 'https://site.example.test/api/context?type=maritime', 'context');
  r = await call('get_epss', { cve: 'cve-2026-1111' });
  ok(calls.at(-1) === 'https://site.example.test/api/epss?cve=cve-2026-1111', 'epss one CVE');
  r = await call('get_epss', {});
  ok(calls.at(-1) === 'https://site.example.test/api/epss?limit=25', 'epss top');
  r = await call('get_known_exploited', {});
  ok(calls.at(-1) === 'https://site.example.test/api/cisa-kev', 'kev');
  r = await call('get_change_alerts', { pir: 'PIR-2' });
  ok(calls.at(-1) === 'https://site.example.test/api/alerts?pir=PIR-2', 'alerts');
  r = await call('get_ransomware_claims', {});
  ok(calls.at(-1) === 'https://site.example.test/api/ransomware?type=recentvictims', 'ransomware default');
  r = await call('delete_everything', {});
  ok(r.body.error && r.body.error.code === -32602, 'unknown tool is a protocol error');
  r = await call('constructor', {});
  ok(r.body.error && r.body.error.code === -32602, 'prototype names are not tools');
  r = await post(rpc('tools/call', { name: 'get_history', arguments: 'x' }));
  ok(r.body.result.isError, 'non-object arguments refused');

  // Failures and size.
  mode = 'down';
  r = await call('service_status', {}, '192.0.2.50');
  ok(r.body.result.isError && /502/.test(text(r)), 'upstream error is a tool error, not a crash');
  mode = 'big';
  r = await call('get_known_exploited', {}, '192.0.2.50');
  const t = text(r);
  ok(t.length <= 60000 && JSON.parse(t)._truncated && JSON.parse(t).rows.length < 4000, 'long answers are shortened as valid JSON, ' + t.length + ' characters');
  mode = 'ok';

  // Batches.
  r = await post([rpc('ping', undefined, 1), { jsonrpc: '2.0', method: 'notifications/initialized' }, rpc('tools/list', undefined, 2)]);
  ok(Array.isArray(r.body) && r.body.length === 2, 'batch answers requests only');
  r = await post(Array.from({ length: 6 }, (_, i) => rpc('ping', undefined, i)));
  ok(r.code === 400, 'oversized batch refused');
  r = await post('x'.repeat(30000).replace(/^/, '{"a":"') + '"}');
  ok(r.code === 200 || r.code === 400, 'large body handled');

  // Limits: 20 tool calls a minute, then a rate answer; another address is unaffected.
  const ip = '198.51.100.7';
  let limited = 0;
  for (let i = 0; i < 25; i++) { const x = await call('service_status', {}, ip); if (x.body.result && x.body.result.isError && /Rate limit/.test(text(x))) limited++; }
  ok(limited === 5, 'tool calls over 20 a minute are refused: ' + limited);
  r = await call('service_status', {}, '198.51.100.8');
  ok(!r.body.result.isError, 'other addresses are unaffected');
  let blocked = null;
  for (let i = 0; i < 70 && !blocked; i++) { const x = await post(rpc('ping'), '198.51.100.9'); if (x.code === 429) blocked = x; }
  ok(blocked && blocked.headers['Retry-After'], 'requests over 60 a minute get 429 with Retry-After');

  console.log('mcp_test: ' + pass + ' checks passed');
})().catch((e) => { console.error(e); process.exit(1); });
