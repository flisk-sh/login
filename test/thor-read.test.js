import { describe, expect, test } from 'bun:test';
import { handle } from '../src/index.js';
import { openThor, sealThor } from '../src/thor-connect.js';

const env = { THOR_CONNECT: '1', STATE_SECRET: 'state-secret-0123456789abcdef0123456789' };
const NOW = 1_800_000_000_000;
const grantFor = (over = {}) => sealThor(env.STATE_SECRET, { t: 'thor_access', r: 'thor_refresh', x: NOW / 1000 + 3600, l: 'octo', i: 1, ...over }, NOW, 90 * 24 * 3600);
const read = (grant, body = { calls: [{ name: 'list_projects' }] }, headers = {}) => new Request('https://login.flisk.si/thor/read', {
  method: 'POST', headers: { authorization: `Bearer ${grant}`, 'content-type': 'application/json', ...headers }, body: JSON.stringify(body),
});

// A fake Thor: token endpoint plus an MCP server that answers over SSE, and records what it was sent.
function thor({ mcpStatus = 200 } = {}) {
  const calls = [];
  const f = async (u, init) => {
    const url = String(u);
    const body = init?.body;
    calls.push({ url, auth: init?.headers?.authorization, body: typeof body === 'string' ? JSON.parse(body) : String(body) });
    if (url.endsWith('/oauth2/token')) return Response.json({ access_token: 'thor_access_2', refresh_token: 'thor_refresh_2', expires_in: 3600 });
    if (mcpStatus !== 200) return new Response('no', { status: mcpStatus });
    const m = JSON.parse(body);
    if (m.id == null) return new Response(null, { status: 202 });
    const result = m.method === 'initialize' ? { protocolVersion: '2025-06-18' }
      : m.method === 'tools/list' ? { tools: [{ name: 'list_projects', description: 'Projects', inputSchema: {} }, { name: 'run_mutation', description: 'Writes' }] }
      : { content: [{ type: 'text', text: '[{"slug":"store-abc"}]' }] };
    return new Response(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: m.id, result })}\n\n`, { headers: { 'content-type': 'text/event-stream', 'mcp-session-id': 'sess1' } });
  };
  return { f, calls };
}

describe('/thor/read', () => {
  test('lists tools and runs an allowed read with the grant token', async () => {
    const t = thor();
    const r = await handle(read(await grantFor()), env, { fetch: t.f, now: NOW });
    expect(r.status).toBe(200);
    const out = await r.json();
    expect(out.tools.map((x) => x.name)).toEqual(['list_projects', 'run_mutation']);
    expect(out.results[0].result.content[0].text).toContain('store-abc');
    expect(out.grant).toBeNull();
    expect(JSON.stringify(out)).not.toContain('thor_access');
    expect(t.calls.every((c) => c.auth === 'Bearer thor_access')).toBe(true);
  });
  test('a write tool is refused before it reaches Thor', async () => {
    const t = thor();
    const out = await (await handle(read(await grantFor(), { calls: [{ name: 'run_mutation' }] }), env, { fetch: t.f, now: NOW })).json();
    expect(out.results[0].error).toBe('not an allowed read');
    expect(t.calls.some((c) => c.body?.params?.name === 'run_mutation')).toBe(false);
  });
  test('an expired access token is refreshed and a new grant comes back', async () => {
    const t = thor();
    const out = await (await handle(read(await grantFor({ x: NOW / 1000 - 10 })), env, { fetch: t.f, now: NOW })).json();
    expect(t.calls[0].url).toContain('/oauth2/token');
    expect(t.calls[0].body).toContain('grant_type=refresh_token');
    const g = await openThor(env.STATE_SECRET, out.grant, NOW);
    expect(g).toMatchObject({ t: 'thor_access_2', r: 'thor_refresh_2', l: 'octo' });
  });
  test('browsers, bad grants, GET and the flag off are refused', async () => {
    const t = thor();
    const g = await grantFor();
    expect((await handle(read(g, undefined, { origin: 'https://evil.example' }), env, { fetch: t.f, now: NOW })).status).toBe(403);
    expect((await handle(read('t1.x.y'), env, { fetch: t.f, now: NOW })).status).toBe(401);
    expect((await handle(new Request('https://login.flisk.si/thor/read'), env, { fetch: t.f, now: NOW })).status).toBe(405);
    expect((await handle(read(g), { ...env, THOR_CONNECT: '' }, { fetch: t.f, now: NOW })).status).toBe(404);
  });
  test('Thor refusing the token after a refresh asks to connect again', async () => {
    const t = thor({ mcpStatus: 401 });
    expect((await handle(read(await grantFor()), env, { fetch: t.f, now: NOW })).status).toBe(401);
  });
});

// The connector description drives the flow: its read tools are the only ones allowed, and it holds no write.
import { READ_TOOLS, THOR, THOR_AUTHORIZE } from '../src/thor-connect.js';
describe('connector description', () => {
  test('the allow list is the description\'s read tools, with no write', () => {
    expect([...READ_TOOLS].sort()).toEqual(['describe_schema', 'list_projects', 'query_graphql']);
    expect(READ_TOOLS.has('mutate_graphql')).toBe(false);
    expect(THOR_AUTHORIZE).toBe(THOR.oauth.authorize);
    expect(JSON.stringify(THOR)).not.toMatch(/secret"\s*:/i);
  });
});
