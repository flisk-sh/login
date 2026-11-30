import { beforeAll, describe, expect, test } from 'bun:test';
import { handle } from '../src/index.js';
import { makeKeys, verifyToken } from '../src/token.js';
import { allowedRead, openGrant, sealGrant, GRANT_SECONDS } from '../src/grant.js';

let keys, env;
beforeAll(async () => {
  keys = await makeKeys();
  env = { PUBLIC_ORIGIN: 'https://login.flisk.si', GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', STATE_SECRET: 's3cret-state', SIGNING_KEY: keys.signingKey, PUBLIC_KEY: keys.publicKey };
});
const get = (path, init = {}, deps = {}) => handle(new Request('https://login.flisk.si' + path, init), env, deps);
const gh = (calls = []) => async (u, init) => {
  calls.push({ u: String(u), init });
  if (String(u).includes('access_token')) return Response.json({ access_token: 'gho_SECRET' });
  if (String(u) === 'https://api.github.com/user') return Response.json({ login: 'odykyi', id: 4242 });
  return new Response(JSON.stringify([{ ok: 1 }]), { status: 200, headers: { 'content-type': 'application/json' } });
};
const RETURN = 'https://ci.flisk.si/api/auth/return';
async function connect(returnTo = RETURN, deps = {}) {
  const s = await get('/start?connect=github-read&return=' + encodeURIComponent(returnTo));
  const state = new URL(s.headers.get('location')).searchParams.get('state');
  const cookie = s.headers.get('set-cookie').split(';')[0];
  return { start: s, cb: await get(`/callback?code=c&state=${state}`, { headers: { cookie } }, { fetch: gh(), ...deps }) };
}
const form = async (res) => Object.fromEntries([...(await res.text()).matchAll(/name="(\w+)" value="([^"]*)"/g)].map((m) => [m[1], m[2].replace(/&quot;/g, '"')]));

describe('grant', () => {
  test('seals and opens a grant', async () => {
    const g = await sealGrant('k', { token: 'gho_x', login: 'odykyi' }, 1000);
    expect(await openGrant('k', g, 2000)).toMatchObject({ token: 'gho_x', login: 'odykyi' });
  });
  test('the sealed grant does not contain the token', async () => {
    expect(await sealGrant('k', { token: 'gho_PLAINTEXT', login: 'odykyi' })).not.toContain('gho_PLAINTEXT');
  });
  test('expires after GRANT_SECONDS', async () => {
    const g = await sealGrant('k', { token: 't', login: 'l' }, 0);
    expect(await openGrant('k', g, (GRANT_SECONDS - 1) * 1000)).not.toBeNull();
    expect(await openGrant('k', g, (GRANT_SECONDS + 1) * 1000)).toBeNull();
  });
  test('another secret, a changed byte or junk is refused', async () => {
    const g = await sealGrant('k', { token: 't', login: 'l' });
    expect(await openGrant('other', g)).toBeNull();
    expect(await openGrant('k', g.slice(0, -2) + 'AA')).toBeNull();
    for (const j of ['', 'x', 'g1.a.b', 'g2.a.b']) expect(await openGrant('k', j)).toBeNull();
  });
});

describe('which reads are allowed', () => {
  test.each([
    '/github/user', '/github/user/orgs', '/github/user/repos', '/github/orgs/flisk-sh/repos', '/github/search/issues',
    '/github/repos/flisk-sh/gel/actions/workflows/gel.yml/runs', '/github/repos/flisk-sh/gel/actions/runs/123/jobs',
    '/github/repos/flisk-sh/gel/actions/jobs/9/logs', '/github/repos/flisk-sh/gel/check-runs/9/annotations', '/github/repos/flisk-sh/gel/pulls',
  ])('allows %s', (p) => expect(allowedRead(p, '?per_page=5')).toBe(p.slice('/github'.length) + '?per_page=5'));
  test.each([
    '/github/repos/flisk-sh/gel/contents/secret.txt', '/github/repos/flisk-sh/gel/git/refs', '/github/user/keys', '/github/gists',
    '/github/repos/flisk-sh/gel/actions/secrets', '/github/repos/a/../b/pulls', '/github/repos/a%2Fb/gel/pulls', '/github/orgs/x/members',
    '/github//user', '/github/', '/other',
  ])('refuses %s', (p) => expect(allowedRead(p, '')).toBeNull());
  test('refuses a very long query', () => expect(allowedRead('/github/user', '?' + 'a'.repeat(500))).toBeNull());
});

describe('/start and /callback with connect=github-read', () => {
  test('asks GitHub for the repo and read:org scopes', async () => {
    const s = await get('/start?connect=github-read&return=' + encodeURIComponent(RETURN));
    expect(new URL(s.headers.get('location')).searchParams.get('scope')).toBe('repo read:org');
  });
  test('without connect there is no scope and no grant (unchanged sign-in)', async () => {
    const s = await get('/start?return=' + encodeURIComponent(RETURN));
    expect(new URL(s.headers.get('location')).searchParams.has('scope')).toBe(false);
  });
  test('an unknown connect option is refused', async () => {
    expect((await get('/start?connect=github-write&return=' + encodeURIComponent(RETURN))).status).toBe(400);
  });
  test('the callback posts a token and a grant to the site, never in a URL', async () => {
    const { cb } = await connect();
    expect(cb.status).toBe(200);
    const html = await cb.clone().text();
    expect(html).toContain(`action="${RETURN}"`);
    expect(html).toContain('method="post"');
    expect(cb.headers.get('referrer-policy')).toBe('no-referrer');
    expect(cb.headers.get('location')).toBeNull();
    const f = await form(cb);
    expect(await verifyToken(f.flisk_token, keys.publicKey, 'https://ci.flisk.si')).toMatchObject({ login: 'odykyi' });
    expect((await openGrant(env.STATE_SECRET, f.flisk_grant)).token).toBe('gho_SECRET');
    expect(html).not.toContain('gho_SECRET');
  });
});

describe('/github proxy', () => {
  async function grant() { return (await form((await connect()).cb)).flisk_grant; }
  const read = async (path, headers = {}, calls = []) => get(path, { headers }, { fetch: gh(calls) });
  test('a valid grant makes the read with the GitHub token and returns the body', async () => {
    const calls = [];
    const r = await read('/github/user/orgs?per_page=5', { authorization: `Bearer ${await grant()}` }, calls);
    expect(r.status).toBe(200);
    expect(await r.json()).toEqual([{ ok: 1 }]);
    expect(calls[0].u).toBe('https://api.github.com/user/orgs?per_page=5');
    expect(calls[0].init.headers.authorization).toBe('Bearer gho_SECRET');
  });
  test('no grant, or a bad one, is 401', async () => {
    expect((await read('/github/user')).status).toBe(401);
    expect((await read('/github/user', { authorization: 'Bearer g1.x.y' })).status).toBe(401);
  });
  test('a path that is not on the list is 403 even with a good grant', async () => {
    const calls = [];
    expect((await read('/github/repos/flisk-sh/gel/contents/x', { authorization: `Bearer ${await grant()}` }, calls)).status).toBe(403);
    expect(calls).toHaveLength(0);
  });
  test('only GET', async () => {
    const r = await get('/github/user', { method: 'POST', headers: { authorization: `Bearer ${await grant()}` } }, { fetch: gh() });
    expect(r.status).toBe(405);
  });
  test('a browser call (Origin header) is refused', async () => {
    expect((await read('/github/user', { origin: 'https://evil.example', authorization: `Bearer ${await grant()}` })).status).toBe(403);
  });
  test('an expired grant is 401', async () => {
    const g = await sealGrant(env.STATE_SECRET, { token: 't', login: 'l' }, Date.now() - (GRANT_SECONDS + 5) * 1000);
    expect((await read('/github/user', { authorization: `Bearer ${g}` })).status).toBe(401);
  });
  test('the response never carries the token or GitHub cookies', async () => {
    const r = await read('/github/user', { authorization: `Bearer ${await grant()}` });
    expect(r.headers.get('set-cookie')).toBeNull();
    expect(await r.text()).not.toContain('gho_SECRET');
  });
});
