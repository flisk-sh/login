// Connecting Thor from login: off by default, PKCE S256, identity-only GitHub step, Thor tokens sealed under their own key.
import { beforeAll, describe, expect, test } from 'bun:test';
import { handle } from '../src/index.js';
import { makeKeys, verifyToken } from '../src/token.js';
import { openGrant } from '../src/grant.js';
import { openThor, pkce, sealThor, authorizeUrl, THOR_AUTHORIZE, THOR_TOKEN } from '../src/thor-connect.js';

const RETURN = 'https://ci.flisk.si/api/auth/return';
const THOR_REDIRECT = 'https://login.flisk.si/oauth/thor/callback';
let keys, env, envOn;
beforeAll(async () => {
  keys = await makeKeys();
  env = { PUBLIC_ORIGIN: 'https://login.flisk.si', GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', STATE_SECRET: 's3cret-state', SIGNING_KEY: keys.signingKey, PUBLIC_KEY: keys.publicKey };
  envOn = { ...env, THOR_CONNECT: '1' };
});
const req = (path, init = {}) => new Request('https://login.flisk.si' + path, init);
const gh = () => async (u) => {
  if (String(u).includes('access_token')) return Response.json({ access_token: 'gho_SECRET' });
  if (String(u) === 'https://api.github.com/user') return Response.json({ login: 'odykyi', id: 4242 });
  return Response.json({});
};
const thorOk = (calls = []) => async (u, init) => {
  calls.push({ u: String(u), init });
  return Response.json({ access_token: 'thor_access', refresh_token: 'thor_refresh', expires_in: 3600, token_type: 'Bearer' });
};
const cookiesOf = (res) => res.headers.getSetCookie().map((c) => c.split(';')[0]);
const cookieNamed = (res, name) => cookiesOf(res).find((c) => c.startsWith(name + '='))?.slice(name.length + 1) || '';

// Runs /start then /callback with GitHub mocked. Returns the Thor-bound redirect and the cookies it set.
async function startAndSignIn(e = envOn, deps = {}) {
  const s = await handle(req('/start?connect=thor&return=' + encodeURIComponent(RETURN)), e, deps);
  const state = new URL(s.headers.get('location')).searchParams.get('state');
  const cookie = cookiesOf(s).join('; ');
  const cb = await handle(req(`/callback?code=gh&state=${state}`, { headers: { cookie } }), e, { fetch: gh(), ...deps });
  return { s, cb };
}

describe('PKCE (RFC 7636 appendix B)', () => {
  test('the published verifier gives the published challenge', async () => {
    const v = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const c = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v))))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    expect(c).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  });

  test('pkce() makes a 43-character verifier and a base64url S256 challenge', async () => {
    const { verifier, challenge } = await pkce();
    expect(verifier).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(challenge).not.toBe(verifier);
  });
});

describe('off by default', () => {
  test('/start?connect=thor is refused when THOR_CONNECT is not set', async () => {
    const r = await handle(req('/start?connect=thor&return=' + encodeURIComponent(RETURN)), env, {});
    expect(r.status).toBe(400);
  });

  test('/oauth/thor/callback is not there when THOR_CONNECT is not set', async () => {
    const r = await handle(req('/oauth/thor/callback?code=x&state=y'), env, {});
    expect(r.status).toBe(404);
  });

  test('GitHub sign-in with no connect is unchanged', async () => {
    const r = await handle(req('/start?return=' + encodeURIComponent(RETURN)), env, {});
    expect(r.status).toBe(302);
    expect(new URL(r.headers.get('location')).searchParams.get('scope')).toBeNull();
  });
});

describe('/start and the GitHub identity step', () => {
  test('with THOR_CONNECT=1, the GitHub step asks for no repo scope (identity only)', async () => {
    const s = await handle(req('/start?connect=thor&return=' + encodeURIComponent(RETURN)), envOn, {});
    expect(s.status).toBe(302);
    expect(new URL(s.headers.get('location')).searchParams.get('scope')).toBeNull();
    expect(cookieNamed(s, 'login_state').split('.')[1]).toBe('t');
  });
});

describe('full connect', () => {
  test('after GitHub, the visitor goes to Thor with PKCE, and no GitHub token is in the redirect', async () => {
    const { cb } = await startAndSignIn();
    expect(cb.status).toBe(302);
    const to = new URL(cb.headers.get('location'));
    expect(to.origin + to.pathname).toBe(THOR_AUTHORIZE);
    expect(to.searchParams.get('client_id')).toBe('https://login.flisk.si/oauth/thor-client.json');
    expect(to.searchParams.get('redirect_uri')).toBe(THOR_REDIRECT);
    expect(to.searchParams.get('response_type')).toBe('code');
    expect(to.searchParams.get('code_challenge_method')).toBe('S256');
    expect(to.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(to.searchParams.get('scope')).toBe('openid email profile offline_access');
    expect(cb.headers.get('location')).not.toContain('gho_');
    expect(cookieNamed(cb, 'login_thor')).not.toBe('');
  });

  test('Thor gets the verifier, not a secret; the return is a login token plus a Thor-sealed grant in a POST body', async () => {
    const { cb } = await startAndSignIn();
    const cookie = cookiesOf(cb).join('; ');
    const state = new URL(cb.headers.get('location')).searchParams.get('state');
    const calls = [];
    const r = await handle(req(`/oauth/thor/callback?code=thorcode&state=${state}`, { headers: { cookie } }), envOn, { fetch: thorOk(calls) });
    expect(r.status).toBe(200);
    expect(calls).toHaveLength(1);
    expect(calls[0].u).toBe(THOR_TOKEN);
    expect(calls[0].init.redirect).toBe('manual');
    const sent = new URLSearchParams(calls[0].init.body);
    expect(sent.get('grant_type')).toBe('authorization_code');
    expect(sent.get('code')).toBe('thorcode');
    expect(sent.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(sent.get('client_secret')).toBeNull();
    expect(sent.get('redirect_uri')).toBe(THOR_REDIRECT);

    const html = await r.text();
    const field = (n) => new RegExp(`name="${n}" value="([^"]*)"`).exec(html)?.[1];
    const token = field('flisk_token');
    const grant = field('flisk_thor_grant');
    expect(await verifyToken(token, keys.publicKey, 'https://ci.flisk.si')).toEqual({ login: 'odykyi', id: 4242 });
    expect(await openThor(env.STATE_SECRET, grant)).toMatchObject({ t: 'thor_access', r: 'thor_refresh', l: 'odykyi', i: 4242 });
    expect(html).not.toContain('thor_access');
    expect(html).not.toContain('gho_SECRET');
    expect(r.headers.get('referrer-policy')).toBe('no-referrer');
  });

  test('a GitHub grant cannot be opened as a Thor grant, and the reverse', async () => {
    const { cb } = await startAndSignIn();
    const state = new URL(cb.headers.get('location')).searchParams.get('state');
    const r = await handle(req(`/oauth/thor/callback?code=thorcode&state=${state}`, { headers: { cookie: cookiesOf(cb).join('; ') } }), envOn, { fetch: thorOk() });
    const grant = /name="flisk_thor_grant" value="([^"]*)"/.exec(await r.text())[1];
    expect(await openGrant(env.STATE_SECRET, grant)).toBeNull();
    const ghGrant = await (async () => { const { sealGrant } = await import('../src/grant.js'); return sealGrant(env.STATE_SECRET, { token: 'x', login: 'odykyi' }); })();
    expect(await openThor(env.STATE_SECRET, ghGrant)).toBeNull();
  });
});

describe('refusals', () => {
  test('a wrong state is refused and Thor is never called', async () => {
    const { cb } = await startAndSignIn();
    const calls = [];
    const r = await handle(req('/oauth/thor/callback?code=thorcode&state=wrong', { headers: { cookie: cookiesOf(cb).join('; ') } }), envOn, { fetch: thorOk(calls) });
    expect(r.status).toBe(400);
    expect(calls).toHaveLength(0);
  });

  test('no pending sign-in cookie is refused', async () => {
    const r = await handle(req('/oauth/thor/callback?code=thorcode&state=abc'), envOn, { fetch: thorOk() });
    expect(r.status).toBe(400);
  });

  test('a pending sign-in older than 10 minutes is refused', async () => {
    const { cb } = await startAndSignIn();
    const state = new URL(cb.headers.get('location')).searchParams.get('state');
    const later = Date.now() + 11 * 60 * 1000;
    const r = await handle(req(`/oauth/thor/callback?code=thorcode&state=${state}`, { headers: { cookie: cookiesOf(cb).join('; ') } }), envOn, { fetch: thorOk(), now: later });
    expect(r.status).toBe(400);
  });

  test('Thor refusing the code gives a failed page and no tokens', async () => {
    const { cb } = await startAndSignIn();
    const state = new URL(cb.headers.get('location')).searchParams.get('state');
    const refuse = async () => new Response('{"error":"invalid_grant"}', { status: 400 });
    const r = await handle(req(`/oauth/thor/callback?code=bad&state=${state}`, { headers: { cookie: cookiesOf(cb).join('; ') } }), envOn, { fetch: refuse });
    expect(r.status).toBe(400);
    expect(await r.text()).not.toContain('flisk_thor_grant');
  });

  test('a return address that is not a Flisk site is refused at /start', async () => {
    const r = await handle(req('/start?connect=thor&return=' + encodeURIComponent('https://evil.example/x')), envOn, {});
    expect(r.status).toBe(400);
  });
});

describe('sealThor', () => {
  test('round-trips and refuses a different secret', async () => {
    const sealed = await sealThor('k1', { a: 1 }, 1000);
    expect(await openThor('k1', sealed, 2000)).toMatchObject({ a: 1 });
    expect(await openThor('k2', sealed, 2000)).toBeNull();
  });

  test('authorizeUrl carries exactly the expected parameters', () => {
    const u = new URL(authorizeUrl({ clientId: 'c', redirectUri: 'r', state: 's', challenge: 'h' }));
    expect(Object.fromEntries(u.searchParams)).toEqual({ client_id: 'c', redirect_uri: 'r', response_type: 'code', scope: 'openid email profile offline_access', state: 's', code_challenge: 'h', code_challenge_method: 'S256', resource: 'https://mcp.thorcommerce.io/mcp' });
  });
});
