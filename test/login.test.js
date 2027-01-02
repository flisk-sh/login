import { beforeAll, describe, expect, test } from 'bun:test';
import { allowedReturn, handle } from '../src/index.js';
import { SITES } from '../src/sites.js';
import { makeKeys, signToken, TOKEN_SECONDS, verifyToken } from '../src/token.js';

let keys, env;
beforeAll(async () => {
  keys = await makeKeys();
  env = { PUBLIC_ORIGIN: 'https://login.flisk.si', GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', STATE_SECRET: 's3', SIGNING_KEY: keys.signingKey, PUBLIC_KEY: keys.publicKey };
});
const github = (login, seen = []) => async (u, init) => {
  seen.push(String(u));
  if (String(u).includes('access_token')) return Response.json({ access_token: 'gho_SECRET' });
  return Response.json({ login, id: 4242 });
};
const get = (path, env2 = env, deps = {}, cookie = '') => handle(new Request('https://login.flisk.si' + path, { headers: cookie ? { cookie } : {} }), env2, deps);
// Runs /start then /callback the way a browser does.
async function signIn(returnTo, login = 'odykyi', deps = {}) {
  const s = await get('/start?return=' + encodeURIComponent(returnTo));
  const state = new URL(s.headers.get('location')).searchParams.get('state');
  const cookie = s.headers.get('set-cookie').split(';')[0];
  return get(`/callback?code=c&state=${state}`, env, { fetch: github(login), ...deps }, cookie);
}


describe('HTTP methods', () => {
  // These methods should not be allowed on the homepage.
  for (const method of ['POST', 'PUT', 'DELETE']) {
    test(`${method} to homepage returns 405`, async () => {
      const req = new Request('https://login.flisk.si/', {
        method,
      });

      const response = await handle(req, env);

      expect(response.status).toBe(405);
      expect(response.headers.get('allow')).toBe('GET, HEAD');
    });
  }

  // These methods should continue working.
  for (const method of ['GET', 'HEAD']) {
    test(`${method} to homepage returns 200`, async () => {
      const req = new Request('https://login.flisk.si/', {
        method,
      });

      const response = await handle(req, env);

      expect(response.status).toBe(200);
    });
  }
});


describe('switching accounts (flisk-sh/connectors ADR 0133)', () => {
  const start = (more) => get(`/start?return=${encodeURIComponent('https://platform.flisk.si/auth/done?s=1')}${more}`);
  const sent = async (more) => new URL((await start(more)).headers.get('location')).searchParams;
  test('a plain sign-in asks GitHub for neither', async () => {
    const q = await sent('');
    expect([q.has('prompt'), q.has('login')]).toEqual([false, false]);
  });
  test('the picker and the suggested name go to GitHub', async () => {
    const q = await sent('&prompt=select_account&login_hint=ana-2');
    expect([q.get('prompt'), q.get('login')]).toEqual(['select_account', 'ana-2']);
  });
  test.each(['&prompt=none', '&prompt=consent', '&login_hint=a%26scope%3Drepo', '&login_hint=a%20b', `&login_hint=${'a'.repeat(40)}`])('refuses %s', async (more) => {
    const res = await start(more);
    expect(res.status).toBe(400);
    expect(res.headers.get('set-cookie')).toBeNull();
  });
  test('the suggested name is not who signed in: GitHub says that', async () => {
    const s = await start('&login_hint=ana');
    const state = new URL(s.headers.get('location')).searchParams.get('state');
    const res = await get(`/callback?code=c&state=${state}`, env, { fetch: github('ben') }, s.headers.get('set-cookie').split(';')[0]);
    const token = new URL(res.headers.get('location')).searchParams.get('flisk_token');
    expect((await verifyToken(token, keys.publicKey, 'https://platform.flisk.si')).login).toBe('ben');
  });
});

describe('registered client companies', () => {
  const e = { CLIENT_ORIGINS: 'https://app.acme.com, https://other.example' };
  test('a registered origin may be returned to', () => expect(allowedReturn('https://app.acme.com/auth?x=1', e)?.origin).toBe('https://app.acme.com'));
  test.each(['https://acme.com/', 'https://evil.app.acme.com/', 'http://app.acme.com/', 'https://app.acme.com:8443/', 'https://app.acme.com.evil.com/'])('refuses %s', (u) => expect(allowedReturn(u, e)).toBeNull());
  test('nothing is registered by default', () => expect(allowedReturn('https://app.acme.com/')).toBeNull());
});

describe('where a visitor may be sent back', () => {
  test.each([
    'https://grow.flisk.si/auth/done', 'https://chat.flisk.si/', 'https://learn.flisk.si/x?y=1', 'https://flisk.sh/#pricing',
  ])('allows %s', (u) => expect(allowedReturn(u)?.href).toBe(new URL(u).href));
  test.each([
    'https://evil.com/', 'https://flisk.si.evil.com/', 'https://evil.com/?https://grow.flisk.si', 'http://grow.flisk.si/',
    'https://pages.flisk.si/@x/y', 'https://user:pw@grow.flisk.si/', 'https://grow.flisk.si:8443/', 'javascript:alert(1)', '', 'https://flisk.si/', 'http://localhost:3000/', 'https://cmd.flisk.sh/', 'https://flisk.sh.evil.com/', 'http://flisk.sh/', 'https://flisk.sh:8443/',
  ])('refuses %s', (u) => expect(allowedReturn(u)).toBeNull());
  test('localhost only when dev mode is on', () => {
    expect(allowedReturn('http://localhost:3000/a', { ALLOW_LOCAL: '1' })?.origin).toBe('http://localhost:3000');
    expect(allowedReturn('http://evil.com/', { ALLOW_LOCAL: '1' })).toBeNull();
  });
});

describe('sign-in flow', () => {
  test('/start sends the visitor to GitHub with a state and our one callback', async () => {
    const r = await get('/start?return=' + encodeURIComponent('https://grow.flisk.si/auth/done'));
    const g = new URL(r.headers.get('location'));
    expect(g.origin + g.pathname).toBe('https://github.com/login/oauth/authorize');
    expect(g.searchParams.get('redirect_uri')).toBe('https://login.flisk.si/callback');
    expect(g.searchParams.get('scope')).toBeNull();
    expect(r.headers.get('set-cookie')).toContain('HttpOnly');
  });
  test('/start refuses a stranger as return address and when login is not set up', async () => {
    expect((await get('/start?return=https://evil.com/')).status).toBe(400);
    expect((await get('/start?return=https://grow.flisk.si/auth/done', { ...env, GITHUB_CLIENT_ID: '' })).status).toBe(400);
  });
  test('a good sign-in comes back to the site with a token for that site only', async () => {
    const r = await signIn('https://grow.flisk.si/auth/done?next=%2Fme');
    expect(r.status).toBe(302);
    const to = new URL(r.headers.get('location'));
    expect(to.origin + to.pathname).toBe('https://grow.flisk.si/auth/done');
    expect(to.searchParams.get('next')).toBe('/me');
    const token = to.searchParams.get('flisk_token');
    expect(await verifyToken(token, keys.publicKey, 'https://grow.flisk.si')).toEqual({ login: 'odykyi', id: 4242 });
    expect(await verifyToken(token, keys.publicKey, 'https://chat.flisk.si')).toBeNull();
  });
  test('only a Flisk site hears when GitHub made the account', async () => {
    const e = { ...env, CLIENT_ORIGINS: 'https://app.acme.com' };
    const createdAt = async (site) => {
      const s = await get('/start?return=' + encodeURIComponent(`${site}/auth/done`), e);
      const state = new URL(s.headers.get('location')).searchParams.get('state');
      const user = async (url, init) => (new URL(url).hostname === 'api.github.com' ? Response.json({ login: 'ana', id: 7, created_at: '2020-01-02T03:04:05Z' }) : github('ana')(url, init));
      const r = await get(`/callback?code=c&state=${state}`, e, { fetch: user }, s.headers.get('set-cookie').split(';')[0]);
      const token = new URL(r.headers.get('location')).searchParams.get('flisk_token');
      return JSON.parse(atob(token.split('.')[0].replace(/-/g, '+').replace(/_/g, '/'))).created_at;
    };
    expect(await createdAt('https://host.flisk.si')).toBe('2020-01-02T03:04:05Z');
    expect(await createdAt('https://app.acme.com')).toBeUndefined();
  });
  test('post=1 hands the token over in a POST form, never in the URL, and sends no grant', async () => {
    const s = await get('/start?post=1&return=' + encodeURIComponent('https://code.flisk.si/'));
    const state = new URL(s.headers.get('location')).searchParams.get('state');
    const r = await get(`/callback?code=c&state=${state}`, env, { fetch: github('odykyi') }, s.headers.get('set-cookie').split(';')[0]);
    expect(r.status).toBe(200);
    expect(r.headers.get('location')).toBeNull();
    const html = await r.text();
    expect(html).toContain('method="post" action="https://code.flisk.si/"');
    expect(html).not.toContain('flisk_grant');
    expect(html).not.toContain('gho_SECRET');
    const token = /name="flisk_token" value="([^"]+)"/.exec(html)[1];
    expect(await verifyToken(token, keys.publicKey, 'https://code.flisk.si')).toEqual({ login: 'odykyi', id: 4242 });
  });
  test('login only signs in: it asks GitHub for no scope, and connects no other service', async () => {
    const back = encodeURIComponent('https://chat.flisk.si/auth/done');
    expect(new URL((await get(`/start?return=${back}`)).headers.get('location')).searchParams.has('scope')).toBe(false);
    for (const connect of ['thor', 'github-read', 'commerce-storefront', '']) {
      const r = await get(`/start?connect=${connect}&return=${back}`, { ...env, THOR_CONNECT: '1' });
      expect(r.status).toBe(400);
      expect(r.headers.get('set-cookie')).toBeNull();
    }
    const calls = [];
    const post = (path) => handle(new Request(`https://login.flisk.si${path}`, { method: 'POST', body: '{}' }), env, { fetch: github('ana', calls) });
    for (const r of [await post('/thor/read'), await get('/github/user', env, { fetch: github('ana', calls) }), await get('/oauth/thor/callback?code=c'), await get('/oauth/thor-client.json')]) expect(r.status).toBe(404);
    expect(calls).toEqual([]);
  });
  test('without post=1 the sign-in is still a 302 with the token in the query', async () => {
    const r = await signIn('https://code.flisk.si/');
    expect(r.status).toBe(302);
    expect(new URL(r.headers.get('location')).searchParams.has('flisk_token')).toBe(true);
  });
  test('the GitHub token never leaves the Worker', async () => {
    const r = await signIn('https://grow.flisk.si/auth/done');
    expect(r.headers.get('location')).not.toContain('gho_SECRET');
    expect(JSON.stringify([...r.headers])).not.toContain('gho_SECRET');
    expect(r.headers.get('referrer-policy')).toBe('no-referrer');
  });
  test('wrong state, missing cookie or a forged cookie is refused', async () => {
    const s = await get('/start?return=' + encodeURIComponent('https://grow.flisk.si/auth/done'));
    const cookie = s.headers.get('set-cookie').split(';')[0];
    expect((await get('/callback?code=c&state=wrong', env, { fetch: github('x') }, cookie)).status).toBe(400);
    expect((await get('/callback?code=c&state=wrong', env, { fetch: github('x') })).status).toBe(400);
    const forged = cookie.replace(/encodeURIComponent|https%3A%2F%2Fgrow/, 'https%3A%2F%2Fevil');
    expect((await get('/callback?code=c&state=x', env, { fetch: github('x') }, forged)).status).toBe(400);
  });
  test('GitHub refusing the code, or a strange name, gives no token', async () => {
    const s = await get('/start?return=' + encodeURIComponent('https://grow.flisk.si/auth/done'));
    const state = new URL(s.headers.get('location')).searchParams.get('state');
    const cookie = s.headers.get('set-cookie').split(';')[0];
    expect((await get(`/callback?code=c&state=${state}`, env, { fetch: async () => Response.json({ error: 'bad_code' }) }, cookie)).status).toBe(400);
    expect((await signIn('https://grow.flisk.si/auth/done', 'a b<script>')).status).toBe(400);
  });
  test('a missing SIGNING_KEY fails the sign-in cleanly instead of throwing', async () => {
    const s = await get('/start?return=' + encodeURIComponent('https://grow.flisk.si/auth/done'));
    const state = new URL(s.headers.get('location')).searchParams.get('state');
    const cookie = s.headers.get('set-cookie').split(';')[0];
    const r = await get(`/callback?code=c&state=${state}`, { ...env, SIGNING_KEY: '' }, { fetch: github('odykyi') }, cookie);
    expect(r.status).toBe(400);
  });
  test('the public key is published at /key', async () => {
    expect(await (await get('/key')).text()).toBe(keys.publicKey);
  });
  test('/key is cacheable, while every sign-in route stays no-store', async () => {
    const key = await get('/key');
    const cache = key.headers.get('cache-control');
    expect(cache).toContain('public');
    expect(Number(/max-age=(\d+)/.exec(cache)[1])).toBeGreaterThanOrEqual(300);
    expect(await key.text()).toBe(keys.publicKey);
    for (const path of ['/', '/start?return=https://grow.flisk.si/auth/done', '/callback?code=c&state=x', '/start?return=https://evil.com/']) {
      expect((await get(path)).headers.get('cache-control')).toBe('no-store');
    }
  });

  test("/llms.txt returns a cacheable plain-text description of Flisk Login", async () => {
    const response = await get("/llms.txt");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/plain");
    const body = await response.text();
    const links = [...body.matchAll(/^- \[[^\]]+\]\((https:\/\/[^)\s]+)\)/gm)];
    expect(links.map((link) => link[1])).toEqual([
      "https://flisk.sh/",
      ...SITES.filter((s) => s.signIn).map((s) => `${s.url}/`),
    ]);
    expect(body).toMatch(/^# Flisk Login\n\n> \S/);
    const cache = response.headers.get("cache-control");
    expect(cache).toBeTruthy();
  });

  test('the landing and error pages declare a language, viewport and description', async () => {
    for (const r of [await get('/'), await get('/start?return=https://evil.com/')]) {
      const html = await r.text();
      expect(html).toContain('lang="en"');
      expect(html).toContain('name="viewport"');
      const description = /<meta name="description" content="([^"]+)">/.exec(html);
      expect(description).toBeTruthy();
      expect(description[1].length).toBeGreaterThan(50);
      expect(description[1].length).toBeLessThan(160);
      expect(description[1]).toContain('Flisk Login');
    }
  });
  test('the landing and error pages declare an icon, and /favicon.ico is not a 404', async () => {
    for (const r of [await get('/'), await get('/start?return=https://evil.com/')]) {
      expect(await r.text()).toContain('rel="icon"');
    }
    const icon = await get('/favicon.ico');
    expect([200, 204]).toContain(icon.status);
    if (icon.status === 200) expect(icon.headers.get('content-type')).toContain('image/');
  });
});

describe('tokens', () => {
  test('expire after a minute', async () => {
    const t = await signToken(keys.signingKey, { login: 'a', id: 1, aud: 'https://grow.flisk.si' }, 1_000_000);
    expect(await verifyToken(t, keys.publicKey, 'https://grow.flisk.si', 1_000_000 + (TOKEN_SECONDS - 1) * 1000)).toEqual({ login: 'a', id: 1 });
    expect(await verifyToken(t, keys.publicKey, 'https://grow.flisk.si', 1_000_000 + (TOKEN_SECONDS + 1) * 1000)).toBeNull();
  });
  test('a changed name, a swapped key or junk is refused', async () => {
    const t = await signToken(keys.signingKey, { login: 'a', id: 1, aud: 'https://grow.flisk.si' });
    const [p, s] = t.split('.');
    const evil = btoa(JSON.stringify({ login: 'admin', aud: 'https://grow.flisk.si', exp: 9e9 })).replace(/=+$/, '');
    expect(await verifyToken(`${evil}.${s}`, keys.publicKey, 'https://grow.flisk.si')).toBeNull();
    expect(await verifyToken(t, (await makeKeys()).publicKey, 'https://grow.flisk.si')).toBeNull();
    for (const junk of ['', 'a', 'a.b', '...', undefined]) expect(await verifyToken(junk, keys.publicKey, 'https://grow.flisk.si')).toBeNull();
  });

  // signToken fixes the field types, so sign an arbitrary payload the way a forger or buggy issuer would.
  async function signPayload(payload) {
    const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const raw = (s) => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
    const encoded = b64u(new TextEncoder().encode(JSON.stringify(payload)));
    const key = await crypto.subtle.importKey('pkcs8', raw(keys.signingKey), 'Ed25519', false, ['sign']);
    const sig = await crypto.subtle.sign('Ed25519', key, new TextEncoder().encode(encoded));
    return `${encoded}.${b64u(sig)}`;
  }

  test('every field check in verifyToken rejects a signed payload with a bad field', async () => {
    const audience = 'https://grow.flisk.si';
    const valid = { login: 'a', id: 42, aud: audience, iat: 1_000_000, exp: 1_000_000 + TOKEN_SECONDS };
    const NOW = 1_000_000_000;
    const bad = [
      { ...valid, aud: 'https://chat.flisk.si' },
      { ...valid, login: 7 },
      { ...valid, id: 1.5 },
      { ...valid, id: '1' },
      { ...valid, exp: undefined },
      { ...valid, exp: 'soon' },
    ];
    for (const payload of bad) {
      expect(await verifyToken(await signPayload(payload), keys.publicKey, audience, NOW)).toBeNull();
    }
    expect(await verifyToken(await signPayload(valid), keys.publicKey, audience, NOW)).toEqual({ login: 'a', id: 42 });
  });
});