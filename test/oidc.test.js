import { afterAll, beforeAll, beforeEach, describe, expect, spyOn, test } from 'bun:test';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { handle } from '../src/index.js';
import { SITES } from '../src/sites.js';
import { makeKeys } from '../src/token.js';
import { fakeUsers } from './users-object.js';

const ORIGIN = 'https://login.flisk.si';
const LEARN = 'https://learn.flisk.si';
const DONE = `${LEARN}/auth/done`;
const NOW = Date.parse('2027-01-02T12:00:00Z');
const MINUTE = 60_000;
const DAY = 86400_000;
const keys = await makeKeys();
const VERIFIER = 'v'.repeat(43);
const s256 = async (v) => btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(v))))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const CHALLENGE = await s256(VERIFIER);

// No site uses this yet, so the tests turn it on for one.
const learn = SITES.find((s) => s.url === LEARN);
beforeAll(() => { learn.oidc = true; });
afterAll(() => { learn.oidc = false; });

let env, jar, github;
beforeEach(() => {
  env = { PUBLIC_ORIGIN: ORIGIN, GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', STATE_SECRET: 's3', SIGNING_KEY: keys.signingKey, PUBLIC_KEY: keys.publicKey, USERS: fakeUsers() };
  jar = {};
  github = { now: null, names: {} };
});
const rows = (table) => env.USERS.raw.query(`SELECT * FROM ${table}`).all();
const fetch = async (u) => {
  const url = String(u);
  if (url.includes('access_token')) return Response.json({ access_token: 'gho_SECRET' });
  if (url.endsWith('/user')) return Response.json({ ...github.now, created_at: '2020-01-02T03:04:05Z' });
  const id = Number(url.split('/').pop());
  return github.names[id] ? Response.json({ id, login: github.names[id], created_at: '2020-01-02T03:04:05Z' }) : new Response('{}', { status: 404 });
};
async function open(path, { now = NOW, form } = {}) {
  const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
  const res = await handle(new Request(ORIGIN + path, { method: form ? 'POST' : 'GET', headers: { cookie, ...(form && { origin: ORIGIN }) }, body: form && new URLSearchParams(form) }), env, { now, fetch });
  for (const line of res.headers.getSetCookie()) {
    const [, name, value] = /^([^=]+)=([^;]*)/.exec(line);
    if (/Max-Age=0$/.test(line)) delete jar[name]; else jar[name] = value;
  }
  return res;
}
const ask = (over = {}) => `/authorize?${new URLSearchParams({ response_type: 'code', client_id: LEARN, redirect_uri: DONE, scope: 'openid', state: 'st', nonce: 'no', code_challenge: CHALLENGE, code_challenge_method: 'S256', ...over })}`;
const placeOf = (res) => new URL(res.headers.get('location'));
async function signIn(login = 'ann', id = 7, now = NOW, over = { prompt: 'login' }) {
  github.now = { login, id };
  github.names[id] = login;
  const to = placeOf(await open(ask(over), { now }));
  return open(`/callback?code=c&state=${to.searchParams.get('state')}`, { now });
}
const post = (path, form, now = NOW) => handle(new Request(ORIGIN + path, { method: 'POST', body: new URLSearchParams(form) }), env, { now });
const change = (code, over = {}, now = NOW) => post('/token', { grant_type: 'authorization_code', code, code_verifier: VERIFIER, client_id: LEARN, redirect_uri: DONE, ...over }, now);
const codeOf = (res) => placeOf(res).searchParams.get('code');
const isOpen = async (token, now = NOW, client = LEARN) => (await post('/introspect', { token, client_id: client }, now)).json();
const quiet = async (run) => { const log = spyOn(console, 'error').mockImplementation(() => {}); try { return await run(); } finally { log.mockRestore(); } };

describe('a sign-in with a code (connectors ADR 0140)', () => {
  test('GitHub, back with a code, and the code becomes an ID token that a library accepts', async () => {
    const res = await signIn();
    const to = placeOf(res);
    expect(`${to.origin}${to.pathname}`).toBe(DONE);
    expect([to.searchParams.get('state'), to.searchParams.get('iss'), to.searchParams.has('flisk_token')]).toEqual(['st', ORIGIN, false]);
    const got = await (await change(codeOf(res))).json();
    expect(got).toMatchObject({ token_type: 'Bearer', expires_in: 30 * 86400 });
    const jwks = createLocalJWKSet(await (await open('/jwks')).json());
    const { payload, protectedHeader } = await jwtVerify(got.id_token, jwks, { issuer: ORIGIN, audience: LEARN, currentDate: new Date(NOW) });
    expect(protectedHeader.alg).toBe('EdDSA');
    expect(payload).toEqual({ iss: ORIGIN, aud: LEARN, iat: NOW / 1000, exp: NOW / 1000 + 60, nonce: 'no', sub: rows('users')[0].id, sid: expect.stringMatching(/^sid_[0-9a-f]{32}$/), auth_time: NOW / 1000, name: 'ann', kind: 'github', github_id: 7, github_login: 'ann', github_created_at: '2020-01-02T03:04:05Z' });
  });

  test('the addresses are where the standard says', async () => {
    const c = await (await open('/.well-known/openid-configuration')).json();
    expect([c.issuer, c.authorization_endpoint, c.token_endpoint, c.jwks_uri]).toEqual([ORIGIN, `${ORIGIN}/authorize`, `${ORIGIN}/token`, `${ORIGIN}/jwks`]);
  });

  test('a code works once', async () => {
    const code = codeOf(await signIn());
    expect((await change(code)).status).toBe(200);
    expect(await (await change(code)).json()).toMatchObject({ error: 'invalid_grant' });
    expect(rows('site_sessions')).toHaveLength(1);
  });

  test('a code is worth nothing without the verifier, for another page, for another site or after a minute', async () => {
    const ads = SITES.find((s) => s.name === 'Ads');
    ads.oidc = true;
    try {
      for (const [over, now] of [[{ code_verifier: 'w'.repeat(43) }], [{ redirect_uri: `${LEARN}/other` }], [{ client_id: ads.url }], [{}, NOW + MINUTE]]) {
        const code = codeOf(await signIn());
        expect(await (await change(code, over, now)).json()).toMatchObject({ error: 'invalid_grant' });
        expect((await change(code)).status).toBe(400); // and it is used up
      }
    } finally { ads.oidc = false; }
    expect(rows('site_sessions')).toEqual([]);
  });

  test('a return address that is not the site\'s gets a page here, never a redirect', async () => {
    for (const over of [{ redirect_uri: 'https://evil.com/' }, { redirect_uri: 'https://pages.flisk.si/auth/done' }, { redirect_uri: 'https://learn.flisk.si@evil.com/' }, { redirect_uri: `${DONE}#x` }, { redirect_uri: `${DONE}?x=1` }, { redirect_uri: `${LEARN}/privacy` }, { redirect_uri: '' }, { client_id: 'https://evil.com', redirect_uri: 'https://evil.com/' }, { client_id: 'https://chat.flisk.si', redirect_uri: 'https://chat.flisk.si/' }]) {
      const res = await open(ask(over));
      expect([res.status, res.headers.get('location')]).toEqual([400, null]);
    }
    const twice = await open(`${ask()}&redirect_uri=https://evil.com/`);
    expect([twice.status, twice.headers.get('location')]).toEqual([400, null]);
  });

  test('another mistake goes back to the site, as the standard says', async () => {
    for (const [over, error] of [[{ response_type: 'token' }, 'unsupported_response_type'], [{ code_challenge_method: 'plain' }, 'invalid_request'], [{ code_challenge: '' }, 'invalid_request'], [{ scope: 'email' }, 'invalid_scope'], [{ nonce: '' }, 'invalid_request'], [{ prompt: 'none' }, 'invalid_request']]) {
      const to = placeOf(await open(ask(over)));
      expect([to.origin, to.searchParams.get('error'), to.searchParams.get('state'), to.searchParams.has('code')]).toEqual([LEARN, error, 'st', false]);
    }
  });

  test('neither a code, a token nor a GitHub token is in the database', async () => {
    const code = codeOf(await signIn());
    expect(JSON.stringify(rows('codes'))).not.toContain(code);
    const { access_token } = await (await change(code)).json();
    expect(JSON.stringify([rows('site_sessions'), rows('codes')])).not.toContain(access_token);
    expect(JSON.stringify([rows('users'), rows('site_sessions'), rows('codes')])).not.toContain('gho_');
  });

  test('without the users nobody gets a code', async () => {
    const to = placeOf(await open(ask()));
    github.now = { login: 'ann', id: 7 };
    env.USERS = { jurisdiction: () => { throw new Error('the object is down'); } };
    const res = await quiet(() => open(`/callback?code=c&state=${to.searchParams.get('state')}`));
    expect([res.status, res.headers.get('location')]).toEqual([400, null]);
  });
});

describe('one sign-in for every site (connectors ADR 0138)', () => {
  test('with one account here the person goes straight back, and the time of the real sign-in goes along', async () => {
    await signIn();
    const res = await open(ask(), { now: NOW + 3 * DAY });
    expect(placeOf(res).origin).toBe(LEARN);
    const { id_token } = await (await change(codeOf(res), {}, NOW + 3 * DAY)).json();
    expect(JSON.parse(atob(id_token.split('.')[1])).auth_time).toBe(NOW / 1000);
  });

  test('with two accounts the person chooses, and a press gives a code', async () => {
    await signIn();
    await signIn('ben', 8);
    const html = await (await open(ask())).text();
    expect(html).toContain('Choose an account');
    const hash = /<li data-name="ben".*?name="account" value="([^"]+)"/.exec(html)[1];
    const res = await open('/accounts', { form: { state: /name="state" value="([^"]+)"/.exec(html)[1], do: 'use', account: hash } });
    const { id_token } = await (await change(codeOf(res))).json();
    expect(JSON.parse(atob(id_token.split('.')[1])).github_login).toBe('ben');
  });

  test('a suggested other account, "Switch account" and a fresh sign-in never go straight back', async () => {
    await signIn();
    expect((await open(ask({ login_hint: 'ben' }))).status).toBe(200);
    expect((await open(ask({ prompt: 'select_account' }))).status).toBe(200);
    expect(placeOf(await open(ask({ prompt: 'login' }))).origin).toBe('https://github.com');
  });
});

describe('is the session of a site still open? (RFC 7662)', () => {
  const tokenOf = async (...args) => (await (await change(codeOf(await signIn(...args)))).json()).access_token;

  test('yes, with who and since when', async () => {
    const token = await tokenOf();
    expect(await isOpen(token)).toEqual({ active: true, iss: ORIGIN, client_id: LEARN, sub: rows('users')[0].id, sid: rows('site_sessions')[0].sid, auth_time: NOW / 1000, exp: (NOW + 30 * DAY) / 1000 });
  });

  test('no after 30 days, for another site, for a wrong token, for a blocked and for a deleted person', async () => {
    const token = await tokenOf();
    const no = { active: false };
    expect(await isOpen(token, NOW + 30 * DAY)).toEqual(no);
    expect(await isOpen(token, NOW, 'https://chat.flisk.si')).toEqual(no);
    expect(await isOpen('x'.repeat(43))).toEqual(no);
    env.BLOCKED_GITHUB_IDS = '7';
    expect(await isOpen(token)).toEqual(no);
    delete env.BLOCKED_GITHUB_IDS;
    env.USERS.raw.exec("UPDATE users SET state = 'blocked'");
    expect(await isOpen(token)).toEqual(no);
    env.USERS.raw.exec("UPDATE users SET state = 'active'");
    expect((await isOpen(token)).active).toBe(true);
    await env.USERS.object.deletePerson(7);
    expect(await isOpen(token)).toEqual(no);
  });

  test('"Sign out of them in every browser" ends the sites too, for these accounts only', async () => {
    const ben = await tokenOf('ben', 8);
    jar = {};
    const ann = await tokenOf();
    const html = await (await open(ask({ prompt: 'select_account' }))).text();
    await open('/accounts', { form: { state: /name="state" value="([^"]+)"/.exec(html)[1], do: 'forget-everywhere' } });
    expect([(await isOpen(ann)).active, (await isOpen(ben)).active]).toEqual([false, true]);
  });

  test('signing out of a site ends that one; only that site can do it', async () => {
    const [one, two] = [await tokenOf(), await tokenOf()];
    await post('/revoke', { token: one, client_id: 'https://chat.flisk.si' });
    expect((await isOpen(one)).active).toBe(true);
    expect((await post('/revoke', { token: one, client_id: LEARN })).status).toBe(200);
    expect([(await isOpen(one)).active, (await isOpen(two)).active]).toEqual([false, true]);
  });

  test('when the users do not answer it is an error, not "signed out"', async () => {
    const token = await tokenOf();
    env.USERS = { jurisdiction: () => { throw new Error('the object is down'); } };
    expect((await quiet(() => post('/introspect', { token, client_id: LEARN }))).status).toBe(503);
  });

  test('old rows go at the next sign-in, and a copy of the data names the open sites', async () => {
    await tokenOf();
    expect((await env.USERS.object.readPerson(7)).open_sites).toEqual([{ site: LEARN, since: new Date(NOW).toISOString(), until: new Date(NOW + 30 * DAY).toISOString() }]);
    await signIn('ben', 8, NOW + 31 * DAY);
    expect(rows('site_sessions')).toEqual([]);
  });
});
