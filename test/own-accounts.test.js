import { afterAll, beforeAll, beforeEach, describe, expect, spyOn, test } from 'bun:test';
import worker, { handle } from '../src/index.js';
import { cleanName } from '../src/own-accounts.js';
import { SITES } from '../src/sites.js';
import { makeKeys } from '../src/token.js';
import { fakeUsers } from './users-object.js';

const ORIGIN = 'https://login.flisk.si';
const LEARN = 'https://learn.flisk.si';
const DONE = `${LEARN}/auth/done`;
const CHAT = 'https://chat.flisk.si'; // on the old sign-in: GitHub only
const NOW = Date.parse('2027-01-02T12:00:00Z');
const HOUR = 3600_000;
const DAY = 86400_000;
const keys = await makeKeys();
const enc = new TextEncoder();
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const sha = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
const VERIFIER = 'v'.repeat(43);
const CHALLENGE = b64u(await sha(enc.encode(VERIFIER)));

const learn = SITES.find((s) => s.url === LEARN);
const learnWas = learn.anyAccount;
beforeAll(() => { learn.oidc = true; learn.anyAccount = true; });
afterAll(() => { learn.oidc = false; learn.anyAccount = false; });

let env, jar, google;
beforeEach(() => {
  env = { PUBLIC_ORIGIN: ORIGIN, GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', STATE_SECRET: 's3', SIGNING_KEY: keys.signingKey, PUBLIC_KEY: keys.publicKey, USERS: fakeUsers(), ACCOUNT_KINDS: 'google, flisk, agent', GOOGLE_CLIENT_ID: 'gid', GOOGLE_CLIENT_SECRET: 'gsec' };
  jar = {};
  google = {};
});
const rows = (table) => env.USERS.raw.query(`SELECT * FROM ${table}`).all();
const fetch = async (u) => {
  const url = String(u);
  if (url.startsWith('https://oauth2.googleapis.com/token')) return Response.json({ access_token: 'ya_SECRET', id_token: `e30.${b64u(enc.encode(JSON.stringify(google)))}.x` });
  if (url.includes('access_token')) return Response.json({ access_token: 'gho_SECRET' });
  return Response.json({ login: 'ann', id: 7 });
};
async function open(path, { now = NOW, form, json, origin = ORIGIN } = {}) {
  const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
  const res = await handle(new Request(ORIGIN + path, { method: form || json ? 'POST' : 'GET', headers: { cookie, ...(json && { 'content-type': 'application/json' }), ...((form || json) && { origin }) }, body: json ? JSON.stringify(json) : form && new URLSearchParams(form) }), env, { now, fetch });
  for (const line of res.headers.getSetCookie()) {
    const [, name, value] = /^([^=]+)=([^;]*)/.exec(line);
    if (/Max-Age=0$/.test(line)) delete jar[name]; else jar[name] = value;
  }
  return res;
}
const ask = (over = {}) => `/authorize?${new URLSearchParams({ response_type: 'code', client_id: LEARN, redirect_uri: DONE, scope: 'openid', state: 'st', nonce: 'no', code_challenge: CHALLENGE, code_challenge_method: 'S256', ...over })}`;
const stateOf = (html) => /name="state" value="([^"]+)"/.exec(html)?.[1];
const errorOf = async (res) => [res.status, (await res.json()).error];
async function claimsOf(next, now = NOW) {
  const code = new URL(next).searchParams.get('code');
  const res = await handle(new Request(`${ORIGIN}/token`, { method: 'POST', body: new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: VERIFIER, client_id: LEARN, redirect_uri: DONE }) }), env, { now });
  const body = await res.json();
  return { ...body, claims: JSON.parse(atob(body.id_token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))) };
}

// A device with passkeys. `lie` changes what it says.
function device(alg = -7) {
  const at = {};
  const der = (raw) => { const int = (b) => { let i = 0; while (i < 31 && !b[i]) i++; const v = [...b.subarray(i)]; if (v[0] & 128) v.unshift(0); return [2, v.length, ...v]; }; const both = [...int(raw.subarray(0, 32)), ...int(raw.subarray(32))]; return new Uint8Array([48, both.length, ...both]); };
  const kinds = { [-7]: [{ name: 'ECDSA', namedCurve: 'P-256' }, { name: 'ECDSA', hash: 'SHA-256' }], [-8]: [{ name: 'Ed25519' }, { name: 'Ed25519' }], [-257]: [{ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, { name: 'RSASSA-PKCS1-v1_5' }] };
  const client = (type, challenge, lie) => enc.encode(JSON.stringify({ type, challenge, origin: ORIGIN, crossOrigin: false, ...lie.client }));
  const head = async (flags, lie) => [...(await sha(enc.encode(lie.host || 'login.flisk.si'))), lie.flags ?? flags, 0, 0, 0, 0];
  return {
    at,
    async create(options, lie = {}) {
      const pair = await crypto.subtle.generateKey(kinds[alg][0], true, ['sign', 'verify']);
      const id = crypto.getRandomValues(new Uint8Array(20));
      Object.assign(at, { id: b64u(id), pair, userId: options.userId });
      return { id: at.id, clientDataJSON: b64u(client('webauthn.create', options.challenge, lie)), authenticatorData: b64u(new Uint8Array([...(await head(69, lie)), ...new Uint8Array(16), 0, 20, ...id, 1, 2, 3])), publicKey: b64u(await crypto.subtle.exportKey('spki', pair.publicKey)), alg, ...lie.answer };
    },
    async get(options, lie = {}) {
      const c = client('webauthn.get', options.challenge, lie);
      const auth = new Uint8Array(await head(5, lie));
      const sig = new Uint8Array(await crypto.subtle.sign(kinds[alg][1], at.pair.privateKey, new Uint8Array([...auth, ...(await sha(c))])));
      return { id: at.id, clientDataJSON: b64u(c), authenticatorData: b64u(auth), signature: b64u(alg === -7 ? der(sig) : sig), userHandle: b64u(enc.encode(at.userId)), ...lie.answer };
    },
  };
}
const pk = (step, json, more) => open(`/passkey/${step}`, { json, ...more });
async function passkey(what, d, base, { lie, now = NOW } = {}) {
  const first = await pk('start', { ...base, what }, { now });
  if (!first.ok) return first;
  const { options } = await first.json();
  return pk('finish', { ...base, what, answer: await d[what === 'signin' ? 'get' : 'create'](options, lie) }, { now });
}
const accountsOf = async (now = NOW) => { const html = await (await open('/manage', { now })).text(); return { html, hash: /name="account" value="([^"]+)"/.exec(html)?.[1] }; };
// A Flisk account with a passkey and saved codes. The codes are what the page showed.
async function make(name = 'Zoe', d = device(), now = NOW) {
  const state = stateOf(await (await open(ask({ prompt: 'login' }), { now })).text());
  const res = await passkey('make', d, { state, name }, { now });
  expect([res.status, await res.json()]).toEqual([200, { next: '/manage' }]);
  const html = await (await open('/manage', { now })).text();
  const card = html.split('<section').find((c) => c.includes(`<h2>${name}</h2>`));
  const hash = /name="account" value="([^"]+)"/.exec(card)[1];
  const page = await (await open('/manage', { now, form: { account: hash, do: 'codes' } })).text();
  const codes = [...page.matchAll(/<code>([^<]+)<\/code>/g)].map((m) => m[1]);
  await open('/manage', { now, form: { account: hash, do: 'saved' } });
  return { d, hash, codes, state };
}

describe('before it goes on', () => {
  // A site must first copy and delete what it keeps by the Flisk user id, of agents too, and login must ask it to before a deletion.
  // README.md, "Accounts without GitHub". Take this test away in the change that builds that.
  test('no site takes accounts without GitHub yet', async () => {
    const list = SITES.filter((s) => s.url !== LEARN && s.anyAccount).map((s) => s.name);
    expect([list, learnWas]).toEqual([[], false]);
  });

  test('with a kind on, no page runs a script of another host; switched off, nothing changes', async () => {
    const policy = async (path, kinds) => (await worker.fetch(new Request(ORIGIN + path), { ...env, ACCOUNT_KINDS: kinds }, {})).headers.get('content-security-policy');
    for (const path of ['/', '/sites', '/accounts', '/start', '/nothing']) {
      const on = await policy(path, 'flisk');
      expect(/script-src ([^;]*)/.exec(on)[1]).toBe("'self' 'unsafe-inline'");
      expect(/connect-src ([^;]*)/.exec(on)[1]).toBe("'self'");
      expect(await policy(path, '')).toContain("script-src 'self' 'unsafe-inline' https:;");
    }
  });
});

describe('switched off', () => {
  test('without ACCOUNT_KINDS nothing of it exists and GitHub is the only way', async () => {
    env.ACCOUNT_KINDS = '';
    expect(new URL((await open(ask())).headers.get('location')).origin).toBe('https://github.com');
    for (const path of ['/manage', '/ways', '/manage/sign-in', '/callback/google?code=c']) expect((await open(path)).status).toBe(404);
    for (const path of ['/passkey/start', '/passkey/finish']) expect((await open(path, { json: { what: 'signin' } })).status).toBe(404);
    expect((await open('/recover', { form: { code: 'x' } })).status).toBe(404);
  });

  test('a site that did not say so gets GitHub accounts only', async () => {
    learn.anyAccount = false;
    try { expect(new URL((await open(ask())).headers.get('location')).origin).toBe('https://github.com'); } finally { learn.anyAccount = true; }
    await make();
    const html = await (await open(`/start?return=${encodeURIComponent(`${CHAT}/auth/done`)}&prompt=select_account`)).text();
    expect(html).toContain('Chat needs GitHub');
    const res = await open('/accounts', { form: { state: stateOf(html), do: 'use', account: rows('sessions')[0].id_hash } });
    expect([res.status, res.headers.get('location')]).toEqual([400, null]);
  });
});

describe('a Flisk account (connectors ADR 0163)', () => {
  for (const alg of [-7, -8, -257]) {
    test(`made with a name and a passkey (${alg}), and it signs in to a site`, async () => {
      const { d } = await make('Zoe', device(alg));
      jar = {};
      const state = stateOf(await (await open(ask())).text());
      const { next } = await (await passkey('signin', d, { state })).json();
      const { claims } = await claimsOf(next);
      expect(claims).toMatchObject({ sub: rows('users')[0].id, name: 'Zoe', kind: 'flisk', auth_time: NOW / 1000 });
      expect('github_id' in claims).toBe(false);
    });
  }

  test('keeps nothing and opens no site before it has a second way in, and goes after a day', async () => {
    const state = stateOf(await (await open(ask())).text());
    const d = device();
    await passkey('make', d, { state, name: 'Zoe' });
    expect(rows('users')[0].state).toBe('pending');
    expect((await open('/accounts', { form: { state, do: 'use', account: rows('sessions')[0].id_hash } })).status).toBe(400);
    expect(await (await passkey('signin', d, { state })).json()).toEqual({ next: '/manage' });
    await open('/manage', { form: { account: rows('sessions')[0].id_hash, do: 'saved' } }); // without codes this is nothing
    expect(rows('users')[0].state).toBe('pending');
    await env.USERS.object.userAt({ provider: 'github', subject: '7', handle: 'ann' }, NOW + DAY);
    for (const table of ['passkeys', 'sessions']) expect(rows(table)).toEqual([]);
    expect(rows('users')).toHaveLength(1);
  });

  test('a passkey on a second device is a second way in', async () => {
    const state = stateOf(await (await open(ask())).text());
    await passkey('make', device(), { state, name: 'Zoe' });
    const second = device();
    expect(await (await passkey('add', second, { account: (await accountsOf()).hash })).json()).toEqual({ next: '/manage?done=passkey' });
    expect(rows('users')[0].state).toBe('active');
    jar = {};
    const { next } = await (await passkey('signin', second, { state: stateOf(await (await open(ask())).text()) })).json();
    expect((await claimsOf(next)).claims.name).toBe('Zoe');
  });

  test('a recovery code signs in once, however it is typed; new codes end the old ones', async () => {
    const { codes, hash } = await make();
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    expect(JSON.stringify(rows('recovery_codes'))).not.toContain(codes[0].replace(/-/g, ''));
    const keep = jar;
    const recover = async (code) => { jar = {}; const state = stateOf(await (await open(ask())).text()); return open('/recover', { form: { state, code } }); };
    const res = await recover(` ${codes[0].toLowerCase().replace(/-/g, ' ').replace(/0/g, 'o').replace(/1/g, 'l')} `);
    expect(res.headers.get('location')).toStartWith(`${DONE}?code=`);
    expect((await recover(codes[0])).status).toBe(400);
    jar = keep;
    await open('/manage', { form: { account: hash, do: 'codes' } }); // a sign-in with a code in another browser did not end this one
    expect((await recover(codes[1])).status).toBe(400);
  });

  test('a name cannot look like an address, and nothing in it is hidden', () => {
    for (const bad of ['', ' ', 'ann@flisk.sh', 'a'.repeat(41), 'ann\u202ekisf', 'ann\u200b', '<b>', '-ann', 'a\nb', null]) expect(cleanName(bad)).toBeNull();
    for (const good of ['Zoe', 'Олена', 'José M.', "O'Neil", '李雷', 'a_b-c 2']) expect(cleanName(` ${good} `)).toBe(good.normalize('NFC'));
  });
});

describe('what a device says is checked', () => {
  const lies = {
    'another origin': { client: { origin: 'https://pages.flisk.si' } },
    'a page inside another page': { client: { crossOrigin: true } },
    'another host': { host: 'flisk.si' },
    'another challenge': { client: { challenge: 'x'.repeat(43) } },
    'the other kind of answer': { client: { type: 'webauthn.other' } },
    'nobody showed who they are': { flags: 65 },
    junk: { answer: { authenticatorData: 'AAAA' } },
  };
  for (const [what, lie] of Object.entries(lies)) {
    test(`${what}: no sign-in and no account`, async () => {
      const { d } = await make();
      jar = {};
      const state = stateOf(await (await open(ask())).text());
      expect((await passkey('signin', d, { state }, { lie: { ...lie, ...(lie.flags && { flags: 1 }) } })).status).toBe(400);
      expect((await passkey('make', device(), { state, name: 'Eve' }, { lie })).status).toBe(400);
      expect(rows('users')).toHaveLength(1);
      expect(rows('sessions')).toHaveLength(1);
    });
  }

  test('a wrong signature, the key of another account, and an unknown key', async () => {
    const zoe = await make();
    jar = {};
    const eve = await make('Eve');
    jar = {};
    const state = stateOf(await (await open(ask())).text());
    for (const answer of [{ signature: b64u(new Uint8Array(70)) }, { signature: '' }, { id: zoe.d.at.id }, { id: 'nope' }, { userHandle: b64u(enc.encode(zoe.d.at.userId)) }]) expect((await passkey('signin', eve.d, { state }, { lie: { answer } })).status).toBe(400);
  });

  test('a passkey needs an id that matches, and a key that is one', async () => {
    const state = stateOf(await (await open(ask())).text());
    for (const answer of [{ id: 'A'.repeat(27) }, { publicKey: 'AAAA' }, { alg: -8 }, { alg: 0 }, { alg: 'constructor' }]) expect((await passkey('make', device(), { state, name: 'Eve' }, { lie: { answer } })).status).toBe(400);
    expect(rows('users')).toEqual([]);
  });

  test('an answer works once, for five minutes, in the browser that asked and for what it was asked for', async () => {
    const { d } = await make();
    jar = {};
    const state = stateOf(await (await open(ask())).text());
    const { options } = await (await pk('start', { what: 'signin', state })).json();
    const answer = await d.get(options);
    const mine = jar;
    jar = {};
    const other = stateOf(await (await open(ask())).text());
    expect((await pk('finish', { what: 'signin', state: other, answer })).status).toBe(400);
    jar = mine;
    expect((await pk('finish', { what: 'make', state, answer })).status).toBe(400);
    expect((await pk('finish', { what: 'signin', state, answer }, { now: NOW + 5 * 60_000 })).status).toBe(400);
    expect((await pk('finish', { what: 'signin', state, answer })).status).toBe(200);
    jar = mine;
    expect((await pk('finish', { what: 'signin', state, answer })).status).toBe(400);
  });

  test('only our own page can ask', async () => {
    const state = stateOf(await (await open(ask())).text());
    for (const origin of ['https://pages.flisk.si', 'null']) expect((await pk('start', { what: 'signin', state }, { origin })).status).toBe(400);
    expect((await open('/passkey/start', { form: { what: 'signin', state } })).status).toBe(400);
    for (const path of ['/recover', '/manage']) expect((await open(path, { form: { state }, origin: 'https://pages.flisk.si' })).status).toBe(400);
  });

  test('many tries from one address are refused', async () => {
    const asked = [];
    env.TRIES = { limit: async ({ key }) => { asked.push(key); return { success: false }; } };
    const state = stateOf(await (await open(ask())).text());
    expect(await errorOf(await pk('start', { what: 'signin', state }))).toEqual([429, 'Too many tries. Wait a minute.']);
    expect((await open('/recover', { form: { state, code: 'x' } })).status).toBe(400);
    expect(asked).toHaveLength(2);
  });
});

describe('login.flisk.si/manage', () => {
  test('a change needs a sign-in from the last hour', async () => {
    const { hash } = await make();
    const late = NOW + HOUR;
    const { html } = await accountsOf(late);
    expect(html).toContain('Sign in again');
    expect(html).not.toContain('data-passkey="add"');
    expect(await errorOf(await pk('start', { what: 'add', account: hash }, { now: late }))).toEqual([400, 'Sign in to this account again first.']);
    for (const what of ['codes', 'delete', 'copy']) expect((await open('/manage', { now: late, form: { account: hash, do: what } })).headers.get('location')).toBe('/manage');
    await open('/manage', { now: late, form: { account: hash, do: 'add-agent', name: 'Bot' } });
    expect([rows('users').length, rows('agents').length, rows('recovery_codes').length]).toEqual([1, 0, 10]);
  });

  test('the last passkey stays', async () => {
    const { hash, d } = await make();
    const remove = (id) => open('/manage', { form: { account: hash, do: 'remove-passkey', passkey: id } });
    expect((await remove(d.at.id)).status).toBe(400);
    const second = device();
    await passkey('add', second, { account: hash });
    expect((await remove(d.at.id)).status).toBe(302);
    expect((await remove(second.at.id)).status).toBe(400);
    expect(rows('passkeys').map((p) => p.id)).toEqual([second.at.id]);
  });

  test('who removes a passkey is signed out everywhere else', async () => {
    const { hash, d } = await make();
    const second = device();
    await passkey('add', second, { account: hash });
    await claimsOf((await open(ask())).headers.get('location'));
    env.USERS.raw.exec(`INSERT INTO sessions (id_hash, user_id, signed_in, expires) SELECT 'lost', user_id, signed_in, expires FROM sessions`);
    expect(rows('site_sessions')).toHaveLength(1);
    await open('/manage', { form: { account: hash, do: 'remove-passkey', passkey: d.at.id } });
    expect([rows('sessions').map((s) => s.id_hash), rows('site_sessions')]).toEqual([[hash], []]);
  });

  test('another browser can change nothing, even with the hash', async () => {
    const zoe = await make();
    jar = {};
    await make('Eve');
    await open('/manage', { form: { account: zoe.hash, do: 'delete' } });
    expect((await pk('start', { what: 'add', account: zoe.hash })).status).toBe(400);
    expect(rows('users')).toHaveLength(2);
  });

  test('a copy and a deletion, with everything that belongs to the account', async () => {
    const { hash } = await make();
    await open('/manage', { form: { account: hash, do: 'add-agent', name: 'Bot' } });
    const copy = await (await open('/manage', { form: { account: hash, do: 'copy' } })).json();
    expect(copy).toMatchObject({ user: { name: 'Zoe', state: 'active' }, recovery_codes_left: 10, agents: [{ name: 'Bot' }] });
    expect(JSON.stringify(copy)).not.toMatch(/hash|public_key/);
    await open('/manage', { form: { account: hash, do: 'delete' } });
    for (const table of ['users', 'passkeys', 'recovery_codes', 'sessions', 'agents', 'challenges', 'site_sessions']) expect(rows(table)).toEqual([]);
  });

  test('only our own script may run there, and nobody may frame it', async () => {
    await make();
    for (const path of ['/manage', '/manage/sign-in', '/ways']) {
      const res = await open(path);
      const csp = res.headers.get('content-security-policy');
      const nonce = /script-src 'nonce-([^']+)'/.exec(csp)[1];
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect((await res.text()).split('<script').slice(1).map((part) => part.split('>')[0])).toEqual([` nonce="${nonce}"`]);
    }
  });
});

describe('an agent account', () => {
  const agentOf = (html) => /<li data-name="bot">.*?name="account" value="([^"]+)"/.exec(html)?.[1];
  const openAgent = async () => { const html = await (await open(ask())).text(); return open('/accounts', { form: { state: stateOf(html), do: 'use', account: agentOf(html) } }); };

  test('its owner opens it from the list, and login writes that down', async () => {
    const { hash } = await make();
    await open('/manage', { form: { account: hash, do: 'add-agent', name: 'Bot' } });
    const { claims } = await claimsOf((await openAgent()).headers.get('location'));
    expect(claims).toMatchObject({ sub: rows('agents')[0].user_id, name: 'Bot', kind: 'agent', auth_time: NOW / 1000 });
    expect(rows('agent_opens')).toEqual([{ user_id: rows('agents')[0].user_id, site: LEARN, at: NOW }]);
    expect((await accountsOf()).html).toContain('Bot on Learn, 2027-01-02 12:00 UTC');
  });

  test('an owner with GitHub: the site gets the agent, and nothing of the owner', async () => {
    const to = new URL(/href="(https:\/\/github\.com\/login\/oauth[^"]+)"/.exec(await (await open(ask())).text())[1].replaceAll('&amp;', '&'));
    await open(`/callback?code=c&state=${to.searchParams.get('state')}`);
    await open('/manage', { form: { account: rows('sessions')[0].id_hash, do: 'add-agent', name: 'Bot' } });
    const { claims, access_token } = await claimsOf((await openAgent()).headers.get('location'));
    expect(claims).toMatchObject({ name: 'Bot', kind: 'agent' });
    expect(JSON.stringify(claims)).not.toContain('ann');
    const isOpen = async () => (await (await handle(new Request(`${ORIGIN}/introspect`, { method: 'POST', body: new URLSearchParams({ token: access_token, client_id: LEARN }) }), env, { now: NOW })).json()).active;
    expect(await isOpen()).toBe(true);
    env.BLOCKED_GITHUB_IDS = '7';
    expect(await isOpen()).toBe(false);
    expect((await openAgent()).status).toBe(400);
    delete env.BLOCKED_GITHUB_IDS;
    env.USERS.raw.exec("UPDATE users SET state = 'blocked' WHERE name = 'ann'");
    expect(await isOpen()).toBe(false);
    env.USERS.raw.exec("UPDATE users SET state = 'active'");
    await env.USERS.object.deletePerson(7);
    expect([rows('users'), rows('agents'), rows('agent_opens'), rows('site_sessions')]).toEqual([[], [], [], []]);
  });

  test('a block is not undone by a new agent, and a blocked GitHub number makes none', async () => {
    const { hash } = await make();
    await open('/manage', { form: { account: hash, do: 'add-agent', name: 'Bot' } });
    env.USERS.raw.exec("UPDATE users SET state = 'blocked' WHERE name = 'Bot'");
    const res = await open('/manage', { form: { account: hash, do: 'remove-agent', agent: rows('agents')[0].user_id } });
    expect([res.status, rows('agents').length]).toEqual([400, 1]);
    expect((await open('/manage', { form: { account: hash, do: 'delete' } })).status).toBe(400);
    expect(rows('agents')).toHaveLength(1);
    expect(await (await open(ask({ prompt: 'select_account' }))).text()).toContain('. Blocked');

    jar = {};
    const to = new URL(/href="(https:\/\/github\.com\/login\/oauth[^"]+)"/.exec(await (await open(ask())).text())[1].replaceAll('&amp;', '&'));
    await open(`/callback?code=c&state=${to.searchParams.get('state')}`);
    env.BLOCKED_GITHUB_IDS = '7';
    await open('/manage', { form: { account: rows('sessions').at(-1).id_hash, do: 'add-agent', name: 'Two' } });
    expect(rows('agents')).toHaveLength(1);
    expect((await open('/manage')).headers.get('location')).toBe('/manage/sign-in');
  });

  test('a copy has every time an agent was opened, and the sites where it is open', async () => {
    const { hash } = await make();
    await open('/manage', { form: { account: hash, do: 'add-agent', name: 'Bot' } });
    for (let i = 0; i < 12; i++) await openAgent();
    await claimsOf((await openAgent()).headers.get('location'));
    const copy = await (await open('/manage', { form: { account: hash, do: 'copy' } })).json();
    expect(copy.agents_opened).toHaveLength(13);
    expect(copy.open_sites).toMatchObject([{ site: LEARN, agent: 'Bot' }]);
  });

  test('"everywhere" ends the agents too, also more than 100 of them', async () => {
    const zoe = await make();
    await open('/manage', { form: { account: zoe.hash, do: 'add-agent', name: 'Bot' } });
    await claimsOf((await openAgent()).headers.get('location'));
    const owner = rows('agents')[0].owner_id;
    for (let i = 0; i < 110; i++) env.USERS.raw.exec(`INSERT INTO users (id, name, state, created, last_day) VALUES ('x${i}', 'x', 'active', 0, ''); INSERT INTO agents (user_id, owner_id, created) VALUES ('x${i}', '${owner}', 0)`);
    const html = await (await open(ask({ prompt: 'select_account' }))).text();
    await open('/accounts', { form: { state: stateOf(html), do: 'forget-everywhere' } });
    expect([rows('sessions'), rows('site_sessions')]).toEqual([[], []]);
  });

  test('a full list: our own page says so, and no recovery code is used up', async () => {
    const zoe = await make();
    jar = {};
    const eve = await make('Eve');
    for (let i = 0; i < 10; i++) await open('/manage', { form: { account: eve.hash, do: 'add-agent', name: `Bot ${i}` } });
    await make('Max');
    for (let i = 0; i < 8; i++) await open('/manage', { form: { account: rows('sessions').at(-1).id_hash, do: 'add-agent', name: `Max ${i}` } });
    const state = stateOf(await (await open('/manage/sign-in')).text());
    const res = await open('/recover', { form: { state, code: zoe.codes[0] } });
    expect(res.status).toBe(400);
    expect(await res.text()).toContain('the most accounts we allow');
    expect(rows('recovery_codes')).toHaveLength(30);
    const gh = new URL(/href="(https:\/\/github\.com\/login\/oauth[^"]+)"/.exec(await (await open('/manage/sign-in')).text())[1].replaceAll('&amp;', '&'));
    expect((await open(`/callback?code=c&state=${gh.searchParams.get('state')}`)).status).toBe(400);
  });

  test('ten for one owner; it counts in the list, goes with its owner, and nobody else can delete it', async () => {
    const zoe = await make();
    for (let i = 0; i < 11; i++) await open('/manage', { form: { account: zoe.hash, do: 'add-agent', name: `Bot ${i}` } });
    expect(rows('agents')).toHaveLength(10);
    const mine = jar;
    jar = {};
    const eve = await make('Eve');
    await open('/manage', { form: { account: eve.hash, do: 'remove-agent', agent: rows('agents')[0].user_id } });
    expect(rows('agents')).toHaveLength(10);
    jar = mine;
    const html = await (await open(ask())).text();
    await open('/accounts', { form: { state: stateOf(html), do: 'forget', account: zoe.hash } });
    expect(jar['__Host-flisk_accounts']).toBeUndefined();
  });
});

describe('Google', () => {
  const start = async () => { const url = new URL(/href="(https:\/\/accounts\.google[^"]+)"/.exec(await (await open(ask({ prompt: 'login' }))).text())[1].replaceAll('&amp;', '&')); return url.searchParams; };
  const good = (q, more = {}) => ({ iss: 'https://accounts.google.com', aud: 'gid', sub: '1234567890', nonce: q.get('nonce'), exp: NOW / 1000 + 60, name: 'Ann <b>@x', email: 'ann@example.com', ...more });
  const back = (q) => open(`/callback/google?code=c&state=${q.get('state')}`);

  test('a user with Google\'s id, no email, no token', async () => {
    const q = await start();
    expect(q.get('scope')).toBe('openid profile');
    google = good(q);
    const { claims } = await claimsOf((await back(q)).headers.get('location'));
    expect(claims).toMatchObject({ kind: 'google', name: 'Ann bx' });
    expect(rows('identities')).toMatchObject([{ provider: 'google', subject: '1234567890', handle: null }]);
    expect(JSON.stringify(['users', 'identities', 'sessions', 'site_sessions', 'codes'].map(rows))).not.toMatch(/example|SECRET/);
    google = good(await start());
    await back(await start().then((n) => { google = good(n); return n; }));
    expect(rows('users')).toHaveLength(1);
  });

  test('an answer for somebody else\'s sign-in, another app or an old one is refused', async () => {
    const log = spyOn(console, 'error').mockImplementation(() => {});
    try {
      for (const more of [{ nonce: 'x' }, { aud: 'other' }, { iss: 'https://evil.com' }, { exp: NOW / 1000 }, { sub: '' }]) {
        const q = await start();
        google = good(q, more);
        expect((await back(q)).status).toBe(400);
      }
    } finally { log.mockRestore(); }
    expect((await open('/callback/google?code=c&state=other')).status).toBe(400);
    expect(rows('users')).toEqual([]);
  });
});
