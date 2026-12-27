import { beforeEach, describe, expect, spyOn, test } from 'bun:test';
import worker, { handle } from '../src/index.js';
import { makeKeys } from '../src/token.js';
import { fakeUsers } from './users-object.js';

const ORIGIN = 'https://login.flisk.si';
const CHAT = 'https://chat.flisk.si'; // list: true
const INFERENCE = 'https://inference.flisk.si'; // list: false
const NOW = Date.parse('2026-12-27T12:00:00Z');
const DAY = 86400_000;
const keys = await makeKeys();
let env, jar, github;
beforeEach(() => {
  env = { PUBLIC_ORIGIN: ORIGIN, GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', STATE_SECRET: 's3', SIGNING_KEY: keys.signingKey, PUBLIC_KEY: keys.publicKey, USERS: fakeUsers() };
  jar = {};
  github = { now: null, names: {}, asked: [] };
});
const rows = (table) => env.USERS.raw.query(`SELECT * FROM ${table}`).all();
const fetch = async (u, init) => {
  const url = String(u);
  if (url.includes('access_token')) return Response.json({ access_token: 'gho_SECRET' });
  if (url.endsWith('/user')) return Response.json({ ...github.now, created_at: '2020-01-02T03:04:05Z' });
  github.asked.push([url, init.headers.authorization]);
  const id = Number(url.split('/').pop());
  return github.names[id] ? Response.json({ id, login: github.names[id], created_at: '2020-01-02T03:04:05Z' }) : new Response('{}', { status: 404 });
};
// A browser: it keeps the cookies.
async function open(path, { now = NOW, form, origin = ORIGIN, method } = {}) {
  const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
  const res = await handle(new Request(ORIGIN + path, { method: method || (form ? 'POST' : 'GET'), headers: { cookie, ...(form && origin && { origin }) }, body: form && new URLSearchParams(form) }), env, { now, fetch });
  for (const line of res.headers.getSetCookie()) {
    const [, name, value] = /^([^=]+)=([^;]*)/.exec(line);
    if (/Max-Age=0$/.test(line)) delete jar[name]; else jar[name] = value;
  }
  return res;
}
const start = (site = CHAT, more = '&prompt=select_account', now = NOW) => open(`/start?return=${encodeURIComponent(`${site}/auth/done?s=1`)}${more}`, { now });
const stateOf = async (res) => new URL(res.headers.get('location')).searchParams.get('state');
async function signIn(login, id, now = NOW, site = INFERENCE) {
  github.now = { login, id };
  github.names[id] = login;
  return open(`/callback?code=c&state=${await stateOf(await start(site, '', now))}`, { now });
}
const claims = (res) => JSON.parse(atob(new URL(res.headers.get('location')).searchParams.get('flisk_token').split('.')[0].replace(/-/g, '+').replace(/_/g, '/')));
/** What the list page offers. */
async function read(res) {
  const html = await res.text();
  return {
    html,
    state: /name="state" value="([^"]+)"/.exec(html)?.[1],
    names: [...html.matchAll(/<li data-name="([^"]+)"/g)].map((m) => m[1]),
    hash: Object.fromEntries([...html.matchAll(/<li data-name="([^"]+)".*?name="account" value="([^"]+)"/g)].map((m) => [m[1], m[2]])),
    add: /class="add" href="([^"]+)">([^<]+)</.exec(html)?.slice(1),
  };
}
const press = (page, action, name, more = {}) => open('/accounts', { ...more, form: { state: page.state, do: action, ...(name && { account: page.hash[name] }) } });

describe('the list of accounts (connectors ADR 0139 and 0163)', () => {
  test('two sign-ins, then one press is the other account on the same page of the site', async () => {
    await signIn('ann', 7);
    await signIn('ben', 8, NOW + 1000);
    const page = await read(await start());
    expect(page.names).toEqual(['ann', 'ben']);
    expect(page.html).toContain('to go on to Chat');
    const res = await press(page, 'use', 'ann', { now: NOW + 5 * DAY });
    expect(res.headers.get('location')).toStartWith(`${CHAT}/auth/done?s=1&flisk_token=`);
    expect(claims(res)).toMatchObject({ login: 'ann', id: 7, aud: CHAT, created_at: '2020-01-02T03:04:05Z', iat: (NOW + 5 * DAY) / 1000 });
    expect(github.asked).toEqual([['https://api.github.com/user/7', `Basic ${btoa('cid:sec')}`]]);
  });

  test('a pick keeps the time of the real sign-in', async () => {
    expect(claims(await signIn('ann', 7)).auth_time).toBe(NOW / 1000);
    const page = await read(await start(CHAT, '&prompt=select_account', NOW + 3 * DAY));
    expect(claims(await press(page, 'use', 'ann', { now: NOW + 3 * DAY })).auth_time).toBe(NOW / 1000);
    expect(rows('sessions')[0]).toMatchObject({ signed_in: NOW, expires: NOW + 30 * DAY });
  });

  test('a site that needs a recent sign-in gets GitHub and never the list', async () => {
    await signIn('ann', 7);
    const to = new URL((await start(CHAT, '&prompt=login&login_hint=ann')).headers.get('location'));
    expect([to.origin, to.searchParams.get('prompt'), to.searchParams.get('login')]).toEqual(['https://github.com', 'select_account', 'ann']);
  });

  test('without accounts, or for a site that does not show the list yet, GitHub shows its picker', async () => {
    expect((await start()).headers.get('location')).toStartWith('https://github.com/');
    await signIn('ann', 7);
    expect((await start(INFERENCE)).headers.get('location')).toStartWith('https://github.com/');
    expect((await start(CHAT, '')).headers.get('location')).toStartWith('https://github.com/');
  });

  test('"Use another account" is GitHub\'s picker, and its answer comes back to the same page', async () => {
    await signIn('ann', 7);
    const page = await read(await start());
    const to = new URL(page.add[0].replaceAll('&amp;', '&'));
    expect([to.origin, to.searchParams.get('prompt'), page.add[1]]).toEqual(['https://github.com', 'select_account', 'Use another account']);
    github.now = { login: 'ben', id: 8 };
    expect(claims(await open(`/callback?code=c&state=${to.searchParams.get('state')}`))).toMatchObject({ login: 'ben', aud: CHAT });
    expect((await read(await start())).names).toEqual(['ann', 'ben']);
  });

  test('a suggested account comes first, and nobody is switched without a press', async () => {
    await signIn('ann', 7);
    await signIn('ben', 8);
    const page = await start(CHAT, '&prompt=select_account&login_hint=Ben');
    expect(page.status).toBe(200);
    expect((await read(page)).names).toEqual(['ben', 'ann']);
    expect((await read(await start(CHAT, '&prompt=select_account&login_hint=cid'))).add[1]).toBe('Sign in as cid');
  });

  test('the same account again keeps its place and has one row', async () => {
    for (const [name, id] of [['ann', 7], ['ben', 8], ['ann', 7]]) await signIn(name, id);
    expect((await read(await start())).names).toEqual(['ann', 'ben']);
    expect(rows('sessions')).toHaveLength(2);
  });

  test('the token has the name that GitHub gives the number now, not the one from the last sign-in', async () => {
    await signIn('ann', 7);
    github.names[7] = 'ann-new';
    expect(claims(await press(await read(await start()), 'use', 'ann')).login).toBe('ann-new');
  });

  test('when GitHub does not say who has the number, the person goes to GitHub', async () => {
    await signIn('ann', 7);
    delete github.names[7];
    const to = new URL((await press(await read(await start()), 'use', 'ann')).headers.get('location'));
    expect([to.origin, to.searchParams.get('login'), to.searchParams.has('flisk_token')]).toEqual(['https://github.com', 'ann', false]);
  });
});

describe('20 accounts at most', () => {
  const fill = async (n, from = 0) => { for (let i = from; i < n; i++) await signIn(`a${i}`, 100 + i); };

  test('at 20 the page says so and how to ask for more; the 21st signs in to the site and is not in the list', async () => {
    await fill(20);
    const page = await read(await start());
    expect(page.names).toHaveLength(20);
    expect(page.add[1]).toBe('Use another account');
    expect(page.html).toContain('You have 20 accounts in this browser, the most we allow. Another one can open Chat, but it is not kept in this list. Need more? <a href="https://flisk.si/contact/">');
    expect(page.html).toContain('type="search"');
    expect(claims(await signIn('late', 999)).login).toBe('late');
    expect((await read(await start())).names).not.toContain('late');
    await signIn('a3', 103); // one that is in the list can still sign in again
    expect(rows('sessions')).toHaveLength(20);
  });

  test('a higher number for one user counts for the browser, and 50 is the end', async () => {
    await fill(20);
    env.USERS.raw.exec("INSERT INTO account_limits (user_id, accounts) SELECT user_id, 900 FROM identities WHERE subject = '105'");
    await fill(51, 20);
    const page = await read(await start());
    expect(page.names).toHaveLength(50);
    expect(page.html).toContain('You have 50 accounts in this browser, the most we allow. Another one can open Chat, but it is not kept in this list.</p>');
    expect(jar['__Host-flisk_accounts'].length).toBeLessThan(3000);
  }, 20000);
});

describe('signing out of the list', () => {
  test('one account, then the rest', async () => {
    for (const [name, id] of [['ann', 7], ['ben', 8], ['cid', 9]]) await signIn(name, id);
    const after = await read(await press(await read(await start()), 'forget', 'ben'));
    expect(after.names).toEqual(['ann', 'cid']);
    expect(claims(await press(after, 'use', 'cid')).login).toBe('cid');
    const empty = await read(await press(await read(await start()), 'forget-all'));
    expect(empty.names).toEqual([]);
    expect(empty.add[1]).toBe('Sign in with GitHub');
    expect(jar['__Host-flisk_accounts']).toBeUndefined();
    expect(rows('sessions')).toEqual([]);
    expect(rows('users')).toHaveLength(3);
  });

  test('works also when the page was open for a long time', async () => {
    await signIn('ann', 7);
    const page = await read(await start());
    delete jar['__Host-login_state'];
    expect(await (await press(page, 'forget', 'ann')).text()).toContain('Signed out here');
    expect(rows('sessions')).toEqual([]);
  });
});

test('a lost computer: signing out in every browser empties its list too, for these accounts only', async () => {
  await signIn('ann', 7);
  await signIn('ben', 8);
  const lost = jar;
  jar = {};
  await signIn('ann', 7);
  expect((await read(await press(await read(await start()), 'forget-everywhere'))).names).toEqual([]);
  jar = lost;
  expect((await read(await start())).names).toEqual(['ben']);
});

describe('who can use the list', () => {
  test('a cookie that another flisk.si page can plant starts no sign-in, so nobody adds their account to my list', async () => {
    const theirs = await start(CHAT, '');
    jar = { login_state: jar['__Host-login_state'] };
    github.now = { login: 'eve', id: 66 };
    expect((await open(`/callback?code=c&state=${await stateOf(theirs)}`)).status).toBe(400);
    expect(rows('sessions')).toEqual([]);
  });

  test('no answer to a press counts a visit: that would send on the address of the list', async () => {
    await signIn('ann', 7);
    const page = await read(await start(CHAT, '&prompt=select_account&post=1'));
    expect(await (await press(page, 'use', 'ann')).text()).not.toContain('a.js');
    for (const [action, more] of [['use', {}], ['x', {}], ['use', { origin: 'null' }]]) expect(await (await press(page, action, 'ann', more)).text()).not.toContain('a.js');
  });

  test('only a press on our own page: another origin, no origin or a GET changes nothing', async () => {
    await signIn('ann', 7);
    const page = await read(await start());
    for (const origin of ['https://pages.flisk.si', 'null', '']) for (const action of ['use', 'forget-all']) expect((await press(page, action, 'ann', { origin })).status).toBe(400);
    expect((await open('/accounts')).status).toBe(405);
    expect(rows('sessions')).toHaveLength(1);
  });

  test('another browser cannot use or end an account by its hash', async () => {
    await signIn('ann', 7);
    const ann = await read(await start());
    jar = {};
    await signIn('eve', 66);
    const eve = await read(await start());
    eve.hash.ann = ann.hash.ann;
    expect((await press(eve, 'use', 'ann')).status).toBe(400);
    await press(eve, 'forget', 'ann');
    expect(rows('sessions')).toHaveLength(2);
  });

  test('a pick needs the sign-in that this page belongs to', async () => {
    await signIn('ann', 7);
    const old = await read(await start());
    await start();
    expect((await press(old, 'use', 'ann')).status).toBe(400);
    delete jar['__Host-login_state'];
    expect((await press(old, 'use', 'ann')).status).toBe(400);
    await start(INFERENCE, '');
    const state = jar['__Host-login_state'].split('.')[0]; // a real sign-in of a site that does not show the list
    expect((await press({ ...old, state }, 'use', 'ann')).status).toBe(400);
  });

  test('an account ends after 30 days, and its row goes', async () => {
    await signIn('ann', 7);
    expect((await start(CHAT, '&prompt=select_account', NOW + 30 * DAY)).headers.get('location')).toStartWith('https://github.com/');
    await signIn('ben', 8, NOW + 30 * DAY);
    expect(rows('sessions')).toHaveLength(1);
  });

  test('a blocked account cannot be picked', async () => {
    await signIn('ann', 7);
    env.BLOCKED_GITHUB_IDS = '7';
    expect((await press(await read(await start()), 'use', 'ann')).status).toBe(400);
    delete env.BLOCKED_GITHUB_IDS;
    env.USERS.raw.exec("UPDATE users SET state = 'blocked'");
    expect((await press(await read(await start()), 'use', 'ann')).status).toBe(400);
  });

  test('a deleted person is gone from every list', async () => {
    await signIn('ann', 7);
    env.USERS.object.deletePerson(7);
    await Promise.resolve();
    expect(rows('sessions')).toEqual([]);
    expect((await start()).status).toBe(302);
  });

  test('the database has no secret of a cookie, and the cookie stays on login', async () => {
    const line = (await signIn('ann', 7)).headers.getSetCookie().find((c) => c.startsWith('__Host-flisk_accounts='));
    expect(line).toMatch(/^__Host-flisk_accounts=[\w-]{43}; Path=\/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000$/);
    expect(JSON.stringify(rows('sessions'))).not.toContain(jar['__Host-flisk_accounts']);
  });

  test('a cookie with junk is no account and no error', async () => {
    jar['__Host-flisk_accounts'] = `${'x'.repeat(43)}.a.b..${'y'.repeat(5000)}`;
    expect((await start()).headers.get('location')).toStartWith('https://github.com/');
  });

  test('when the database does not answer, GitHub shows its picker and a press says so', async () => {
    await signIn('ann', 7);
    const page = await read(await start());
    env.USERS = { jurisdiction: () => { throw new Error('the object is down'); } };
    const log = spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect((await press(page, 'use', 'ann')).status).toBe(400);
      expect((await start()).headers.get('location')).toStartWith('https://github.com/');
    } finally { log.mockRestore(); }
  });

  test('nobody may frame the page, its address goes to nobody, and it counts no visit', async () => {
    await signIn('ann', 7, Date.now());
    const cookie = Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ');
    const res = await worker.fetch(new Request(`${ORIGIN}/start?prompt=select_account&return=${encodeURIComponent(`${CHAT}/`)}`, { headers: { cookie } }), env);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('referrer-policy')).toBe('same-origin');
    expect(await res.text()).not.toContain('a.js');
  });
});
