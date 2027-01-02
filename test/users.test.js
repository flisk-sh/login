import { beforeEach, describe, expect, test } from 'bun:test';
import { handle } from '../src/index.js';
import { signServiceJwt } from '../src/service-jwt.js';
import { makeKeys, verifyToken } from '../src/token.js';
import { SCHEMA } from '../src/schema.js';
import { onBlockList, PERSONAL_TABLES } from '../src/users.js';
import { fakeUsers } from './users-object.js';

const ORIGIN = 'https://login.flisk.si';
const SITE = 'https://jobs.flisk.si';
const NOW = Date.parse('2026-12-22T12:00:00Z');
const DAY = 86400_000;
const KID = '202612220000';
const keys = await makeKeys();
const account = await makeKeys();
const other = await makeKeys();
let env;
beforeEach(() => {
  env = { PUBLIC_ORIGIN: ORIGIN, GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', STATE_SECRET: 's3', SIGNING_KEY: keys.signingKey, PUBLIC_KEY: keys.publicKey, [`FS1_PUB_ACCOUNT_${KID}`]: account.publicKey, USERS: fakeUsers() };
});
const rows = (table) => env.USERS.raw.query(`SELECT * FROM ${table}`).all();
const ann = (now = NOW, handleNow = 'ann', id = 7) => env.USERS.object.userAt({ provider: 'github', subject: String(id), handle: handleNow }, now);

async function signIn(login = 'ann', id = 7, now = NOW) {
  const fetch = async (u) => (String(u).includes('access_token') ? Response.json({ access_token: 'gho_SECRET' }) : Response.json({ login, id, email: 'ann@example.com' }));
  const start = await handle(new Request(`${ORIGIN}/start?return=${encodeURIComponent(`${SITE}/auth/done`)}`), env, { now });
  const state = new URL(start.headers.get('location')).searchParams.get('state');
  return handle(new Request(`${ORIGIN}/callback?code=c&state=${state}`, { headers: { cookie: start.headers.get('set-cookie').split(';')[0] } }), env, { now, fetch });
}
const token = (over = {}, key = account.signingKey, now = NOW) => signServiceJwt({ iss: 'account', kid: KID, aud: ORIGIN, login: 'ann', githubId: 7, action: 'person_read', why: 'person', ...over }, key, now / 1000);
const ask = (jwt, method = 'GET', path = '/person-data', now = NOW) => handle(new Request(ORIGIN + path, { method, headers: jwt ? { authorization: `Bearer ${jwt}` } : {} }), env, { now });
const erase = async (now = NOW, over = {}) => ask(await token({ action: 'person_delete', ...over }, account.signingKey, now), 'DELETE', '/person-data', now);

describe('a Flisk user', () => {
  test('the first sign-in makes one, with nothing about the person in the id; the next ones find it', async () => {
    const res = await signIn();
    expect(res.status).toBe(302);
    await signIn();
    expect(rows('users')).toEqual([{ id: expect.stringMatching(/^usr_[0-9a-f]{32}$/), name: 'ann', state: 'active', created: NOW, last_day: '2026-12-22' }]);
    expect(rows('identities')).toEqual([{ provider: 'github', subject: '7', user_id: rows('users')[0].id, handle: 'ann', created: NOW }]);
  });

  test('the users are in one object, in the EU', async () => {
    await signIn();
    expect(env.USERS.asked).toEqual(['eu/users']);
  });

  test('no email and no GitHub token is stored', async () => {
    await signIn();
    expect(JSON.stringify([rows('users'), rows('identities')])).not.toMatch(/gho_|@/);
  });

  test('a person with a new GitHub name stays the same user; someone else with the old name is another one', async () => {
    const first = await ann();
    expect(await ann(NOW + 40 * DAY, 'ann-new')).toEqual(first);
    expect(rows('users')[0]).toMatchObject({ name: 'ann-new', last_day: '2027-01-31', created: NOW });
    expect(rows('identities')[0].handle).toBe('ann-new');
    expect((await ann(NOW, 'ann', 8)).id).not.toBe(first.id);
  });

  test('two first sign-ins at the same moment make one user', async () => {
    const [a, b] = await Promise.all([ann(), ann()]);
    expect(a).toEqual(b);
    expect(rows('users')).toHaveLength(1);
    expect(rows('identities')).toHaveLength(1);
  });

  test('a blocked user gets no token', async () => {
    await signIn();
    env.USERS.raw.exec("UPDATE users SET state = 'blocked'");
    const res = await signIn();
    expect(res.status).toBe(400);
    expect(res.headers.get('location')).toBeNull();
  });

  test('an account on the block list gets no token and no row, whether the database answers or not', async () => {
    env.BLOCKED_GITHUB_IDS = '12, 7\n99';
    const users = env.USERS;
    for (const USERS of [users, { jurisdiction: () => { throw new Error('the object is down'); } }]) {
      env.USERS = USERS;
      const res = await signIn();
      expect(res.status).toBe(400);
      expect(res.headers.get('location')).toBeNull();
      expect(await res.text()).toContain('this account is blocked');
    }
    env.USERS = users;
    expect(rows('users')).toEqual([]);
    expect((await signIn('ben', 8)).status).toBe(302);
  });

  test('the block list matches whole numbers only, and says when an entry is not one', () => {
    const error = console.error;
    const said = [];
    console.error = (...args) => said.push(args);
    try {
      expect(onBlockList(7, {})).toBe(false);
      expect(onBlockList(7, { BLOCKED_GITHUB_IDS: '77,17' })).toBe(false);
      expect(said).toEqual([]);
      expect(onBlockList(7, { BLOCKED_GITHUB_IDS: 'ann,7' })).toBe(true);
      expect(said).toEqual([['block_list_bad_entries', 1]]);
    } finally { console.error = error; }
  });

  test('a database that does not answer stops no sign-in', async () => {
    env.USERS = { jurisdiction: () => { throw new Error('the object is down'); } };
    const error = console.error;
    console.error = () => {};
    try {
      const to = new URL((await signIn()).headers.get('location'));
      expect(await verifyToken(to.searchParams.get('flisk_token'), keys.publicKey, SITE, NOW)).toEqual({ login: 'ann', id: 7 });
    } finally { console.error = error; }
  });
});

describe('download and delete (connectors ADR 0136)', () => {
  test('every table with a user id is on the list, and users comes last', () => {
    const made = [...SCHEMA.matchAll(/CREATE TABLE IF NOT EXISTS (\w+) \(([\s\S]*?)\n?\);/g)];
    expect(made.map((m) => m[1])).toEqual(['users', 'identities', 'sessions', 'site_sessions', 'codes', 'passkeys', 'recovery_codes', 'challenges', 'agents', 'agent_opens', 'account_limits', 'teams', 'team_members', 'team_invites', 'team_changes', 'used_tokens', 'recent_deletes']);
    const personal = made.filter((m) => m[1] === 'users' || /\buser_id\b/.test(m[2])).map((m) => m[1]);
    expect(PERSONAL_TABLES.map(([t]) => t).sort()).toEqual(personal.sort());
    expect(PERSONAL_TABLES.at(-1)[0]).toBe('users');
  });

  test('account gets a copy for the person, and an empty one for somebody unknown', async () => {
    await signIn();
    const { service, data } = await (await ask(await token())).json();
    expect(service).toBe('login');
    expect(data).toEqual({
      user: { id: rows('users')[0].id, name: 'ann', state: 'active', made: '2026-12-22T12:00:00.000Z', last_sign_in: '2026-12-22' },
      ways_to_sign_in: [{ provider: 'github', id: '7', name: 'ann', added: '2026-12-22T12:00:00.000Z' }],
      signed_in_browsers: [{ since: '2026-12-22T12:00:00.000Z', until: '2027-01-21T12:00:00.000Z' }],
    });
    expect((await (await ask(await token({ githubId: 99 }))).json()).data).toEqual({ user: null });
  });

  test('a deletion takes this person only, can be asked again, and the next sign-in is a new user', async () => {
    const before = await ann();
    await ann(NOW, 'ben', 8);
    for (let i = 0; i < 2; i++) {
      const res = await erase();
      expect(res.status).toBe(200);
      expect((await res.json()).status).toBe('completed');
    }
    expect(rows('users').map((u) => u.name)).toEqual(['ben']);
    expect(rows('identities').map((i) => i.subject)).toEqual(['8']);
    expect((await ann()).id).not.toBe(before.id);
  });

  test('a person on the block list sees that in the copy, and after a deletion that the number stays', async () => {
    await ann();
    expect((await (await ask(await token())).json()).data).not.toHaveProperty('on_block_list');
    env.BLOCKED_GITHUB_IDS = '7';
    expect((await (await ask(await token())).json()).data).toMatchObject({ user: { name: 'ann' }, on_block_list: true });
    const { status, stays } = await (await erase()).json();
    expect(status).toBe('completed');
    expect(stays).toHaveLength(2);
    expect(stays[0]).toEqual({ what: 'Your GitHub number on our block list', why: expect.any(String), until: null });
    expect(rows('users')).toEqual([]);
  });

  test('a token works once; what a deletion leaves for counting is gone after an hour', async () => {
    const once = await token({ action: 'person_delete' });
    expect((await ask(once, 'DELETE')).status).toBe(200);
    expect((await ask(once, 'DELETE')).status).toBe(401);
    expect(rows('recent_deletes')).toHaveLength(1);
    await ann(NOW + 3600_000, 'ben', 8);
    expect([rows('recent_deletes'), rows('used_tokens')]).toEqual([[], []]);
  });

  test('more than 20 people in an hour are refused', async () => {
    const error = console.error;
    console.error = () => {};
    try {
      for (let id = 100; id < 120; id++) expect((await erase(NOW, { githubId: id })).status).toBe(200);
      await ann();
      expect((await erase()).status).toBe(429);
      const many = async (now) => (await handle(new Request(`${ORIGIN}/person-data?check=limit`), env, { now })).json();
      expect(await many(NOW)).toEqual({ service: 'login', many: true }); // what GEL asks, to tell the owner
      expect(await many(NOW + 3600_001)).toEqual({ service: 'login', many: false });
    } finally { console.error = error; }
    expect(rows('users')).toHaveLength(1);
  });

  test('nobody else can ask: no token, another key, another action, another service, no GitHub id', async () => {
    await signIn();
    const warn = console.warn;
    console.warn = () => {};
    try {
      expect((await ask(null)).status).toBe(401);
      expect((await ask(await token({}, other.signingKey))).status).toBe(401);
      expect((await ask(await token({ action: 'person_read' }), 'DELETE')).status).toBe(401);
      expect((await ask(await token({ aud: 'https://ship.flisk.si' }))).status).toBe(401);
      expect((await ask(await token({ githubId: undefined }))).status).toBe(403);
    } finally { console.warn = warn; }
    expect(rows('users')).toHaveLength(1);
  });

  test('flisk-sh/secrets can try a new key', async () => {
    expect((await ask(await token({ action: 'check', why: 'cleanup' }), 'GET', '/fs1/check')).status).toBe(204);
    expect((await ask(await token({ action: 'check', why: 'cleanup' }, other.signingKey), 'GET', '/fs1/check')).status).toBe(401);
  });
});
