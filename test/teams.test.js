import { beforeEach, describe, expect, test } from 'bun:test';
import { handle } from '../src/index.js';
import { signServiceJwt } from '../src/service-jwt.js';
import { CHANGES_DAYS, INVITE_DAYS, MOST_PEOPLE } from '../src/teams.js';
import { makeKeys } from '../src/token.js';
import { fakeUsers } from './users-object.js';

const ORIGIN = 'https://login.flisk.si';
const NOW = Date.parse('2026-12-30T12:00:00Z');
const DAY = 86400_000;
const KID = '202612300000';
const keys = { account: await makeKeys(), analytics: await makeKeys() };
const ANN = 7, BEN = 8, CAT = 9;
const GITHUB = { ann: ANN, ben: BEN, cat: CAT };
let env, github;
beforeEach(async () => {
  env = { PUBLIC_ORIGIN: ORIGIN, GITHUB_CLIENT_ID: 'cid', GITHUB_CLIENT_SECRET: 'sec', FIRST_TEAM_ADMIN: String(ANN), USERS: fakeUsers() };
  for (const [name, k] of Object.entries(keys)) env[`FS1_PUB_${name.toUpperCase()}_${KID}`] = k.publicKey;
  github = [];
  await seen('ann', ANN);
  await seen('ben', BEN);
});
const seen = (handleNow, id, now = NOW) => env.USERS.object.userAt({ provider: 'github', subject: String(id), handle: handleNow }, now);
const rows = (table) => env.USERS.raw.query(`SELECT * FROM ${table}`).all();
const fetch = async (u) => {
  const name = String(u).split('/').at(-1).toLowerCase();
  github.push(name);
  if (name === 'down') return new Response('', { status: 503 });
  if (name === 'acme') return Response.json({ id: 50, login: 'acme', type: 'Organization' });
  return GITHUB[name] ? Response.json({ id: GITHUB[name], login: name, type: 'User' }) : new Response('', { status: 404 });
};
const token = (githubId, action, over = {}, key = keys.account.signingKey, now = NOW) => signServiceJwt({ iss: 'account', kid: KID, aud: ORIGIN, login: 'someone', githubId, action, why: 'person', ...over }, key, now / 1000);
const send = (jwt, path, body, now = NOW) => handle(new Request(ORIGIN + path, { method: body ? 'POST' : 'GET', body: body && JSON.stringify(body), headers: jwt ? { authorization: `Bearer ${jwt}` } : {} }), env, { now, fetch });
async function ask(id, path = '/teams', now = NOW) {
  const res = await send(await token(id, path === '/teams' ? 'team_list' : 'team_read', {}, undefined, now), path, null, now);
  return { status: res.status, ...(await res.json()) };
}
async function change(id, teamId, body, now = NOW) {
  const res = await send(await token(id, 'team_change', {}, undefined, now), `/teams/${teamId}`, body, now);
  return { status: res.status, ...(await res.json()) };
}
const first = async () => (await ask(ANN)).teams[0].id;
const join = async (teamId, name, role = 'member') => {
  expect(await change(ANN, teamId, { do: 'invite', name, role })).toEqual({ status: 200, done: true });
  expect(await change(GITHUB[name], teamId, { do: 'accept' })).toEqual({ status: 200, done: true });
};

describe('the first team', () => {
  test('is made once, for the person in the setting, and for nobody else', async () => {
    expect(await ask(BEN)).toEqual({ status: 200, teams: [], invites: [] });
    expect(rows('teams')).toEqual([]);
    const { teams } = await ask(ANN);
    expect(teams).toEqual([{ id: expect.stringMatching(/^team_[0-9a-f]{32}$/), name: 'Flisk', role: 'admin' }]);
    expect((await ask(ANN)).teams).toEqual(teams);
    expect(rows('teams')).toHaveLength(1);
  });

  test('without the setting nobody gets one', async () => {
    delete env.FIRST_TEAM_ADMIN;
    expect((await ask(ANN)).teams).toEqual([]);
  });
});

describe('who may ask', () => {
  test('no token, a token for another action, and one without a GitHub number are refused', async () => {
    const id = await first();
    expect((await send(null, '/teams')).status).toBe(401);
    expect((await send(await token(ANN, 'team_list'), `/teams/${id}`)).status).toBe(401);
    expect((await send(await token(undefined, 'team_list'), '/teams')).status).toBe(403);
  });

  test('analytics can ask for the teams of a person, and cannot read or change a team', async () => {
    const id = await first();
    const as = (action) => token(ANN, action, { iss: 'analytics' }, keys.analytics.signingKey);
    expect((await (await send(await as('team_list'), '/teams')).json()).teams).toEqual([{ id, name: 'Flisk', role: 'admin' }]);
    expect((await send(await as('team_read'), `/teams/${id}`)).status).toBe(401);
    expect((await send(await as('team_change'), `/teams/${id}`, { do: 'leave' })).status).toBe(401);
  });

  test('flisk-sh/secrets can test the key of analytics', async () => {
    const jwt = await token(undefined, 'check', { iss: 'analytics', why: 'cleanup' }, keys.analytics.signingKey);
    expect((await send(jwt, '/fs1/check')).status).toBe(204);
  });

  test('a token changes something once', async () => {
    const id = await first(), jwt = await token(ANN, 'team_change');
    expect((await send(jwt, `/teams/${id}`, { do: 'invite', name: 'ben', role: 'member' })).status).toBe(200);
    expect((await send(jwt, `/teams/${id}`, { do: 'uninvite', github_id: BEN })).status).toBe(401);
  });

  test('other addresses and methods answer 404', async () => {
    const jwt = await token(ANN, 'team_list');
    expect((await send(jwt, '/teams', { do: 'leave' })).status).toBe(404);
    expect((await send(jwt, '/teams/flisk')).status).toBe(404);
  });
});

describe('invitations', () => {
  test('an admin invites, the person says yes, and is in the team', async () => {
    const id = await first();
    await change(ANN, id, { do: 'invite', name: '@Ben', role: 'member' });
    expect(await ask(BEN)).toEqual({ status: 200, teams: [], invites: [{ id, name: 'Flisk', role: 'member', expires: '2027-01-13T12:00:00.000Z' }] });
    expect((await ask(BEN, `/teams/${id}`)).status).toBe(404);
    await change(BEN, id, { do: 'accept' });
    expect(await ask(BEN)).toEqual({ status: 200, teams: [{ id, name: 'Flisk', role: 'member' }], invites: [] });
    const { team } = await ask(ANN, `/teams/${id}`);
    expect(team.members.map((m) => [m.github_id, m.name, m.role])).toEqual([[ANN, 'ann', 'admin'], [BEN, 'ben', 'member']]);
    expect(team.changes.map((c) => [c.by, c.what, c.name, c.role])).toEqual([['ben', 'accept', 'ben', 'member'], ['ann', 'invite', 'ben', 'member']]);
  });

  test('a member sees the people, and not the invitations or the changes', async () => {
    const id = await first();
    await join(id, 'ben');
    const { team } = await ask(BEN, `/teams/${id}`);
    expect(Object.keys(team)).toEqual(['id', 'name', 'role', 'members']);
  });

  test('somebody who never signed in can be invited, and accepts after signing in', async () => {
    const id = await first();
    await change(ANN, id, { do: 'invite', name: 'cat', role: 'member' });
    expect((await change(CAT, id, { do: 'accept' })).status).toBe(404);
    await seen('cat', CAT);
    expect((await change(CAT, id, { do: 'accept' })).status).toBe(200);
  });

  test('it is for the number: somebody who gets the name later does not see it', async () => {
    const id = await first();
    await change(ANN, id, { do: 'invite', name: 'cat', role: 'admin' });
    await seen('cat', 99);
    expect((await ask(99)).invites).toEqual([]);
    expect((await change(99, id, { do: 'accept' })).code).toBe('no_invite');
  });

  test('it ends after 14 days, and the row goes', async () => {
    const id = await first(), later = NOW + INVITE_DAYS * DAY;
    await change(ANN, id, { do: 'invite', name: 'ben', role: 'member' });
    expect((await ask(BEN, '/teams', later)).invites).toEqual([]);
    expect((await change(BEN, id, { do: 'accept' }, later)).code).toBe('no_invite');
    expect(rows('team_invites')).toEqual([]);
  });

  test('it can be taken back or declined, and a second one replaces the first', async () => {
    const id = await first();
    await change(ANN, id, { do: 'invite', name: 'ben', role: 'member' });
    await change(ANN, id, { do: 'invite', name: 'ben', role: 'admin' });
    expect(rows('team_invites').map((i) => i.role)).toEqual(['admin']);
    expect((await change(ANN, id, { do: 'uninvite', github_id: BEN })).status).toBe(200);
    expect((await change(BEN, id, { do: 'accept' })).status).toBe(404);
    await change(ANN, id, { do: 'invite', name: 'ben', role: 'member' });
    expect((await change(BEN, id, { do: 'decline' })).status).toBe(200);
    expect(rows('team_invites')).toEqual([]);
  });

  test('a name nobody has, a GitHub organization, and a GitHub that does not answer', async () => {
    const id = await first(), invite = (name) => change(ANN, id, { do: 'invite', name, role: 'member' });
    expect((await invite('nobody')).code).toBe('no_such_person');
    expect((await invite('acme')).code).toBe('no_such_person');
    expect((await invite('down')).code).toBe('github');
    expect((await invite('../user')).code).toBe('bad_name');
    expect((await invite('ann')).code).toBe('already_member');
  });

  test('a full team takes nobody more', async () => {
    const id = await first();
    const add = env.USERS.raw.query("INSERT INTO team_members VALUES (?, ?, 'member', '', 0)");
    for (let i = 1; i < MOST_PEOPLE; i++) add.run(id, `usr_${i}`);
    expect((await change(ANN, id, { do: 'invite', name: 'ben', role: 'member' })).code).toBe('team_full');
  });
});

describe('roles', () => {
  test('a member changes nothing, and GitHub is not asked for them', async () => {
    const id = await first();
    await join(id, 'ben');
    github = [];
    for (const body of [{ do: 'invite', name: 'cat', role: 'admin' }, { do: 'role', github_id: BEN, role: 'admin' }, { do: 'remove', github_id: ANN }, { do: 'uninvite', github_id: CAT }]) {
      expect((await change(BEN, id, body)).code).toBe('not_admin');
    }
    expect(github).toEqual([]);
  });

  test('somebody outside the team cannot tell that it exists', async () => {
    const id = await first(), other = `team_${'0'.repeat(32)}`;
    for (const team of [id, other]) {
      expect(await ask(BEN, `/teams/${team}`)).toEqual({ status: 404, code: 'team_not_found', error: 'You are not in that team.' });
      expect((await change(BEN, team, { do: 'invite', name: 'cat', role: 'member' })).code).toBe('team_not_found');
    }
  });

  test('the last admin cannot leave, be removed or become a member', async () => {
    const id = await first();
    await join(id, 'ben');
    for (const body of [{ do: 'leave' }, { do: 'remove', github_id: ANN }, { do: 'role', github_id: ANN, role: 'member' }]) expect((await change(ANN, id, body)).code).toBe('last_admin');
    expect((await change(ANN, id, { do: 'role', github_id: BEN, role: 'admin' })).status).toBe(200);
    expect((await change(ANN, id, { do: 'leave' })).status).toBe(200);
    expect((await ask(ANN)).teams).toEqual([]);
  });

  test('two admins who leave at the same moment do not leave the team without one', async () => {
    const id = await first();
    await join(id, 'ben', 'admin');
    const both = await Promise.all([change(ANN, id, { do: 'leave' }), change(BEN, id, { do: 'leave' })]);
    expect(both.map((r) => r.status).sort()).toEqual([200, 409]);
    expect(rows('team_members').map((m) => m.role)).toEqual(['admin']);
  });

  test('a removed member is out at once', async () => {
    const id = await first();
    await join(id, 'ben');
    expect((await change(ANN, id, { do: 'remove', github_id: BEN })).status).toBe(200);
    expect((await ask(BEN)).teams).toEqual([]);
  });

  test('a blocked person is in no team', async () => {
    const id = await first();
    await join(id, 'ben');
    env.BLOCKED_GITHUB_IDS = String(BEN);
    expect((await ask(BEN)).teams).toEqual([]);
    expect((await ask(BEN, `/teams/${id}`)).status).toBe(404);
    delete env.BLOCKED_GITHUB_IDS;
    env.USERS.raw.exec("UPDATE users SET state = 'blocked' WHERE name = 'ben'");
    expect((await ask(BEN)).teams).toEqual([]);
  });

  test('a change that is not known, or misses who or which role, is refused', async () => {
    const id = await first();
    for (const [body, code] of [[{ do: 'constructor' }, 'bad_change'], [{}, 'bad_change'], [{ do: 'invite', name: 'ben', role: 'owner' }, 'bad_role'], [{ do: 'remove', github_id: '8' }, 'bad_person']]) expect((await change(ANN, id, body)).code).toBe(code);
  });

  test('the record of changes goes after 90 days', async () => {
    const id = await first();
    await join(id, 'ben');
    await seen('ann', ANN, NOW + CHANGES_DAYS * DAY);
    expect(rows('team_changes')).toEqual([]);
  });
});

describe('a copy and a deletion', () => {
  const copy = (id) => env.USERS.object.readPerson(id);
  test('the copy has the teams, the invitations and the changes', async () => {
    const id = await first();
    await join(id, 'ben');
    await change(ANN, id, { do: 'invite', name: 'cat', role: 'member' });
    expect(await copy(BEN)).toMatchObject({ teams: [{ name: 'Flisk', role: 'member', since: '2026-12-30T12:00:00.000Z' }], team_changes: [{ what: 'invite', by_you: false }, { what: 'accept', by_you: true }] });
    expect(await copy(CAT)).toMatchObject({ user: null, team_invitations: [{ team: 'Flisk', role: 'member' }], team_changes: [{ what: 'invite', by_you: false }] });
  });

  test('nothing with the person stays, also for somebody who was only invited', async () => {
    const id = await first();
    await join(id, 'ben', 'admin');
    await change(BEN, id, { do: 'invite', name: 'cat', role: 'member' });
    const ben = rows('users').find((u) => u.name === 'ben').id;
    await env.USERS.object.deletePerson(BEN);
    await env.USERS.object.deletePerson(CAT);
    const left = JSON.stringify(['team_members', 'team_invites', 'team_changes'].map(rows));
    expect(left).not.toContain(ben);
    expect(rows('team_invites')).toEqual([]);
    expect(rows('team_changes').filter((c) => ['8', '9'].includes(c.subject))).toEqual([]);
    expect((await ask(ANN, `/teams/${id}`)).team.members).toHaveLength(1);
  });

  test('the only admin is told why nothing is deleted, until somebody else is an admin', async () => {
    const id = await first();
    await join(id, 'ben');
    expect(await env.USERS.object.deletePerson(ANN)).toEqual({ onlyAdmin: ['Flisk'] });
    const del = await handle(new Request(`${ORIGIN}/person-data`, { method: 'DELETE', headers: { authorization: `Bearer ${await token(ANN, 'person_delete')}` } }), env, { now: NOW });
    expect(await del.json()).toMatchObject({ status: 'in_progress', stays: [{ what: 'Your Flisk user', why: expect.stringContaining('only admin of the team Flisk') }] });
    expect((await ask(ANN)).teams).toHaveLength(1);
    await change(ANN, id, { do: 'role', github_id: BEN, role: 'admin' });
    await env.USERS.object.deletePerson(ANN);
    expect((await ask(BEN)).teams).toEqual([{ id, name: 'Flisk', role: 'admin' }]);
  });

  test('a team with one person goes with them', async () => {
    const id = await first();
    await change(ANN, id, { do: 'invite', name: 'ben', role: 'member' });
    await env.USERS.object.deletePerson(ANN);
    for (const table of ['teams', 'team_members', 'team_invites', 'team_changes']) expect(rows(table)).toEqual([]);
  });

  test('the copy says who added you and whom you changed', async () => {
    const id = await first();
    await join(id, 'ben');
    await change(ANN, id, { do: 'invite', name: 'cat', role: 'member' });
    expect(await copy(BEN)).toMatchObject({ teams: [{ added_by: 'ann' }] });
    expect(await copy(CAT)).toMatchObject({ team_invitations: [{ your_name: 'cat', invited_by: 'ann' }] });
    expect((await copy(ANN)).team_changes.map((c) => c.about)).toContain('cat');
  });
});

describe('an admin who is gone leaves no way back in', () => {
  test.each([
    ['removed', (id) => change(ANN, id, { do: 'remove', github_id: BEN })],
    ['made a member', (id) => change(ANN, id, { do: 'role', github_id: BEN, role: 'member' })],
    ['gone by themselves', (id) => change(BEN, id, { do: 'leave' })],
    ['deleted', () => env.USERS.object.deletePerson(BEN)],
  ])('invitations of an admin who is %s are ended', async (_, gone) => {
    const id = await first();
    await join(id, 'ben', 'admin');
    await change(BEN, id, { do: 'invite', name: 'cat', role: 'admin' });
    await gone(id);
    await seen('cat', CAT);
    expect((await change(CAT, id, { do: 'accept' })).code).toBe('no_invite');
  });

  test('a blocked admin does not count as the other admin', async () => {
    const id = await first();
    await join(id, 'ben', 'admin');
    env.USERS.object.env.BLOCKED_GITHUB_IDS = String(BEN);
    expect((await change(ANN, id, { do: 'leave' })).code).toBe('last_admin');
    expect(await env.USERS.object.deletePerson(ANN)).toEqual({ onlyAdmin: ['Flisk'] });
  });

  test('the record names somebody who never signed in, and a role that does not change is not recorded', async () => {
    const id = await first();
    await change(ANN, id, { do: 'invite', name: 'cat', role: 'member' });
    await change(ANN, id, { do: 'uninvite', github_id: CAT });
    await change(ANN, id, { do: 'role', github_id: ANN, role: 'admin' });
    const { team } = await ask(ANN, `/teams/${id}`);
    expect(team.changes.map((c) => [c.what, c.name])).toEqual([['uninvite', 'cat'], ['invite', 'cat']]);
  });
});
