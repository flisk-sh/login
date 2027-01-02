// The Flisk user behind a sign-in (flisk-sh/connectors ADR 0137). A person is found by the provider's own id, never by a name:
// a name can pass to someone else. login is the only service that writes here.
import { ACCOUNTS, DAYS, MOST_ACCOUNTS } from './accounts.js';
import { forgetOldAccounts, manageAt } from './own-accounts.js';
import { forgetOldSites } from './site-sessions.js';
import { forgetInTeams, forgetOldTeams, onlyAdminOf, teamRows } from './teams.js';

const HOUR = 3600_000;
export const MOST_AGENTS = 10; // for one owner

// The one object that holds every user. The eu jurisdiction keeps its data, and the object itself, in the EU.
export const usersOf = (env) => env.USERS.jurisdiction('eu').getByName('users');

// Is this GitHub number on the block list? BLOCKED_GITHUB_IDS (a Worker secret, numbers separated by commas) is part of the Worker
// itself, so a block does not depend on the users' database. An entry that is not a number blocks nobody, so it is logged.
export const blockList = (env) => String(env.BLOCKED_GITHUB_IDS || '').split(/[\s,]+/).filter(Boolean);
export function onBlockList(id, env) {
  const list = blockList(env);
  const bad = list.filter((entry) => !/^[1-9]\d*$/.test(entry)).length;
  if (bad) console.error('block_list_bad_entries', bad);
  return list.includes(String(id));
}

// The object's SQLite in the form the functions below ask for. A batch is one transaction.
export function sqlDb(storage) {
  const statement = (sql, args = []) => {
    const now = () => storage.sql.exec(sql, ...args).toArray();
    return { bind: (...a) => statement(sql, a), now, run: async () => now(), first: async () => now()[0] ?? null, all: async () => ({ results: now() }) };
  };
  return { prepare: (sql) => statement(sql), batch: async (list) => storage.transactionSync(() => list.map((s) => s.now())) };
}
const day = (now) => new Date(now).toISOString().slice(0, 10);
export const newId = () => `usr_${[...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;

// Every table with rows of a user, and the column with the user id. A deletion goes by this list, `users` last, and
// test/users.test.js fails when a table in schema.js is missing from it.
export const PERSONAL_TABLES = [['sessions', 'user_id'], ['site_sessions', 'user_id'], ['codes', 'user_id'], ['passkeys', 'user_id'], ['recovery_codes', 'user_id'], ['challenges', 'user_id'], ['agent_opens', 'user_id'], ['agents', 'user_id'], ['account_limits', 'user_id'], ['team_members', 'user_id'], ['team_changes', 'user_id'], ['identities', 'user_id'], ['users', 'id']];

const find = (db, provider, subject) => db.prepare('SELECT u.id, u.name, u.state, u.last_day, i.handle FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = ? AND i.subject = ?').bind(provider, subject).first();

// The user who signs in: { id, state }. Made at the first sign-in; later only the name and the day are kept up to date.
// handle is the GitHub name; somebody from Google has only a name.
export async function userAt(db, { provider, subject, handle = null, name = handle }, now) {
  const today = day(now);
  let user = await find(db, provider, subject);
  if (!user) {
    const id = newId();
    // One transaction. Of two first sign-ins at the same moment the identity takes one, and the other makes no user.
    await db.batch([
      db.prepare('INSERT INTO identities (provider, subject, user_id, handle, created) VALUES (?, ?, ?, ?, ?) ON CONFLICT(provider, subject) DO NOTHING').bind(provider, subject, id, handle, now),
      db.prepare("INSERT INTO users (id, name, state, created, last_day) SELECT ?1, ?2, 'active', ?3, ?4 WHERE EXISTS (SELECT 1 FROM identities WHERE user_id = ?1)").bind(id, name, now, today),
    ]);
    user = await find(db, provider, subject);
  }
  if (user.last_day !== today || user.name !== name) {
    await db.batch([
      db.prepare('UPDATE users SET last_day = ?, name = ? WHERE id = ?').bind(today, name, user.id),
      db.prepare('UPDATE identities SET handle = ? WHERE provider = ? AND subject = ?').bind(handle, provider, subject),
    ]);
  }
  await forgetOld(db, now);
  return { id: user.id, state: user.state };
}

export const forgetOld = (db, now) => forgetOldAccounts(db, now).then(() => db.batch([
  ...['used_tokens', 'recent_deletes'].map((t) => db.prepare(`DELETE FROM ${t} WHERE at <= ?`).bind(now - HOUR)),
  db.prepare('DELETE FROM sessions WHERE expires <= ?').bind(now),
  ...forgetOldSites(db, now),
  ...forgetOldTeams(db, now),
]));

const marks = (list) => list.map(() => '?').join(', ');

// The accounts behind the hashes of one browser, in the order of its cookie, and how many it may have. A hash that is unknown,
// ended or too old is left out. The agents of an account come right after it: they have no session of their own.
export async function accountsOf(db, hashes, now) {
  if (!hashes.length) return { accounts: [], limit: ACCOUNTS };
  const { results } = await db.prepare(`SELECT s.id_hash AS hash, s.user_id AS userId, s.signed_in AS signedIn, u.state, u.name, i.subject AS githubId, i.handle, g.subject AS googleId, l.accounts AS more
    FROM sessions s JOIN users u ON u.id = s.user_id LEFT JOIN identities i ON i.user_id = u.id AND i.provider = 'github' LEFT JOIN identities g ON g.user_id = u.id AND g.provider = 'google' LEFT JOIN account_limits l ON l.user_id = u.id
    WHERE s.expires > ? AND s.id_hash IN (${marks(hashes)})`).bind(now, ...hashes).all();
  const people = results.map(({ more, googleId, ...a }) => ({ ...a, handle: a.handle ?? a.name, kind: a.githubId ? 'github' : googleId ? 'google' : 'flisk' })).sort((a, b) => hashes.indexOf(a.hash) - hashes.indexOf(b.hash));
  const owners = people.filter((a) => a.state === 'active');
  const { results: agents } = owners.length ? await db.prepare(`SELECT a.owner_id AS ownerId, a.user_id AS userId, u.name, u.state FROM agents a JOIN users u ON u.id = a.user_id WHERE a.owner_id IN (${marks(owners)}) ORDER BY a.created, a.user_id`).bind(...owners.map((a) => a.userId)).all() : { results: [] };
  // githubId is the owner's: whoever blocks an owner blocks their agents.
  const accounts = people.flatMap((p) => [p, ...agents.filter((a) => a.ownerId === p.userId && p.state === 'active').map(({ ownerId, ...a }) => ({ ...a, hash: `${p.hash}.${a.userId}`, signedIn: p.signedIn, handle: a.name, kind: 'agent', owner: p.handle, githubId: p.githubId }))]);
  return { accounts, limit: limitOf(results.map((r) => r.more)) };
}
const limitOf = (numbers) => Math.min(MOST_ACCOUNTS, Math.max(ACCOUNTS, ...numbers.map(Number)));

// A real sign-in: the user, and the hashes that this browser's cookie holds from now on. `hash` is the new one. An account that was
// in the list keeps its place; with a full list the person is signed in to the site, but the list stays as it is.
export async function signInAt(db, who, { hashes, hash }, now) {
  const user = await userAt(db, who, now);
  return user.state === 'active' ? startSession(db, user, { hashes, hash }, now) : user;
}

// Puts a user who just proved who they are in the list of this browser. user: { id, state }.
export async function startSession(db, user, { hashes, hash }, now) {
  const { accounts, limit } = await accountsOf(db, hashes, now);
  const people = accounts.filter((a) => a.kind !== 'agent');
  const kept = people.map((a) => a.hash);
  const at = people.findIndex((a) => a.userId === user.id);
  if (at < 0) {
    const own = await db.prepare('SELECT accounts FROM account_limits WHERE user_id = ?').bind(user.id).first();
    if (accounts.length >= Math.max(limit, limitOf([own?.accounts ?? 0]))) return { ...user, hashes: kept };
  }
  const old = at < 0 ? [] : [kept[at]];
  if (at < 0) kept.push(hash); else kept[at] = hash;
  await db.batch([
    ...old.map((h) => db.prepare('DELETE FROM sessions WHERE id_hash = ?').bind(h)),
    db.prepare('INSERT INTO sessions (id_hash, user_id, signed_in, expires) VALUES (?, ?, ?, ?)').bind(hash, user.id, now, now + DAYS * 24 * HOUR),
  ]);
  return { ...user, hashes: kept };
}

// Signs these users and their agents out everywhere, such as after a stolen computer: the list of every browser, and every site that asks
// login (ADR 0138). ids: people only, 50 at most, because the database takes 100 values in one question.
export async function endUsers(db, ids) {
  const list = ids.map((_, i) => `?${i + 1}`).join(', ');
  if (ids.length) await db.batch(['sessions', 'site_sessions', 'codes'].map((t) => db.prepare(`DELETE FROM ${t} WHERE user_id IN (${list}) OR user_id IN (SELECT user_id FROM agents WHERE owner_id IN (${list}))`).bind(...ids)));
}

export async function endSessions(db, hashes) {
  if (hashes.length) await db.prepare(`DELETE FROM sessions WHERE id_hash IN (${marks(hashes)})`).bind(...hashes).run();
}

// What login keeps about the person with this GitHub id.
export async function readPerson(db, githubId) {
  const user = await find(db, 'github', String(githubId));
  return user ? { ...(await readUser(db, user.id)), ...(await teamRows(db, githubId, user.id)) } : { user: null, ...(await teamRows(db, githubId)) };
}

// What login keeps about one user, apart from teams.
export async function readUser(db, id) {
  const user = await db.prepare('SELECT id, name, state, created, last_day FROM users WHERE id = ?').bind(id).first();
  if (!user) return { user: null };
  const { created } = user;
  const own = await manageAt(db, id);
  const { results } = await db.prepare('SELECT provider, subject, handle, created FROM identities WHERE user_id = ?').bind(user.id).all();
  const { results: open } = await db.prepare('SELECT signed_in, expires FROM sessions WHERE user_id = ? ORDER BY signed_in').bind(user.id).all();
  const { results: sites } = await db.prepare('SELECT s.site, s.created, s.expires, u.name AS agent FROM site_sessions s LEFT JOIN agents a ON a.user_id = s.user_id LEFT JOIN users u ON u.id = a.user_id WHERE s.user_id = ?1 OR a.owner_id = ?1 ORDER BY s.created').bind(user.id).all();
  const { results: opens } = await db.prepare('SELECT u.name, o.site, o.at FROM agent_opens o JOIN agents a ON a.user_id = o.user_id JOIN users u ON u.id = o.user_id WHERE a.owner_id = ? ORDER BY o.at').bind(user.id).all();
  const more = await db.prepare('SELECT accounts FROM account_limits WHERE user_id = ?').bind(user.id).first();
  return {
    user: { id: user.id, name: user.name, state: user.state, made: new Date(created).toISOString(), last_sign_in: user.last_day },
    ways_to_sign_in: results.map((i) => ({ provider: i.provider, id: i.subject, name: i.handle, added: new Date(i.created).toISOString() })),
    signed_in_browsers: open.map((s) => ({ since: new Date(s.signed_in).toISOString(), until: new Date(s.expires).toISOString() })),
    ...(sites.length && { open_sites: sites.map((s) => ({ site: s.site, ...(s.agent && { agent: s.agent }), since: new Date(s.created).toISOString(), until: new Date(s.expires).toISOString() })) }),
    ...(more && { accounts_allowed: more.accounts }),
    ...(own.passkeys.length && { passkeys: own.passkeys.map((p) => ({ id: p.id, added: new Date(p.created).toISOString() })), recovery_codes_left: own.codes }),
    ...(own.agents.length && { agents: own.agents, agents_opened: opens.map((o) => ({ agent: o.name, site: o.site, at: new Date(o.at).toISOString() })) }),
  };
}

// Answers { onlyAdmin: [team names] } and deletes nothing while a team would be left without an admin. A blocked person is no
// admin any more, so nothing waits for them.
export async function deletePerson(db, githubId, blocked = []) {
  const user = await find(db, 'github', String(githubId));
  const onlyAdmin = user && user.state === 'active' && !blocked.includes(String(githubId)) ? await onlyAdminOf(db, user.id, blocked) : [];
  if (onlyAdmin.length) return { onlyAdmin };
  await db.batch([
    ...forgetInTeams(db, githubId, user?.id),
    ...(user ? rowsOf(db, user.id) : []),
  ]);
}

// Every row of a user and of the agents they own.
const rowsOf = (db, id) => PERSONAL_TABLES.filter(([table]) => table !== 'agents').map(([table, column]) => db.prepare(`DELETE FROM ${table} WHERE ${column} = ?1 OR ${column} IN (SELECT user_id FROM agents WHERE owner_id = ?1)`).bind(id)).concat(db.prepare('DELETE FROM agents WHERE user_id = ?1 OR owner_id = ?1').bind(id));
export const deleteUser = (db, id) => db.batch(rowsOf(db, id));

export const firstUse = async (db, jti, now) => !!(await db.prepare('INSERT INTO used_tokens (jti, at) VALUES (?, ?) ON CONFLICT(jti) DO NOTHING RETURNING jti').bind(jti, now).first());

// How many people were deleted in the last hour. Nobody is added.
export const recentDeletes = async (db, now) => (await db.prepare('SELECT COUNT(*) AS n FROM recent_deletes WHERE at > ?').bind(now - HOUR).first()).n;

// How many people were deleted in the last hour, this one included.
export async function countDelete(db, githubId, now) {
  await forgetOld(db, now);
  await db.prepare('INSERT INTO recent_deletes (github_id, at) VALUES (?, ?) ON CONFLICT(github_id) DO UPDATE SET at = excluded.at').bind(githubId, now).run();
  return (await db.prepare('SELECT COUNT(*) AS n FROM recent_deletes').first()).n;
}
