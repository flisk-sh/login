// The Flisk user behind a sign-in (flisk-sh/connectors ADR 0137). A person is found by the provider's own id, never by a name:
// a name can pass to someone else. login is the only service that writes here.
import { ACCOUNTS, DAYS, MOST_ACCOUNTS } from './accounts.js';
import { forgetOldSites } from './site-sessions.js';
import { forgetInTeams, forgetOldTeams, onlyAdminOf, teamRows } from './teams.js';

const HOUR = 3600_000;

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
const newId = () => `usr_${[...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;

// Every table with rows of a user, and the column with the user id. A deletion goes by this list, `users` last, and
// test/users.test.js fails when a table in schema.js is missing from it.
export const PERSONAL_TABLES = [['sessions', 'user_id'], ['site_sessions', 'user_id'], ['codes', 'user_id'], ['account_limits', 'user_id'], ['team_members', 'user_id'], ['team_changes', 'user_id'], ['identities', 'user_id'], ['users', 'id']];

const find = (db, provider, subject) => db.prepare('SELECT u.id, u.name, u.state, u.last_day, i.handle FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = ? AND i.subject = ?').bind(provider, subject).first();

// The user who signs in: { id, state }. Made at the first sign-in; later only the name and the day are kept up to date.
export async function userAt(db, { provider, subject, handle }, now) {
  const today = day(now);
  let user = await find(db, provider, subject);
  if (!user) {
    const id = newId();
    // One transaction. Of two first sign-ins at the same moment the identity takes one, and the other makes no user.
    await db.batch([
      db.prepare('INSERT INTO identities (provider, subject, user_id, handle, created) VALUES (?, ?, ?, ?, ?) ON CONFLICT(provider, subject) DO NOTHING').bind(provider, subject, id, handle, now),
      db.prepare("INSERT INTO users (id, name, state, created, last_day) SELECT ?1, ?2, 'active', ?3, ?4 WHERE EXISTS (SELECT 1 FROM identities WHERE user_id = ?1)").bind(id, handle, now, today),
    ]);
    user = await find(db, provider, subject);
  }
  if (user.last_day !== today || user.handle !== handle) {
    await db.batch([
      db.prepare('UPDATE users SET last_day = ?, name = ? WHERE id = ?').bind(today, handle, user.id),
      db.prepare('UPDATE identities SET handle = ? WHERE provider = ? AND subject = ?').bind(handle, provider, subject),
    ]);
  }
  await forgetOld(db, now);
  return { id: user.id, state: user.state };
}

const forgetOld = (db, now) => db.batch([
  ...['used_tokens', 'recent_deletes'].map((t) => db.prepare(`DELETE FROM ${t} WHERE at <= ?`).bind(now - HOUR)),
  db.prepare('DELETE FROM sessions WHERE expires <= ?').bind(now),
  ...forgetOldSites(db, now),
  ...forgetOldTeams(db, now),
]);

const marks = (list) => list.map(() => '?').join(', ');

// The accounts behind the hashes of one browser, in the order of its cookie, and how many it may have. A hash that is unknown,
// ended or too old is left out.
export async function accountsOf(db, hashes, now) {
  if (!hashes.length) return { accounts: [], limit: ACCOUNTS };
  const { results } = await db.prepare(`SELECT s.id_hash AS hash, s.user_id AS userId, s.signed_in AS signedIn, u.state, i.subject AS githubId, i.handle, l.accounts AS more
    FROM sessions s JOIN users u ON u.id = s.user_id JOIN identities i ON i.user_id = u.id AND i.provider = 'github' LEFT JOIN account_limits l ON l.user_id = u.id
    WHERE s.expires > ? AND s.id_hash IN (${marks(hashes)})`).bind(now, ...hashes).all();
  const accounts = results.map(({ more, ...a }) => a).sort((a, b) => hashes.indexOf(a.hash) - hashes.indexOf(b.hash));
  return { accounts, limit: limitOf(results.map((r) => r.more)) };
}
const limitOf = (numbers) => Math.min(MOST_ACCOUNTS, Math.max(ACCOUNTS, ...numbers.map(Number)));

// A real sign-in: the user, and the hashes that this browser's cookie holds from now on. `hash` is the new one. An account that was
// in the list keeps its place; with a full list the person is signed in to the site, but the list stays as it is.
export async function signInAt(db, who, { hashes, hash }, now) {
  const user = await userAt(db, who, now);
  if (user.state !== 'active') return user;
  const { accounts, limit } = await accountsOf(db, hashes, now);
  const kept = accounts.map((a) => a.hash);
  const at = accounts.findIndex((a) => a.userId === user.id);
  if (at < 0) {
    const own = await db.prepare('SELECT accounts FROM account_limits WHERE user_id = ?').bind(user.id).first();
    if (kept.length >= Math.max(limit, limitOf([own?.accounts ?? 0]))) return { ...user, hashes: kept };
  }
  const old = at < 0 ? [] : [kept[at]];
  if (at < 0) kept.push(hash); else kept[at] = hash;
  await db.batch([
    ...old.map((h) => db.prepare('DELETE FROM sessions WHERE id_hash = ?').bind(h)),
    db.prepare('INSERT INTO sessions (id_hash, user_id, signed_in, expires) VALUES (?, ?, ?, ?)').bind(hash, user.id, now, now + DAYS * 24 * HOUR),
  ]);
  return { ...user, hashes: kept };
}

// Signs these users out everywhere, such as after a stolen computer: the list of every browser, and every site that asks login (ADR 0138).
export async function endUsers(db, ids) {
  if (ids.length) await db.batch(['sessions', 'site_sessions', 'codes'].map((t) => db.prepare(`DELETE FROM ${t} WHERE user_id IN (${marks(ids)})`).bind(...ids)));
}

export async function endSessions(db, hashes) {
  if (hashes.length) await db.prepare(`DELETE FROM sessions WHERE id_hash IN (${marks(hashes)})`).bind(...hashes).run();
}

// What login keeps about the person with this GitHub id.
export async function readPerson(db, githubId) {
  const user = await find(db, 'github', String(githubId));
  if (!user) return { user: null, ...(await teamRows(db, githubId)) };
  const { created } = await db.prepare('SELECT created FROM users WHERE id = ?').bind(user.id).first();
  const { results } = await db.prepare('SELECT provider, subject, handle, created FROM identities WHERE user_id = ?').bind(user.id).all();
  const { results: open } = await db.prepare('SELECT signed_in, expires FROM sessions WHERE user_id = ? ORDER BY signed_in').bind(user.id).all();
  const { results: sites } = await db.prepare('SELECT site, created, expires FROM site_sessions WHERE user_id = ? ORDER BY created').bind(user.id).all();
  const more = await db.prepare('SELECT accounts FROM account_limits WHERE user_id = ?').bind(user.id).first();
  return {
    user: { id: user.id, name: user.name, state: user.state, made: new Date(created).toISOString(), last_sign_in: user.last_day },
    ways_to_sign_in: results.map((i) => ({ provider: i.provider, id: i.subject, name: i.handle, added: new Date(i.created).toISOString() })),
    signed_in_browsers: open.map((s) => ({ since: new Date(s.signed_in).toISOString(), until: new Date(s.expires).toISOString() })),
    ...(sites.length && { open_sites: sites.map((s) => ({ site: s.site, since: new Date(s.created).toISOString(), until: new Date(s.expires).toISOString() })) }),
    ...(more && { accounts_allowed: more.accounts }),
    ...(await teamRows(db, githubId, user.id)),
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
    ...(user ? PERSONAL_TABLES.map(([table, column]) => db.prepare(`DELETE FROM ${table} WHERE ${column} = ?`).bind(user.id)) : []),
  ]);
}

export const firstUse = async (db, jti, now) => !!(await db.prepare('INSERT INTO used_tokens (jti, at) VALUES (?, ?) ON CONFLICT(jti) DO NOTHING RETURNING jti').bind(jti, now).first());

// How many people were deleted in the last hour. Nobody is added.
export const recentDeletes = async (db, now) => (await db.prepare('SELECT COUNT(*) AS n FROM recent_deletes WHERE at > ?').bind(now - HOUR).first()).n;

// How many people were deleted in the last hour, this one included.
export async function countDelete(db, githubId, now) {
  await forgetOld(db, now);
  await db.prepare('INSERT INTO recent_deletes (github_id, at) VALUES (?, ?) ON CONFLICT(github_id) DO UPDATE SET at = excluded.at').bind(githubId, now).run();
  return (await db.prepare('SELECT COUNT(*) AS n FROM recent_deletes').first()).n;
}
