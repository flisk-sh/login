// The Flisk user behind a sign-in (flisk-sh/connectors ADR 0137). A person is found by the provider's own id, never by a name:
// a name can pass to someone else. login is the only service that writes here.
const HOUR = 3600_000;

// The one object that holds every user. The eu jurisdiction keeps its data, and the object itself, in the EU.
export const usersOf = (env) => env.USERS.jurisdiction('eu').getByName('users');

// Is this GitHub number on the block list? BLOCKED_GITHUB_IDS (a Worker secret, numbers separated by commas) is part of the Worker
// itself, so a block does not depend on the users' database. An entry that is not a number blocks nobody, so it is logged.
export function onBlockList(id, env) {
  const list = String(env.BLOCKED_GITHUB_IDS || '').split(/[\s,]+/).filter(Boolean);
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
export const PERSONAL_TABLES = [['identities', 'user_id'], ['users', 'id']];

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

const forgetOld = (db, now) => db.batch(['used_tokens', 'recent_deletes'].map((t) => db.prepare(`DELETE FROM ${t} WHERE at <= ?`).bind(now - HOUR)));

// What login keeps about the person with this GitHub id.
export async function readPerson(db, githubId) {
  const user = await find(db, 'github', String(githubId));
  if (!user) return { user: null };
  const { created } = await db.prepare('SELECT created FROM users WHERE id = ?').bind(user.id).first();
  const { results } = await db.prepare('SELECT provider, subject, handle, created FROM identities WHERE user_id = ?').bind(user.id).all();
  return {
    user: { id: user.id, name: user.name, state: user.state, made: new Date(created).toISOString(), last_sign_in: user.last_day },
    ways_to_sign_in: results.map((i) => ({ provider: i.provider, id: i.subject, name: i.handle, added: new Date(i.created).toISOString() })),
  };
}

export async function deletePerson(db, githubId) {
  const user = await find(db, 'github', String(githubId));
  if (user) await db.batch(PERSONAL_TABLES.map(([table, column]) => db.prepare(`DELETE FROM ${table} WHERE ${column} = ?`).bind(user.id)));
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
