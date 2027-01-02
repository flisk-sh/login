// Accounts without GitHub (flisk-sh/connectors ADR 0163): a Flisk account, proved with a passkey, and an agent account, which its
// owner opens. A Flisk account is `pending` until it has a second passkey or saved recovery codes: until then no site gets it, and
// after a day it is deleted.
import { deleteUser, forgetOld, MOST_AGENTS, newId, startSession } from './users.js';

const MINUTE = 60_000;
const DAY = 86400_000;
export const CODES = 10;
export const MOST_PASSKEYS = 10;
export const OPENS_DAYS = 90;

// A name is only for showing. Letters, digits and a few signs: no "@", so that nobody looks like the owner of an address that they did
// not prove, and nothing invisible.
const NAME = /^[\p{L}\p{N}][\p{L}\p{M}\p{N} ._'’-]{0,39}$/u;
export function cleanName(value) {
  const name = String(value ?? '').normalize('NFC').trim().replace(/ +/g, ' ');
  return NAME.test(name) ? name : null;
}

const day = (now) => new Date(now).toISOString().slice(0, 10);

// what: signin, make or add. A challenge works once, for five minutes, in the browser that asked (`browser` is its sign-in, or the
// hash of its session for add).
export const addChallenge = (db, c, now) => db.batch([
  db.prepare('DELETE FROM challenges WHERE expires <= ?').bind(now),
  db.prepare('INSERT INTO challenges (challenge, what, user_id, name, browser, expires) VALUES (?, ?, ?, ?, ?, ?)').bind(c.challenge, c.what, c.userId, c.name, c.browser, now + 5 * MINUTE),
]);
export const useChallenge = (db, challenge, { what, browser }, now) => db.prepare('DELETE FROM challenges WHERE challenge = ? AND what = ? AND browser = ? AND expires > ? RETURNING user_id AS userId, name').bind(challenge, what, browser, now).first();

export const passkeyAt = (db, id) => db.prepare('SELECT p.user_id AS userId, p.public_key AS publicKey, p.alg, u.state, u.name FROM passkeys p JOIN users u ON u.id = p.user_id WHERE p.id = ?').bind(id).first();
export const passkeyIds = async (db, userId) => (await db.prepare('SELECT id FROM passkeys WHERE user_id = ?').bind(userId).all()).results.map((r) => r.id);

// A new Flisk account with its first passkey, signed in in this browser. Answers as signInAt, or null when the passkey is known already.
export async function makeAccount(db, { userId, name, key }, browser, now) {
  const [made] = await db.batch([
    db.prepare('INSERT INTO passkeys (id, user_id, public_key, alg, created) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO NOTHING RETURNING id').bind(key.id, userId, key.publicKey, key.alg, now),
    db.prepare("INSERT INTO users (id, name, state, created, last_day) SELECT ?1, ?2, 'pending', ?3, ?4 WHERE EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?1)").bind(userId, name, now, day(now)),
  ]);
  return made.length ? startSession(db, { id: userId, state: 'pending' }, browser, now) : null;
}

// Somebody proved with a passkey or a recovery code who they are. Answers as signInAt.
async function signInUser(db, userId, browser, now) {
  await forgetOld(db, now);
  const user = await db.prepare('SELECT id, state FROM users WHERE id = ?').bind(userId).first();
  if (!user || user.state === 'blocked') return user;
  await db.prepare('UPDATE users SET last_day = ? WHERE id = ?').bind(day(now), userId).run();
  return startSession(db, user, browser, now);
}
export const signInWithPasskey = (db, id, browser, now) => passkeyAt(db, id).then((key) => (key ? signInUser(db, key.userId, browser, now) : null));
export async function signInWithCode(db, hash, browser, now) {
  const code = await db.prepare('DELETE FROM recovery_codes WHERE code_hash = ? RETURNING user_id AS userId').bind(hash).first();
  return code ? signInUser(db, code.userId, browser, now) : null;
}

const ready = (db, userId) => db.prepare("UPDATE users SET state = 'active' WHERE id = ? AND state = 'pending'").bind(userId);
// Only a user who signs in with a passkey gets another one: GitHub and Google guard the others.
export async function addPasskey(db, userId, key, now) {
  const made = await db.prepare(`INSERT INTO passkeys (id, user_id, public_key, alg, created) SELECT ?1, ?2, ?3, ?4, ?5
    WHERE (SELECT COUNT(*) FROM passkeys WHERE user_id = ?2) BETWEEN 1 AND ${MOST_PASSKEYS - 1} ON CONFLICT(id) DO NOTHING RETURNING id`).bind(key.id, userId, key.publicKey, key.alg, now).first();
  if (made) await ready(db, userId).run();
  return !!made;
}
// The last passkey stays, whatever two presses at the same moment do. Somebody who removes one may have lost the device, so the account
// is signed out everywhere but in this browser (`here` is the hash of its session).
export async function removePasskey(db, userId, id, here) {
  const gone = await db.prepare('DELETE FROM passkeys WHERE id = ?2 AND user_id = ?1 AND (SELECT COUNT(*) FROM passkeys WHERE user_id = ?1) > 1 RETURNING id').bind(userId, id).first();
  if (!gone) return false;
  await db.batch([
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?').bind(userId, here),
    ...['site_sessions', 'codes'].map((t) => db.prepare(`DELETE FROM ${t} WHERE user_id = ?1 OR user_id IN (SELECT user_id FROM agents WHERE owner_id = ?1)`).bind(userId)),
  ]);
  return true;
}

// New codes take the place of the old ones. They count once the person says that they saved them (codesSaved).
export const setCodes = (db, userId, hashes, now) => db.batch([
  db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').bind(userId),
  ...hashes.map((h) => db.prepare('INSERT INTO recovery_codes (code_hash, user_id, created) SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM passkeys WHERE user_id = ?2)').bind(h, userId, now)),
]);
export async function codesSaved(db, userId) {
  if (await db.prepare('SELECT 1 FROM recovery_codes WHERE user_id = ?').bind(userId).first()) await ready(db, userId).run();
}

// An agent account. An agent cannot own one, and a user who is not ready or blocked neither.
export async function addAgent(db, ownerId, name, now) {
  const id = newId();
  const [made] = await db.batch([
    db.prepare(`INSERT INTO agents (user_id, owner_id, created) SELECT ?1, ?2, ?3 WHERE EXISTS (SELECT 1 FROM users WHERE id = ?2 AND state = 'active')
      AND NOT EXISTS (SELECT 1 FROM agents WHERE user_id = ?2) AND (SELECT COUNT(*) FROM agents WHERE owner_id = ?2) < ${MOST_AGENTS} RETURNING user_id`).bind(id, ownerId, now),
    db.prepare("INSERT INTO users (id, name, state, created, last_day) SELECT ?1, ?2, 'active', ?3, ?4 WHERE EXISTS (SELECT 1 FROM agents WHERE user_id = ?1)").bind(id, name, now, day(now)),
  ]);
  return made.length ? id : null;
}
export async function removeAgent(db, ownerId, agentId) {
  // A blocked agent stays: with a new one in its place the block would be worth nothing.
  if (!(await db.prepare("SELECT 1 FROM agents a JOIN users u ON u.id = a.user_id WHERE a.user_id = ? AND a.owner_id = ? AND u.state <> 'blocked'").bind(agentId, ownerId).first())) return false;
  await deleteUser(db, agentId);
  return true;
}
// Who opened an agent account, where and when. Its owner sees it.
export const agentOpened = (db, agentId, site, now) => db.batch([
  db.prepare('INSERT INTO agent_opens (user_id, site, at) VALUES (?, ?, ?)').bind(agentId, site, now),
  db.prepare('UPDATE users SET last_day = ? WHERE id = ?').bind(day(now), agentId),
]);

// What login.flisk.si/manage shows about one user.
export async function manageAt(db, userId) {
  const passkeys = (await db.prepare('SELECT id, created FROM passkeys WHERE user_id = ? ORDER BY created, id').bind(userId).all()).results;
  const codes = (await db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ?').bind(userId).first()).n;
  const agents = (await db.prepare('SELECT a.user_id AS id, u.name, u.state FROM agents a JOIN users u ON u.id = a.user_id WHERE a.owner_id = ? ORDER BY a.created, a.user_id').bind(userId).all()).results;
  const opens = (await db.prepare('SELECT u.name, o.site, o.at FROM agent_opens o JOIN agents a ON a.user_id = o.user_id JOIN users u ON u.id = o.user_id WHERE a.owner_id = ? ORDER BY o.at DESC, o.rowid DESC LIMIT 10').bind(userId).all()).results;
  return { passkeys, codes, agents, opens };
}

export async function forgetOldAccounts(db, now) {
  await db.batch([
    db.prepare('DELETE FROM challenges WHERE expires <= ?').bind(now),
    db.prepare('DELETE FROM agent_opens WHERE at <= ?').bind(now - OPENS_DAYS * DAY),
  ]);
  const { results } = await db.prepare("SELECT id FROM users WHERE state = 'pending' AND created <= ?").bind(now - DAY).all();
  for (const { id } of results) await deleteUser(db, id);
}
