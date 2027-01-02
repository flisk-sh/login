// The sites that a person opened with Flisk Login (flisk-sh/connectors ADR 0138): one row for each sign-in to a site, so that it can be
// ended. And the codes of ADR 0140, which a site changes for such a row. Only hashes are kept.
export const SITE_DAYS = 30;
export const CODE_SECONDS = 60;
const DAY = 86400_000;

const newSid = () => `sid_${[...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;

export const forgetOldSites = (db, now) => ['codes', 'site_sessions'].map((t) => db.prepare(`DELETE FROM ${t} WHERE expires <= ?`).bind(now));

export const addCode = (db, c, now) => db.prepare('INSERT INTO codes (code_hash, user_id, redirect_uri, challenge, nonce, github, signed_in, expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
  .bind(c.hash, c.userId, c.redirectUri, c.challenge, c.nonce, c.github, c.signedIn, now + CODE_SECONDS * 1000).run();

// The code is gone after the first try, right or wrong. null when it was not good; else the new session of the site.
export async function useCode(db, hash, { challenge, site, redirectUri, tokenHash }, now) {
  const code = await db.prepare('DELETE FROM codes WHERE code_hash = ? RETURNING *').bind(hash).first();
  if (!code || code.expires <= now || code.challenge !== challenge || code.redirect_uri !== redirectUri || new URL(code.redirect_uri).origin !== site) return null;
  const user = await db.prepare("SELECT name FROM users WHERE id = ? AND state = 'active'").bind(code.user_id).first();
  if (!user) return null;
  const made = { sid: newSid(), userId: code.user_id, signedIn: code.signed_in, expires: now + SITE_DAYS * DAY };
  await db.prepare('INSERT INTO site_sessions (token_hash, sid, user_id, site, signed_in, created, expires) VALUES (?, ?, ?, ?, ?, ?, ?)').bind(tokenHash, made.sid, made.userId, site, made.signedIn, now, made.expires).run();
  return { ...made, name: user.name, nonce: code.nonce, github: code.github };
}

// The open session behind a site's token, or null. A blocked user has none.
export const siteSession = (db, tokenHash, now) => db.prepare(`SELECT s.sid, s.user_id AS userId, s.site, s.signed_in AS signedIn, s.expires, i.subject AS githubId FROM site_sessions s
  JOIN users u ON u.id = s.user_id LEFT JOIN identities i ON i.user_id = u.id AND i.provider = 'github' WHERE s.token_hash = ? AND s.expires > ? AND u.state = 'active'`).bind(tokenHash, now).first();

export const endSiteSession = (db, tokenHash, site) => db.prepare('DELETE FROM site_sessions WHERE token_hash = ? AND site = ?').bind(tokenHash, site).run();
