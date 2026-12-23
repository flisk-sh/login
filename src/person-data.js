// gel:shared person-data/person-data.js 9a416530
// GET and DELETE /person-data: a person downloads or deletes what one service keeps about them
// (flisk-sh/connectors ADR 0136). Every service that keeps something has a copy.
//
// The service passes what only it can know:
//   jwt                          the service token functions: import * as jwt from './service-jwt.js'
//   read({login, githubId})      -> everything it keeps about this person, as plain JSON, without any secret
//   remove({login, githubId})    -> {status: 'completed' | 'in_progress', stays: [{what, why, until}]}
//                                   stops what runs first; if that fails it throws and deletes nothing. Safe to run again.
//   firstUse({jti, exp})         -> true the first time it sees this token
//   countDelete({login, githubId}) -> how many people were deleted in the last hour, this one included. The same person
//                                   again (account asks until it is 'completed') counts once.
//   recent()                     -> the same number without adding anyone. GET /person-data?check=limit answers a stranger only
//                                   whether it is high, so GEL's "Many deletions watch" can tell the owner. It asks each service
//                                   itself: when account is in the wrong hands, account cannot hide it.
// read and remove must match the GitHub id they get to the id stored with the rows, never only the login.

export const PATH = '/person-data';
export const READ = 'person_read';
export const DELETE = 'person_delete';
// Only account may ask, and only because the person pressed the button there.
export const CALLERS = { account: { actions: [READ, DELETE], why: ['person'] } };
export const DELETES_PER_HOUR = 20;
export const MANY = 10; // from here on the owner is told, before anyone is refused

const ACTIONS = { GET: READ, DELETE };
const json = (body, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });
const refuse = (status, code, error) => json({ error, code }, status);
const log = (level, entry) => console[level](JSON.stringify(entry));

// A name that says its value is a secret. A date or a yes or no about a secret is fine: {has_key: true, key_added_at: "..."}.
const SECRET = /(^|_)(secret|password|passwd|token|api_?key|private_?key|key_enc|enc|ciphertext|refresh|credential)s?$/i;
const snake = (name) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
export function secretIn(value, at = '') {
  if (Array.isArray(value)) {
    for (const [i, v] of value.entries()) {
      const found = secretIn(v, `${at}[${i}]`);
      if (found) return found;
    }
    return null;
  }
  if (!value || typeof value !== 'object') return null;
  for (const [name, v] of Object.entries(value)) {
    const path = at ? `${at}.${name}` : name;
    if (SECRET.test(snake(name)) && (typeof v === 'string' ? v !== '' : v !== null && typeof v === 'object' && Object.keys(v).length)) return path;
    const found = secretIn(v, path);
    if (found) return found;
  }
  return null;
}

const isText = (v) => typeof v === 'string' && v !== '';
const isAnswer = (r) => ['completed', 'in_progress'].includes(r?.status) && Array.isArray(r.stays)
  && r.stays.every((s) => isText(s?.what) && isText(s.why) && (s.until === null || isText(s.until)));

// Answers the two calls. Returns null for every other path, so a service can put it first.
export async function personData(request, { jwt, env, service, origin, read, remove, firstUse, countDelete, recent, now = Date.now() }) {
  const url = new URL(request.url);
  if (url.pathname !== PATH) return null;
  if (recent && request.method === 'GET' && url.searchParams.get('check') === 'limit') return json({ service, many: (await recent()) >= MANY });
  const action = ACTIONS[request.method];
  if (!action) return refuse(405, 'method', 'Use GET or DELETE.');
  let who;
  try {
    const token = jwt.serviceJwtOf(request);
    if (!token) return refuse(401, 'no_token', 'Only account.flisk.si can ask this.');
    who = await jwt.verifyServiceJwt(token, { callers: jwt.callersWithKeys(CALLERS, env), aud: origin, action, now: Math.floor(now / 1000) });
  } catch (err) {
    if (!(err instanceof jwt.ServiceJwtError)) throw err;
    log('warn', { person_data: 'refused', reason: err.reason });
    return refuse(401, 'token', 'This token is not accepted here.');
  }
  // A name can pass to someone else. Without the id nobody can tell whose rows these are.
  if (!who.githubId) return refuse(403, 'no_github_id', 'The token does not say the GitHub id.');
  const person = { login: who.login, githubId: who.githubId };

  try {
    if (action === READ) {
      const data = await read(person);
      const secret = secretIn(data);
      if (secret) {
        log('error', { person_data: 'a secret in the answer', field: secret });
        return refuse(500, 'secret', 'The data could not be read.');
      }
      return json({ service, at: new Date(now).toISOString(), data });
    }
    if (!(await firstUse({ jti: who.jti, exp: who.exp }))) return refuse(401, 'used', 'This token was used before.');
    if ((await countDelete(person)) > DELETES_PER_HOUR) {
      log('error', { person_data: 'too many deletes in an hour', limit: DELETES_PER_HOUR });
      return refuse(429, 'too_many', 'Too many deletions in this hour. Try again later.');
    }
    const answer = await remove(person);
    if (!isAnswer(answer)) throw new Error('remove() gave no clear answer');
    log('log', { person_data: answer.status, jti: who.jti });
    return json({ service, at: new Date(now).toISOString(), status: answer.status, stays: answer.stays });
  } catch (err) {
    log('error', { person_data: 'failed', action, error: String(err?.message || err).replace(/[\r\n]+/g, ' ').slice(0, 200) });
    return refuse(502, 'failed', action === READ ? 'The data could not be read.' : 'Not everything could be stopped or deleted. Try again.');
  }
}
