// How login answers account.flisk.si when a person downloads or deletes their data (flisk-sh/connectors ADR 0136). The rules of
// the two calls are in person-data.js, which is shared. Account asks login last: after it, nobody knows who the person was.
import { CALLERS, personData } from './person-data.js';
import * as jwt from './service-jwt.js';
import { TEAM_CALLERS } from './team-routes.js';
import { onBlockList, usersOf } from './users.js';

const BACKUP_DAYS = 30;

// The answer to /person-data and /fs1/check, or null for every other path.
export async function personRoutes(req, env, now) {
  const origin = env.PUBLIC_ORIGIN;
  // flisk-sh/secrets tests a new key of a caller here, before the caller gets it.
  if (req.method === 'GET' && new URL(req.url).pathname === '/fs1/check') {
    const callers = jwt.callersWithKeys(Object.fromEntries(Object.keys({ ...CALLERS, ...TEAM_CALLERS }).map((caller) => [caller, { actions: ['check'], why: ['cleanup'] }])), env);
    const good = await (async () => jwt.verifyServiceJwt(jwt.serviceJwtOf(req), { callers, aud: origin, action: 'check', now: now / 1000 }))().then(() => true, () => false);
    return new Response(null, { status: good ? 204 : 401, headers: { 'cache-control': 'no-store' } });
  }
  return personData(req, {
    jwt, env, service: 'login', origin, now,
    read: async ({ githubId }) => ({ ...(await usersOf(env).readPerson(githubId)), ...(onBlockList(githubId, env) && { on_block_list: true }) }),
    async remove({ githubId }) {
      const kept = await usersOf(env).deletePerson(githubId);
      if (kept?.onlyAdmin) return { status: 'in_progress', stays: [{ what: 'Your Flisk user', why: `You are the only admin of the team ${kept.onlyAdmin.join(', ')}. Make somebody else an admin on account.flisk.si/teams, then try again.`, until: null }] };
      const block = onBlockList(githubId, env) ? [{ what: 'Your GitHub number on our block list', why: 'So that a deletion does not end a block. It goes when the block ends.', until: null }] : [];
      return { status: 'completed', stays: [...block, { what: "Copies in our provider's backups", why: 'They cannot be deleted one by one. They expire by themselves.', until: new Date(now + BACKUP_DAYS * 24 * 3600_000).toISOString().slice(0, 10) }] };
    },
    firstUse: ({ jti }) => usersOf(env).firstUse(jti, now),
    countDelete: ({ githubId }) => usersOf(env).countDelete(githubId, now),
    recent: () => usersOf(env).recentDeletes(now),
  });
}
