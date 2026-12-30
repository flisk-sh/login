// How login answers other Flisk services about teams (flisk-sh/connectors ADR 0176). Each call is signed for one person and one
// action (ADR 0129), and the person is the GitHub number in the token, never something in the request.
//
//   GET  /teams              team_list    { teams: [{ id, name, role }], invites: [{ id, name, role, expires }] }
//   GET  /teams/<team id>    team_read    one team: its members, and for an admin its invitations and what changed
//   POST /teams/<team id>    team_change  { do, name, github_id, role } -> { done: true }. do: invite, uninvite, role, remove, leave, accept, decline
import * as jwt from './service-jwt.js';
import { DOES, ROLES } from './teams.js';
import { onBlockList, usersOf } from './users.js';

// Analytics only asks whose things a person may see. Only account, where the person presses, reads and changes a team.
export const TEAM_CALLERS = {
  account: { actions: ['team_list', 'team_read', 'team_change'], why: ['person'] },
  analytics: { actions: ['team_list'], why: ['person'] },
};
const TEAM = /^\/teams\/(team_[0-9a-f]{32})$/;
const GITHUB_NAME = /^[A-Za-z0-9-]{1,39}$/;
const json = (body, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } });
const refuse = (status, code, error) => json({ error, code }, status);
const isNumber = (id) => Number.isSafeInteger(id) && id > 0;

const actionOf = (method, path) => (path === '/teams' ? { GET: 'team_list' }[method] : TEAM.test(path) ? { GET: 'team_read', POST: 'team_change' }[method] : undefined);

// What an admin typed or pressed, checked. { change }, or { bad } with what to say.
async function changeIn(req, findName) {
  const body = await req.json().catch(() => null);
  const change = { do: body?.do };
  if (!DOES.includes(change.do)) return { bad: refuse(400, 'bad_change', `do must be one of ${DOES.join(', ')}.`) };
  if (change.do === 'invite' || change.do === 'role') {
    if (!ROLES.includes(body.role)) return { bad: refuse(400, 'bad_role', 'The role must be member or admin.') };
    change.role = body.role;
  }
  if (change.do === 'invite') {
    const name = String(body.name ?? '').trim().replace(/^@/, '');
    if (!GITHUB_NAME.test(name)) return { bad: refuse(400, 'bad_name', 'That is not a GitHub name.') };
    const gh = await findName(name);
    if (gh.error === 'not_admin') return { bad: refuse(403, 'not_admin', 'Only an admin of the team can do that.') };
    if (gh.error === 'no_team') return { bad: refuse(404, 'team_not_found', 'You are not in that team.') };
    if (gh.error) return { bad: gh.error === 404 ? refuse(404, 'no_such_person', 'GitHub knows nobody with that name.') : refuse(502, 'github', 'GitHub did not answer. Try again.') };
    return { change: { ...change, github_id: gh.id, name: gh.login } };
  }
  if (change.do === 'uninvite' || change.do === 'role' || change.do === 'remove') {
    if (!isNumber(body.github_id)) return { bad: refuse(400, 'bad_person', 'Say who, with the GitHub number.') };
    change.github_id = body.github_id;
  }
  return { change };
}

// The answer to /teams, or null for every other path. findName(name) asks GitHub: { id, login }, or { error: status }.
export async function teamRoutes(req, env, { now, findName }) {
  const path = new URL(req.url).pathname;
  if (path !== '/teams' && !path.startsWith('/teams/')) return null;
  const action = actionOf(req.method, path);
  if (!action) return refuse(404, 'not_found', 'There is nothing here.');
  let who;
  try {
    const token = jwt.serviceJwtOf(req);
    if (!token) return refuse(401, 'no_token', 'Only Flisk services can ask this. Your teams are on account.flisk.si/teams.');
    who = await jwt.verifyServiceJwt(token, { callers: jwt.callersWithKeys(TEAM_CALLERS, env), aud: env.PUBLIC_ORIGIN, action, now: now / 1000 });
  } catch (err) {
    if (!(err instanceof jwt.ServiceJwtError)) throw err;
    console.warn(JSON.stringify({ teams: 'refused', reason: err.reason }));
    return refuse(401, 'token', 'This token is not accepted here.');
  }
  if (!who.githubId) return refuse(403, 'no_github_id', 'The token does not say the GitHub id.');
  const blocked = onBlockList(who.githubId, env);
  if (action === 'team_list') return json(blocked ? { teams: [], invites: [] } : await usersOf(env).teamsOf(who.githubId, now, env.FIRST_TEAM_ADMIN));
  const teamId = TEAM.exec(path)[1];
  if (blocked) return refuse(404, 'team_not_found', 'You are not in that team.');
  if (action === 'team_read') {
    const team = await usersOf(env).teamAt(who.githubId, teamId, now);
    return team ? json({ team }) : refuse(404, 'team_not_found', 'You are not in that team.');
  }
  // An invitation asks GitHub who has a name, with login's own quota. So the token is used up, and the role is looked at, before that.
  if (!(await usersOf(env).firstUse(who.jti, now))) return refuse(401, 'used', 'This token was used before.');
  const { change, bad } = await changeIn(req, async (name) => {
    const role = (await usersOf(env).teamAt(who.githubId, teamId, now))?.role;
    return role === 'admin' ? findName(name) : { error: role ? 'not_admin' : 'no_team' };
  });
  if (bad) return bad;
  const done = await usersOf(env).changeTeam(who.githubId, teamId, change, now);
  return done.done ? json(done) : refuse(done.status, done.code, done.error);
}
