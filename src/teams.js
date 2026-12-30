// Teams (flisk-sh/connectors ADR 0176): who is in a team, and with which role. A person is found by GitHub's number, as in users.js.
// Every rule that must hold is in the statement that writes, so two presses at the same moment cannot break it.
export const ROLES = ['member', 'admin'];
export const INVITE_DAYS = 14;
export const CHANGES_DAYS = 90;
export const MOST_PEOPLE = 100; // in one team, open invitations included
const DAY = 86400_000;

const newTeamId = () => `team_${[...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('')}`;
const iso = (ms) => new Date(ms).toISOString();
const no = (status, code, error) => ({ status, code, error });
const NOT_FOUND = no(404, 'team_not_found', 'You are not in that team.');
const LAST_ADMIN = no(409, 'last_admin', 'A team always has an admin. Make someone else an admin first.');

// A blocked user is in no team, whatever the rows say.
const userOf = (db, githubId) => db.prepare("SELECT u.id, i.handle FROM identities i JOIN users u ON u.id = i.user_id WHERE i.provider = 'github' AND i.subject = ? AND u.state = 'active'").bind(String(githubId)).first();
const roleOf = async (db, teamId, userId) => (await db.prepare('SELECT role FROM team_members WHERE team_id = ? AND user_id = ?').bind(teamId, userId).first())?.role;
const isAdmin = 'EXISTS (SELECT 1 FROM team_members WHERE team_id = ?1 AND user_id = ?2 AND role = \'admin\')';

// Run at every sign-in and every change.
export const forgetOldTeams = (db, now) => [
  db.prepare('DELETE FROM team_invites WHERE expires <= ?').bind(now),
  db.prepare('DELETE FROM team_changes WHERE at <= ?').bind(now - CHANGES_DAYS * DAY),
];
// `subject` is the GitHub number of the person it was done to.
const record = (db, teamId, userId, what, subject, name, role, now) => db.prepare('INSERT INTO team_changes (team_id, at, user_id, what, subject, name, role) VALUES (?, ?, ?, ?, ?, ?, ?)').bind(teamId, now, userId, what, String(subject), name ?? null, role ?? null).run();
const handleOf = async (db, teamId, subject) => (await db.prepare("SELECT handle FROM identities WHERE provider = 'github' AND subject = ?").bind(subject).first())?.handle
  ?? (await db.prepare("SELECT handle FROM team_invites WHERE team_id = ? AND provider = 'github' AND subject = ?").bind(teamId, subject).first())?.handle;

// The first team. Nobody can make another one yet (ADR 0176, part 5).
async function firstTeam(db, userId, now) {
  const id = newTeamId();
  await db.batch([
    db.prepare("INSERT INTO teams (id, name, created) SELECT ?, 'Flisk', ? WHERE NOT EXISTS (SELECT 1 FROM teams)").bind(id, now),
    db.prepare("INSERT INTO team_members (team_id, user_id, role, added_by, created) SELECT id, ?2, 'admin', ?2, ?3 FROM teams WHERE id = ?1").bind(id, userId, now),
  ]);
}

// The teams of one person, and the invitations that wait for their yes. `firstAdmin` is the GitHub number that gets the first team.
export async function teamsOf(db, githubId, now, firstAdmin = '') {
  const user = await userOf(db, githubId);
  if (!user) return { teams: [], invites: [] };
  if (String(githubId) === String(firstAdmin)) await firstTeam(db, user.id, now);
  const { results: teams } = await db.prepare('SELECT t.id, t.name, m.role FROM team_members m JOIN teams t ON t.id = m.team_id WHERE m.user_id = ? ORDER BY m.created, t.id').bind(user.id).all();
  const { results: invites } = await db.prepare("SELECT t.id, t.name, i.role, i.expires FROM team_invites i JOIN teams t ON t.id = i.team_id WHERE i.provider = 'github' AND i.subject = ? AND i.expires > ? ORDER BY i.expires, t.id").bind(String(githubId), now).all();
  return { teams, invites: invites.map((i) => ({ ...i, expires: iso(i.expires) })) };
}

// One team, for the people in it. Only an admin sees the invitations and what changed. null when the person is not in it.
export async function teamAt(db, githubId, teamId, now) {
  const user = await userOf(db, githubId);
  const role = user && (await roleOf(db, teamId, user.id));
  if (!role) return null;
  const { id, name } = await db.prepare('SELECT id, name FROM teams WHERE id = ?').bind(teamId).first();
  const { results: members } = await db.prepare("SELECT i.subject, i.handle, m.role, m.created FROM team_members m JOIN identities i ON i.user_id = m.user_id AND i.provider = 'github' WHERE m.team_id = ? ORDER BY m.created, i.handle").bind(teamId).all();
  const team = { id, name, role, members: members.map((m) => ({ github_id: Number(m.subject), name: m.handle, role: m.role, since: iso(m.created) })) };
  if (role !== 'admin') return team;
  const { results: invites } = await db.prepare("SELECT subject, handle, role, expires FROM team_invites WHERE team_id = ? AND provider = 'github' AND expires > ? ORDER BY expires, handle").bind(teamId, now).all();
  const { results: changes } = await db.prepare(`SELECT c.at, c.what, c.role, c.subject, c.name, who.handle AS by_name FROM team_changes c
    LEFT JOIN identities who ON who.user_id = c.user_id AND who.provider = 'github'
    WHERE c.team_id = ? AND c.at > ? ORDER BY c.at DESC, c.rowid DESC LIMIT 100`).bind(teamId, now - CHANGES_DAYS * DAY).all();
  return {
    ...team,
    invites: invites.map((i) => ({ github_id: Number(i.subject), name: i.handle, role: i.role, expires: iso(i.expires) })),
    changes: changes.map((c) => ({ at: iso(c.at), by: c.by_name, what: c.what, github_id: Number(c.subject), name: c.name, role: c.role })),
  };
}

// What one person does to one team. `change` is { do, github_id, name, role }: whom it is about, by GitHub's number. The name is only
// for showing an invitation. Answers { done: true }, or { status, code, error } when nothing was changed.
export async function changeTeam(db, githubId, teamId, change, now, blocked = []) {
  await db.batch(forgetOldTeams(db, now));
  const user = await userOf(db, githubId);
  if (!user) return NOT_FOUND;
  const act = Object.hasOwn(ACTS, change.do) ? ACTS[change.do] : null;
  if (!act) return no(400, 'bad_change', 'That is not something you can do to a team.');
  const role = await roleOf(db, teamId, user.id);
  if (!act.invited && !role) return NOT_FOUND;
  if (act.admin && role !== 'admin') return no(403, 'not_admin', 'Only an admin of the team can do that.');
  const about = act.admin ? change.github_id : githubId;
  const name = change.name ?? (await handleOf(db, teamId, String(about)));
  const failed = await act.run(db, { teamId, user, about: String(about), change, now, blocked: JSON.stringify(blocked.map(String)) });
  if (failed) return failed.unchanged ? { done: true } : failed;
  await record(db, teamId, user.id, change.do, about, name, change.role, now);
  return { done: true };
}

// An admin who can act: not blocked, neither in the database nor by the block list (`list` is its numbers as JSON).
const acting = (list) => `EXISTS (SELECT 1 FROM users u JOIN identities g ON g.user_id = u.id AND g.provider = 'github' WHERE u.id = o.user_id AND u.state = 'active' AND g.subject NOT IN (SELECT value FROM json_each(${list})))`;
// The last admin stays one: the statement itself looks for another admin.
const otherAdmin = (list) => `(role <> 'admin' OR EXISTS (SELECT 1 FROM team_members o WHERE o.team_id = team_members.team_id AND o.user_id <> team_members.user_id AND o.role = 'admin' AND ${acting(list)}))`;
// Invitations of somebody who is no admin any more end with that: they could otherwise let themselves back in.
const uninviteAll = (db, teamId, userId) => db.prepare('DELETE FROM team_invites WHERE team_id = ? AND invited_by = ?').bind(teamId, userId).run();
const memberId = async (db, teamId, subject) => (await db.prepare("SELECT m.user_id FROM team_members m JOIN identities i ON i.user_id = m.user_id AND i.provider = 'github' WHERE m.team_id = ? AND i.subject = ?").bind(teamId, subject).first())?.user_id;
async function takeOut(db, teamId, userId, by, blocked) {
  if (!(await db.prepare(`DELETE FROM team_members WHERE team_id = ?1 AND user_id = ?3 AND ${otherAdmin('?4')} AND (?2 = ?3 OR ${isAdmin}) RETURNING user_id`).bind(teamId, by, userId, blocked).first())) return LAST_ADMIN;
  await uninviteAll(db, teamId, userId);
  return null;
}

const ACTS = {
  invite: {
    admin: true,
    async run(db, { teamId, user, about, change, now }) {
      if (await memberId(db, teamId, about)) return no(409, 'already_member', 'That person is in the team already.');
      const made = await db.prepare(`INSERT INTO team_invites (team_id, provider, subject, handle, role, invited_by, expires) SELECT ?1, 'github', ?3, ?4, ?5, ?2, ?6
        WHERE ${isAdmin} AND (SELECT COUNT(*) FROM team_members WHERE team_id = ?1) + (SELECT COUNT(*) FROM team_invites WHERE team_id = ?1 AND subject <> ?3) < ?7
        ON CONFLICT(team_id, provider, subject) DO UPDATE SET handle = excluded.handle, role = excluded.role, invited_by = excluded.invited_by, expires = excluded.expires RETURNING subject`)
        .bind(teamId, user.id, about, change.name, change.role, now + INVITE_DAYS * DAY, MOST_PEOPLE).first();
      return made ? null : no(409, 'team_full', `A team can have ${MOST_PEOPLE} people, open invitations included.`);
    },
  },
  uninvite: {
    admin: true,
    run: async (db, { teamId, about }) => ((await db.prepare("DELETE FROM team_invites WHERE team_id = ? AND provider = 'github' AND subject = ? RETURNING subject").bind(teamId, about).first()) ? null : no(404, 'no_invite', 'That invitation is not there any more.')),
  },
  role: {
    admin: true,
    async run(db, { teamId, user, about, change, blocked }) {
      const id = await memberId(db, teamId, about);
      if (!id) return no(404, 'not_member', 'That person is not in the team.');
      if ((await roleOf(db, teamId, id)) === change.role) return { unchanged: true };
      if (!(await db.prepare(`UPDATE team_members SET role = ?4 WHERE team_id = ?1 AND user_id = ?3 AND (?4 = 'admin' OR ${otherAdmin('?5')}) AND ${isAdmin} RETURNING user_id`).bind(teamId, user.id, id, change.role, blocked).first())) return LAST_ADMIN;
      if (change.role !== 'admin') await uninviteAll(db, teamId, id);
      return null;
    },
  },
  remove: {
    admin: true,
    async run(db, { teamId, user, about, blocked }) {
      const id = await memberId(db, teamId, about);
      return id ? takeOut(db, teamId, id, user.id, blocked) : no(404, 'not_member', 'That person is not in the team.');
    },
  },
  leave: { run: (db, { teamId, user, blocked }) => takeOut(db, teamId, user.id, user.id, blocked) },
  accept: {
    invited: true,
    async run(db, { teamId, user, about, change, now }) {
      const invite = await db.prepare(`DELETE FROM team_invites WHERE team_id = ?1 AND provider = 'github' AND subject = ?2 AND expires > ?3
        AND EXISTS (SELECT 1 FROM team_members m WHERE m.team_id = ?1 AND m.user_id = team_invites.invited_by AND m.role = 'admin') RETURNING role, invited_by`).bind(teamId, about, now).first();
      if (!invite) return no(404, 'no_invite', 'That invitation is not there any more. Ask an admin of the team for a new one.');
      await db.prepare('INSERT INTO team_members (team_id, user_id, role, added_by, created) VALUES (?, ?, ?, ?, ?) ON CONFLICT(team_id, user_id) DO NOTHING').bind(teamId, user.id, invite.role, invite.invited_by, now).run();
      change.role = invite.role; // for the record
      return null;
    },
  },
  decline: {
    invited: true,
    run: async (db, { teamId, about }) => ((await db.prepare("DELETE FROM team_invites WHERE team_id = ? AND provider = 'github' AND subject = ? RETURNING subject").bind(teamId, about).first()) ? null : no(404, 'no_invite', 'That invitation is not there any more.')),
  },
};
export const DOES = Object.keys(ACTS);

// What login keeps about one person because of teams, for a copy of their data. {} when there is nothing.
export async function teamRows(db, githubId, userId) {
  const nameOf = "(SELECT handle FROM identities WHERE provider = 'github' AND user_id = ";
  const { results: teams } = userId ? await db.prepare(`SELECT t.name, m.role, m.created, ${nameOf}m.added_by) AS by_name FROM team_members m JOIN teams t ON t.id = m.team_id WHERE m.user_id = ? ORDER BY m.created`).bind(userId).all() : { results: [] };
  const { results: invites } = await db.prepare(`SELECT t.name, i.handle, i.role, i.expires, ${nameOf}i.invited_by) AS by_name FROM team_invites i JOIN teams t ON t.id = i.team_id WHERE i.provider = 'github' AND i.subject = ?`).bind(String(githubId)).all();
  const { results: changes } = await db.prepare(`SELECT t.name AS team, c.at, c.what, c.role, c.user_id, c.name, ${nameOf}c.user_id) AS by_name FROM team_changes c JOIN teams t ON t.id = c.team_id WHERE c.user_id = ? OR c.subject = ? ORDER BY c.at`).bind(userId ?? '', String(githubId)).all();
  return {
    ...(teams.length && { teams: teams.map((t) => ({ name: t.name, role: t.role, since: iso(t.created), added_by: t.by_name })) }),
    ...(invites.length && { team_invitations: invites.map((i) => ({ team: i.name, role: i.role, your_name: i.handle, invited_by: i.by_name, until: iso(i.expires) })) }),
    ...(changes.length && { team_changes: changes.map((c) => ({ team: c.team, at: iso(c.at), what: c.what, role: c.role, by: c.by_name, about: c.name, by_you: Boolean(userId) && c.user_id === userId })) }),
  };
}

// The teams where this person is the only admin and other people are in it. They name another admin before they are deleted.
export const onlyAdminOf = async (db, userId, blocked = []) => (await db.prepare(`SELECT t.name FROM team_members m JOIN teams t ON t.id = m.team_id WHERE m.user_id = ?1 AND m.role = 'admin'
  AND EXISTS (SELECT 1 FROM team_members x WHERE x.team_id = m.team_id AND x.user_id <> ?1)
  AND NOT EXISTS (SELECT 1 FROM team_members o WHERE o.team_id = m.team_id AND o.user_id <> ?1 AND o.role = 'admin' AND ${acting('?2')})`).bind(userId, JSON.stringify(blocked.map(String))).all()).results.map((t) => t.name);

// A team where this person is the only one goes with them.
const ALONE = 'SELECT team_id FROM team_members WHERE user_id = ?1 AND team_id NOT IN (SELECT team_id FROM team_members WHERE user_id <> ?1)';

// What a deletion takes besides the rows with the person's user id: their own team, what names them by GitHub's number, the
// invitations they sent, and their id where they added somebody.
export const forgetInTeams = (db, githubId, userId) => [
  db.prepare("DELETE FROM team_invites WHERE provider = 'github' AND subject = ?").bind(String(githubId)),
  db.prepare('DELETE FROM team_changes WHERE subject = ?').bind(String(githubId)),
  ...(userId ? [
    ...['team_invites', 'team_changes'].map((t) => db.prepare(`DELETE FROM ${t} WHERE team_id IN (${ALONE})`).bind(userId)),
    db.prepare(`DELETE FROM teams WHERE id IN (${ALONE})`).bind(userId),
    db.prepare('DELETE FROM team_invites WHERE invited_by = ?').bind(userId),
    db.prepare("UPDATE team_members SET added_by = '' WHERE added_by = ?").bind(userId),
  ] : []),
];
