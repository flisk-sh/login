// The users of Flisk, in one Durable Object with its own SQLite, in the EU (flisk-sh/connectors ADR 0144). Only this Worker
// can call it. The rules are in users.js.
import { DurableObject } from 'cloudflare:workers';
import { SCHEMA } from './schema.js';
import { addCode, endSiteSession, siteSession, useCode } from './site-sessions.js';
import { changeTeam, teamAt, teamsOf } from './teams.js';
import { accountsOf, blockList, countDelete, deletePerson, endSessions, endUsers, firstUse, readPerson, recentDeletes, signInAt, sqlDb, userAt } from './users.js';

export class Users extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.storage.sql.exec(SCHEMA);
    this.db = sqlDb(ctx.storage);
  }
  userAt(who, now) { return userAt(this.db, who, now); }
  signInAt(who, browser, now) { return signInAt(this.db, who, browser, now); }
  accountsOf(hashes, now) { return accountsOf(this.db, hashes, now); }
  endSessions(hashes) { return endSessions(this.db, hashes); }
  endUsers(ids) { return endUsers(this.db, ids); }
  addCode(code, now) { return addCode(this.db, code, now); }
  useCode(hash, asked, now) { return useCode(this.db, hash, asked, now); }
  siteSession(tokenHash, now) { return siteSession(this.db, tokenHash, now); }
  endSiteSession(tokenHash, site) { return endSiteSession(this.db, tokenHash, site); }
  readPerson(githubId) { return readPerson(this.db, githubId); }
  deletePerson(githubId) { return deletePerson(this.db, githubId, blockList(this.env)); }
  teamsOf(githubId, now, firstAdmin) { return teamsOf(this.db, githubId, now, firstAdmin); }
  teamAt(githubId, teamId, now) { return teamAt(this.db, githubId, teamId, now); }
  changeTeam(githubId, teamId, change, now) { return changeTeam(this.db, githubId, teamId, change, now, blockList(this.env)); }
  firstUse(jti, now) { return firstUse(this.db, jti, now); }
  recentDeletes(now) { return recentDeletes(this.db, now); }
  countDelete(githubId, now) { return countDelete(this.db, githubId, now); }
}
