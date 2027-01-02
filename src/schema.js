// login.flisk.si: who uses Flisk (flisk-sh/connectors ADR 0137). Users keeps these tables in its own SQLite (ADR 0144) and runs
// this when it starts, so CREATE ... IF NOT EXISTS only: a new column in a table that exists needs its own step.
// No email, no provider token, no address of a computer. Every table that holds a user id is in PERSONAL_TABLES (users.js).
export const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,           -- usr_ and 128 random bits. Never reused, says nothing about the person
  name TEXT NOT NULL,            -- shown on pages. Never used to find or allow anything
  state TEXT NOT NULL,           -- active, blocked, or pending: a Flisk account that has no second way in yet
  created INTEGER NOT NULL,      -- milliseconds
  last_day TEXT NOT NULL         -- the day of the last sign-in. 24 months later the user is deleted
);
CREATE TABLE IF NOT EXISTS identities (
  provider TEXT NOT NULL,        -- github or google
  subject TEXT NOT NULL,         -- the provider's own id: GitHub's number, Google's sub
  user_id TEXT NOT NULL,
  handle TEXT,                   -- the GitHub name now. NULL for Google
  created INTEGER NOT NULL,
  PRIMARY KEY (provider, subject),
  UNIQUE (user_id, provider)     -- at most one of each for a user
);
-- One account signed in to login in one browser (ADR 0138 and 0139). Signing out deletes the row.
CREATE TABLE IF NOT EXISTS sessions (
  id_hash TEXT PRIMARY KEY,      -- SHA-256 of the secret in the cookie. The secret itself is never stored
  user_id TEXT NOT NULL,
  signed_in INTEGER NOT NULL,    -- when the person last proved who they are. A pick from the list does not change it
  expires INTEGER NOT NULL       -- 30 days after signed_in
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires ON sessions (expires);
-- One site opened from login (ADR 0138). Signing out, there or everywhere, deletes the row.
CREATE TABLE IF NOT EXISTS site_sessions (
  token_hash TEXT PRIMARY KEY,   -- SHA-256 of the token that the site asks with. The token itself is never stored
  sid TEXT NOT NULL,             -- names this session in the site's ID token. Opens nothing
  user_id TEXT NOT NULL,
  site TEXT NOT NULL,            -- https://learn.flisk.si
  signed_in INTEGER NOT NULL,    -- when the person last proved who they are
  created INTEGER NOT NULL,
  expires INTEGER NOT NULL       -- 30 days after created
);
CREATE INDEX IF NOT EXISTS site_sessions_user ON site_sessions (user_id);
CREATE INDEX IF NOT EXISTS site_sessions_expires ON site_sessions (expires);
-- What a site changes for its session, once and within 60 seconds (ADR 0140).
CREATE TABLE IF NOT EXISTS codes (
  code_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  challenge TEXT NOT NULL,       -- PKCE, S256
  nonce TEXT NOT NULL,
  github TEXT NOT NULL,          -- what GitHub says about the person now, for the ID token. Empty without GitHub
  signed_in INTEGER NOT NULL,
  expires INTEGER NOT NULL
);
-- Accounts without GitHub (ADR 0163). The rules are in own-accounts.js.
CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY,           -- the device's own id for the key
  user_id TEXT NOT NULL,
  public_key TEXT NOT NULL,      -- checks a signature, makes none
  alg INTEGER NOT NULL,          -- the kind of key: -7, -8 or -257
  created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS passkeys_user ON passkeys (user_id);
CREATE TABLE IF NOT EXISTS recovery_codes (
  code_hash TEXT PRIMARY KEY,    -- SHA-256. A code has 100 random bits and works once
  user_id TEXT NOT NULL,
  created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS recovery_codes_user ON recovery_codes (user_id);
-- What a device must sign, once and within five minutes.
CREATE TABLE IF NOT EXISTS challenges (
  challenge TEXT PRIMARY KEY,
  what TEXT NOT NULL,            -- signin, make or add
  user_id TEXT NOT NULL,         -- for make the id that the new user will get. Empty for signin
  name TEXT NOT NULL,            -- for make the name that the person typed
  browser TEXT NOT NULL,         -- the sign-in or session that asked
  expires INTEGER NOT NULL
);
-- An agent is a user without a sign-in of its own. Its owner opens it.
CREATE TABLE IF NOT EXISTS agents (user_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS agents_owner ON agents (owner_id);
-- Where its owner opened an agent account, for 90 days.
CREATE TABLE IF NOT EXISTS agent_opens (user_id TEXT NOT NULL, site TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS agent_opens_user ON agent_opens (user_id);
-- A user who asked for more than 20 accounts in one browser (ADR 0163). Written by hand, see README.md.
CREATE TABLE IF NOT EXISTS account_limits (user_id TEXT PRIMARY KEY, accounts INTEGER NOT NULL);
-- Teams (ADR 0176). A thing in another service can belong to a team; these say who is in it. The rules are in teams.js.
CREATE TABLE IF NOT EXISTS teams (
  id TEXT PRIMARY KEY,           -- team_ and 128 random bits. Never reused
  name TEXT NOT NULL,            -- shown on pages. Never used to find or allow anything
  created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS team_members (
  team_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  role TEXT NOT NULL,            -- member or admin
  added_by TEXT NOT NULL,        -- the id of the user who invited them. Empty when that user was deleted
  created INTEGER NOT NULL,
  PRIMARY KEY (team_id, user_id)
);
CREATE INDEX IF NOT EXISTS team_members_user ON team_members (user_id);
-- An invitation is for GitHub's number, because a name can pass to someone else. The person may have no Flisk user yet.
CREATE TABLE IF NOT EXISTS team_invites (
  team_id TEXT NOT NULL,
  provider TEXT NOT NULL,        -- github
  subject TEXT NOT NULL,         -- GitHub's number, looked up when the admin typed the name
  handle TEXT NOT NULL,          -- that name, to show the invitation
  role TEXT NOT NULL,
  invited_by TEXT NOT NULL,      -- a user id. Empty when that user was deleted
  expires INTEGER NOT NULL,      -- 14 days
  PRIMARY KEY (team_id, provider, subject)
);
-- Who changed what in a team, for 90 days (ADR 0141, part 4).
CREATE TABLE IF NOT EXISTS team_changes (
  team_id TEXT NOT NULL,
  at INTEGER NOT NULL,
  user_id TEXT NOT NULL,         -- who did it
  what TEXT NOT NULL,            -- invite, uninvite, role, remove, leave, accept or decline
  subject TEXT NOT NULL,         -- whom it was about: GitHub's number
  name TEXT,                     -- their GitHub name then, as the person may have no Flisk user
  role TEXT
);
-- Each token of DELETE /person-data and POST /teams works once, and account cannot delete many people at once. Both are emptied after an hour.
CREATE TABLE IF NOT EXISTS used_tokens (jti TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recent_deletes (github_id INTEGER PRIMARY KEY, at INTEGER NOT NULL);
`;
