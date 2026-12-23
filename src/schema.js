// login.flisk.si: who uses Flisk (flisk-sh/connectors ADR 0137). Users keeps these tables in its own SQLite (ADR 0144) and runs
// this when it starts, so CREATE ... IF NOT EXISTS only: a new column in a table that exists needs its own step.
// No email, no provider token, no address of a computer. Every table that holds a user id is in PERSONAL_TABLES (users.js).
export const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,           -- usr_ and 128 random bits. Never reused, says nothing about the person
  name TEXT NOT NULL,            -- shown on pages. Never used to find or allow anything
  state TEXT NOT NULL,           -- active or blocked
  created INTEGER NOT NULL,      -- milliseconds
  last_day TEXT NOT NULL         -- the day of the last sign-in. 24 months later the user is deleted
);
CREATE TABLE IF NOT EXISTS identities (
  provider TEXT NOT NULL,        -- github, later google
  subject TEXT NOT NULL,         -- the provider's own id: GitHub's number
  user_id TEXT NOT NULL,
  handle TEXT,                   -- the GitHub name now
  created INTEGER NOT NULL,
  PRIMARY KEY (provider, subject),
  UNIQUE (user_id, provider)     -- at most one of each for a user
);
-- For DELETE /person-data only: each token works once, and account cannot delete many people at once. Both are emptied after an hour.
CREATE TABLE IF NOT EXISTS used_tokens (jti TEXT PRIMARY KEY, at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS recent_deletes (github_id INTEGER PRIMARY KEY, at INTEGER NOT NULL);
`;
