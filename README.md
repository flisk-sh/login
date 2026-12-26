# Flisk Login (`login`)

`login.flisk.si`: proves who a person is, with GitHub, for every Flisk site. People pass through it for a moment. It keeps one user for each person ([connectors ADR 0137](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0137-a-flisk-user.md)): a random id, the GitHub name and number, and the day of the last sign-in. No email and no GitHub token; see [PRIVACY.md](PRIVACY.md). Their account page is [`account.flisk.si`](https://github.com/flisk-sh/account). Words: [glossary](https://github.com/flisk-sh/connectors/blob/main/GLOSSARY.md). A site never has its own OAuth app or client secret.

Secrets: `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `SIGNING_KEY`, `STATE_SECRET`. `bun run keys` makes `SIGNING_KEY` and the public key. Deploy by hand with `bun run deploy`. Tests: `bun test`.

## Sign in

1. A site sends the visitor to `https://login.flisk.si/start?return=<its page>`. The page must be `https` on a `flisk.si` host (not `pages.flisk.si`) or `flisk.sh`.
2. The visitor signs in with GitHub.
3. `login` sends them back to the page with `?flisk_token=...`: a 60-second Ed25519-signed token with `{ login, id, aud, iat, exp }`. A site on `*.flisk.si` also gets `created_at`, the day GitHub made the account. `aud` is the site's origin, so a token made for one site is refused by another.
   Opt in with `&post=1` on `/start` and the token arrives in a POST form body (field `flisk_token`) instead of the URL, so it never sits in a log or the history. The return page must accept a POST. Without `post=1` nothing changes.
4. The site checks it with the public key (`GET https://login.flisk.si/key`, cacheable) and never holds a secret. See `verifyToken` in `src/token.js`.

### Switch accounts

Two optional parameters on `/start`, with their OpenID Connect names ([connectors ADR 0133](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0133-switch-accounts.md)):

- `prompt=select_account`: GitHub always shows its account picker. Use it for a "Switch account" button.
- `login_hint=<GitHub name>`: GitHub suggests that account. Send it together with the picker: alone, GitHub's main button still approves the account that is signed in.

Neither is proof. Read who signed in from the token. Any other value answers 400.

Sign-in asks GitHub for no scope and throws the GitHub token away at once.

## The list of sites

`src/sites.js` has one line for every Flisk site where a person signs in: its sign-in address, and whether it has "Switch account". People read it at [`/sites`](https://login.flisk.si/sites), programs at `/sites.json` (connectors ADR 0163). **Add a new site there in the same week it starts to use login.** A site that is missing is written to the log as `site_not_on_list`; later it will be refused. Once a day `scripts/check-sites.mjs` opens every address and fails when a line is wrong.

## For other companies (Sign in with Flisk)

A company outside Flisk uses the same three steps. To register, its exact `https` origin (no port, no wildcard) is added to the `CLIENT_ORIGINS` variable in `wrangler.toml` by pull request, for example `CLIENT_ORIGINS = "https://app.acme.com"`. Only that origin can be returned to, and the token's `aud` is that origin. The integrator guide is in [`flisk-sh/account`](https://github.com/flisk-sh/account) at `/docs`.

## Connecting other services

Not here. Login only says who a person is; [`connectors.flisk.si`](https://github.com/flisk-sh/connectors) connects GitHub, Linear, Thor and the rest, and keeps their grants (connectors ADR 0142). `/start?connect=...` answers 400.

## Block an account

The Worker secret `BLOCKED_GITHUB_IDS` is the block list: GitHub numbers, separated by commas. Login reads it at every sign-in, before it asks the database. The state `blocked` in the database is read too, but put every blocked account on the list. It is a secret, not a line in `wrangler.toml`, because it names people. A block stops new sign-ins; a session that a site already gave out lasts until it ends there.

## Files

`src/index.js` routes (`/start`, `/callback`, `/key`), `src/users.js` and `src/users-object.js` the users, `src/token.js` identity tokens, `src/security-headers.js`, `test/`.

## The database

The users are in one Durable Object with its own SQLite, in the EU (connectors ADR 0144). `src/schema.js` has the tables, and the object runs it when it starts. A table with a user id must be in `PERSONAL_TABLES` (`src/users.js`): a deletion goes by that list, and a test fails when one is missing. `account.flisk.si` asks for a copy or a deletion at `/person-data` (connectors ADR 0136), with a key from flisk-sh/secrets.

`src/person-data.js` comes from flisk-sh/gel and `src/service-jwt.js` from flisk-sh/connectors (`bun run sync`). Do not edit them here.
