# Flisk Login (`login`)

`login.flisk.si`: proves who a person is, with GitHub, for every Flisk site. People pass through it for a moment. It keeps one user for each person ([connectors ADR 0137](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0137-a-flisk-user.md)): a random id, the GitHub name and number, the day of the last sign-in, and the browsers where they signed in. No email and no GitHub token; see [PRIVACY.md](PRIVACY.md). Their account page is [`account.flisk.si`](https://github.com/flisk-sh/account). Words: [glossary](https://github.com/flisk-sh/connectors/blob/main/GLOSSARY.md). A site never has its own OAuth app or client secret.

Secrets: `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `SIGNING_KEY`, `STATE_SECRET`. `bun run keys` makes `SIGNING_KEY` and the public key. Deploy by hand with `bun run deploy`. Tests: `bun test`.

## Sign in

1. A site sends the visitor to `https://login.flisk.si/start?return=<its page>`. The page must be `https` on a `flisk.si` host (not `pages.flisk.si`) or `flisk.sh`. For a site in `src/sites.js` with a sign-in address it must be its `donePath` (`/auth/done` unless the line says another), with any query.
2. The visitor signs in with GitHub.
3. `login` sends them back to the page with `?flisk_token=...`: a 60-second Ed25519-signed token with `{ login, id, aud, auth_time, iat, exp }`. A site on `*.flisk.si` also gets `created_at`, the day GitHub made the account. `aud` is the site's origin, so a token made for one site is refused by another.
   Opt in with `&post=1` on `/start` and the token arrives in a POST form body (field `flisk_token`) instead of the URL, so it never sits in a log or the history. The return page must accept a POST. Without `post=1` nothing changes.
4. The site checks it with the public key (`GET https://login.flisk.si/key`, cacheable) and never holds a secret. See `verifyToken` in `src/token.js`.

### With OpenID Connect

For Flisk's own sites, one after the other ([connectors ADR 0140](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0140-login-speaks-openid-connect.md)). `/start` stays until the last one has moved. A site can use it once its line in `src/sites.js` says `oidc: true`.

1. `GET /authorize` with `client_id` (the site's origin), `redirect_uri` (its `/auth/done`, or the `donePath` in `src/sites.js`, and nothing else), `state`, `nonce`, `scope=openid`, `response_type=code` and a PKCE `code_challenge` (`S256`). `prompt` and `login_hint` work as below. A person with one account in this browser goes straight back.
2. `POST /token` changes the code for an ID token and an access token. A code works once, for 60 seconds.
3. `POST /introspect` with the access token and `client_id` says whether the session is still open ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)). The access token opens nothing else. An answer that is not `200` is a fault here, not a sign-out.
4. `POST /revoke` ends the session when the person signs out of the site.

`sub` is the Flisk user id. `github_id` and `github_login` are there only for a person with GitHub. No site has a secret: PKCE and the exact origin do that work. Addresses and key: `/.well-known/openid-configuration` and `/jwks`.

### Switch accounts

Optional parameters on `/start`, with their OpenID Connect names ([connectors ADR 0133](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0133-switch-accounts.md)):

- `prompt=select_account`: the person chooses an account. Use it for a "Switch account" button. For a site with `list: true` in `src/sites.js` they choose from login's own list (below); for every other site from GitHub's picker.
- `prompt=login`: the person goes to GitHub again, and the list is never shown. Use it when a site needs a recent sign-in. GitHub shows its picker and may ask for no password.
- `login_hint=<GitHub name>`: suggests that account. Send it together with a prompt: alone, GitHub's main button still approves the account that is signed in.

None of them is proof. Read who signed in from the token. Any other value answers 400.

### The list of accounts

Every sign-in adds the account to a list in this browser, 20 at most, for 30 days ([connectors ADR 0139](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0139-switch-between-users.md) and [0163](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0163-switch-accounts-on-every-site.md)). One press on the list signs the person in to the site with that account, without GitHub. Login asks GitHub for the name that belongs to the account's number now; when GitHub does not answer, the person goes to GitHub's picker.

**A pick is not a new sign-in.** The token's `auth_time` (seconds) is when the person last came back from GitHub. A site that asks for a recent sign-in must use `auth_time`, not the moment the token arrived, before it gets `list: true`.

Taking an account off the list does not end a site where it is open. "Sign out of them in every browser" also empties the lists on the person's other computers. It also ends the sites with `oidc: true`, as soon as they ask `/introspect`. The other sites stay open until the person signs out there.

**More than 20.** The page links to flisk.si/contact. To raise the number for a person, up to 50, run this on the `Users` object `users` in Cloudflare's Data Studio, with their GitHub number:

```sql
INSERT INTO account_limits (user_id, accounts) SELECT user_id, 50 FROM identities WHERE provider = 'github' AND subject = '<number>'
  ON CONFLICT (user_id) DO UPDATE SET accounts = excluded.accounts;
```

A browser gets the highest number of the accounts in its list.

Sign-in asks GitHub for no scope and throws the GitHub token away at once.

## Accounts without GitHub

Built and **switched off** ([connectors ADR 0163](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0163-switch-accounts-on-every-site.md), step 5). Three kinds: **Google**; a **Flisk account**, which is a name and a passkey; an **agent account**, which its owner opens from the list. People see and change theirs at `/manage`.

Two switches must both be on, and the owner decides about both:

1. `ACCOUNT_KINDS` in `wrangler.toml`: `google`, `flisk`, `agent`, or some of them. `google` also needs the secrets `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, with `https://login.flisk.si/callback/google` as the redirect address.
2. `anyAccount: true` for a site in `src/sites.js`. The site must first use OpenID Connect, keep everything under `sub`, and give and delete a person's data by it. `/person-data` finds people by their GitHub number today, so a person without one could not delete what such a site keeps. The same holds for the agent accounts of somebody with GitHub: nobody asks the sites about the agent's own `sub` yet. `test/own-accounts.test.js` fails while a site has `anyAccount: true` before that is built.

The rules:

- A Flisk account is `pending` until it has a second passkey or its recovery codes were saved. No site gets it before that, and after a day it is deleted.
- A change to an account needs a sign-in from the last hour. The last passkey cannot be removed.
- Passkeys belong to `login.flisk.si`, not to `flisk.si`, because visitors publish pages on `pages.flisk.si`.
- An agent account gives the agent itself no access. It ends with its owner, and is blocked with its owner.
- The pages that ask for a passkey run only their own script. And while a kind is on, no page here runs a script of another host, so the bar and footer of flisk.si and the visitor counter are gone from this host: a script on one page of an origin can use all the others.
- Who removes a passkey is signed out in every other browser. A blocked agent account cannot be deleted by its owner.
- The device's sign count is not kept: passkeys that a phone syncs always say 0.

## The list of sites

`src/sites.js` has one line for every Flisk site where a person signs in: its sign-in address, and whether it has "Switch account". People read it at [`/sites`](https://login.flisk.si/sites), programs at `/sites.json` (connectors ADR 0163). **Add a new site there in the same week it starts to use login.** A site that is missing is written to the log as `site_not_on_list`; later it will be refused. Once a day `scripts/check-sites.mjs` opens every address and fails when a line is wrong.

## For other companies (Sign in with Flisk)

A company outside Flisk uses the same three steps. To register, its exact `https` origin (no port, no wildcard) is added to the `CLIENT_ORIGINS` variable in `wrangler.toml` by pull request, for example `CLIENT_ORIGINS = "https://app.acme.com"`. Only that origin can be returned to, and the token's `aud` is that origin. The integrator guide is in [`flisk-sh/account`](https://github.com/flisk-sh/account) at `/docs`.

## Connecting other services

Not here. Login only says who a person is; [`connectors.flisk.si`](https://github.com/flisk-sh/connectors) connects GitHub, Linear, Thor and the rest, and keeps their grants (connectors ADR 0142). `/start?connect=...` answers 400.

## Block an account

The Worker secret `BLOCKED_GITHUB_IDS` is the block list: GitHub numbers, separated by commas. Login reads it at every sign-in, before it asks the database. The state `blocked` in the database is read too, but put every blocked account on the list. It is a secret, not a line in `wrangler.toml`, because it names people. A block stops new sign-ins; a session that a site already gave out lasts until it ends there.

## Teams

A thing in another Flisk service can belong to a team, and login says who is in it ([connectors ADR 0176](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0176-a-team-can-own-things.md)). A **member** sees the team's things. An **admin** also changes them, invites and removes people. A team always has an admin who is not blocked. A team with one person in it goes when that person deletes their data.

Services ask with a signed call for one person ([connectors ADR 0129](https://github.com/flisk-sh/connectors/blob/main/docs/adr/0129-service-tokens-are-standard-jwts.md)). `TEAM_CALLERS` in `src/team-routes.js` says who may ask what:

| Call | Action | Who | Answer |
| --- | --- | --- | --- |
| `GET /teams` | `team_list` | account, analytics | the person's teams with their role, and invitations that wait for them |
| `GET /teams/<id>` | `team_read` | account | the members; for an admin also open invitations and the last 100 changes of 90 days |
| `POST /teams/<id>` | `team_change` | account | `do`: `invite`, `uninvite`, `role`, `remove`, `leave`, `accept` or `decline` |

A service may keep an answer of `GET /teams` for 15 minutes, and asks again before it changes something for a team. An invitation is for GitHub's number and ends after 14 days, or when the admin who sent it stops being one.

Only one team exists for now: Flisk, made for the person in `FIRST_TEAM_ADMIN` (`wrangler.toml`). No agent or API key can change who is in a team, on purpose: a stolen key could then let a stranger in.

## Files

`src/index.js` routes (`/start`, `/callback`, `/accounts`, `/key`), `src/accounts.js` the list of accounts, `src/oidc.js` OpenID Connect, `src/site-sessions.js` the sites a person opened, `src/own-routes.js`, `src/own-pages.js` and `src/own-accounts.js` accounts without GitHub, `src/webauthn.js` checks a passkey, `src/google.js`, `src/users.js` and `src/users-object.js` the users, `src/teams.js` and `src/team-routes.js` the teams, `src/token.js` identity tokens, `src/security-headers.js`, `test/`.

## The database

The users are in one Durable Object with its own SQLite, in the EU (connectors ADR 0144). `src/schema.js` has the tables, and the object runs it when it starts. A table with a user id must be in `PERSONAL_TABLES` (`src/users.js`): a deletion goes by that list, and a test fails when one is missing. The only admin of a team cannot be deleted before somebody else is an admin. `account.flisk.si` asks for a copy or a deletion at `/person-data` (connectors ADR 0136), with a key from flisk-sh/secrets.

`src/person-data.js` comes from flisk-sh/gel and `src/service-jwt.js` from flisk-sh/connectors (`bun run sync`). Do not edit them here.
