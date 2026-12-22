# Flisk Login (`login`)

`login.flisk.si`: proves who a person is, with GitHub, for every Flisk site, and starts the connections to other services. People pass through it for a moment; it stores nothing. Their account page is [`account.flisk.si`](https://github.com/flisk-sh/account). Words: [glossary](https://github.com/flisk-sh/connectors/blob/main/GLOSSARY.md). A site never has its own OAuth app or client secret.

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

Plain sign-in throws the GitHub token away at once. Only the name leaves this Worker.

## For other companies (Sign in with Flisk)

A company outside Flisk uses the same three steps. To register, its exact `https` origin (no port, no wildcard) is added to the `CLIENT_ORIGINS` variable in `wrangler.toml` by pull request, for example `CLIENT_ORIGINS = "https://app.acme.com"`. Only that origin can be returned to, and the token's `aud` is that origin. The integrator guide is in [`flisk-sh/account`](https://github.com/flisk-sh/account) at `/docs`.

## Connect GitHub (read only)

For a site that also needs to read GitHub as the visitor (pull requests, workflow runs):

1. Send the visitor to `/start?return=<page>&connect=github-read`. GitHub is asked for `repo read:org` (GitHub has no read-only scope for private repositories, so the read-only limit is enforced here, below).
2. After sign-in `login` does not redirect. It answers a page that **POSTs** `flisk_token` and `flisk_grant` to your return page, so the grant is never in a URL, a log or the browser history. Handle `POST` at the return address.
3. `flisk_grant` is opaque: the GitHub token sealed with AES-GCM under a key derived from `STATE_SECRET`. It lasts **8 hours** and the site cannot read it. Nothing is stored, so there is no vault or database to look after and no list to revoke from; the visitor can also revoke the app at GitHub.
4. The site makes reads through `login`, from its server: `GET https://login.flisk.si/github/<path>?<query>` with `Authorization: Bearer <flisk_grant>`. `login` calls GitHub with the token and returns the body.

What `login` enforces on `/github/`:

- `GET` only. Any other method is 405.
- Only these paths, anything else is 403: `/user`, `/user/orgs`, `/user/repos`, `/orgs/{org}/repos`, `/search/issues`, `/repos/{o}/{r}/pulls`, `/repos/{o}/{r}/actions/workflows/{file}/runs`, `/repos/{o}/{r}/actions/runs/{id}/jobs`, `/repos/{o}/{r}/actions/jobs/{id}/logs`, `/repos/{o}/{r}/check-runs/{id}/annotations`. These match [`flisk-sh/connectors`](https://github.com/flisk-sh/connectors) `connectors/github.json`; change both together.
- No browser: a request with an `Origin` header is refused, so a script in a page cannot use a grant.
- A missing, forged or expired grant is 401. The response never carries the token or GitHub cookies.

Limits to know: a grant is a bearer value for 8 hours, so keep it server side (an encrypted HttpOnly cookie is fine) and never log it. It is not bound to a caller, because server callers have no secret to prove who they are.

## Other connectors

Every connect flow belongs here, next to the sign-in, and its description in [`flisk-sh/connectors`](https://github.com/flisk-sh/connectors). GitHub (read) is built. Linear still runs inside `flisk-sh/chat` (its own OAuth app and token table) and is next to move, as `connect=linear`.

## Files

`src/index.js` routes (`/start`, `/callback`, `/key`, `/github/`), `src/token.js` identity tokens, `src/grant.js` grants and the read allow list, `src/security-headers.js`, `test/`.
