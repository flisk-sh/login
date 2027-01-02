import { accountsBody, accountsCookie, newSecret, secretsOf } from './accounts.js';
import { newCode, oidcRoutes, readAuthorize, returnTo } from './oidc.js';
import { anyAccount, canUse, FULL, kindsOf, ownRoutes, waysPage } from './own-routes.js';
import { personRoutes } from './person.js';
import { teamRoutes } from './team-routes.js';
import { signToken } from './token.js';
import { onBlockList, usersOf } from './users.js';
import { ICON_SVG } from './icon.js';
import { HEAD, page } from './look.js';
import { homeBody, SITES, isListed, isReturnPage, showsList, sitesBody } from './sites.js';
import { PRIVATE_CSP, withSecurityHeaders } from './security-headers.js';

const enc = new TextEncoder();
// __Host-: a page on another flisk.si host cannot plant it, and so cannot end its own sign-in in a visitor's browser and list.
const COOKIE = '__Host-login_state';
const GITHUB_NAME = /^[A-Za-z0-9-]{1,39}$/;
const ok = (body, status = 200, type = 'text/html; charset=utf-8', cache = 'no-store') => new Response(body, { status, headers: { 'content-type': type, 'cache-control': cache, 'x-robots-tag': 'noindex' } });
// The sign-in pages carry redirects and state, so they are never stored; /key is a public value that only changes when the
// signing key is rotated, so a site may reuse it for a few minutes instead of asking the Worker on every check.
const PAGE = `${HEAD}<script defer data-domain="login.flisk.si" src="https://flisk.sh/a.js"></script>`;

// Which pages may a visitor be sent back to: https on a flisk.si site, or the flisk.sh docs site itself (that one host only,
// no other flisk.sh name; it gets its Premium trial key after sign-in). pages.flisk.si is left out on purpose, because
// visitors publish their own pages there. Local dev (http://localhost) only when ALLOW_LOCAL=1.
const NEVER = new Set(['pages.flisk.si']);
const EXTRA = new Set(['flisk.sh']);
const clientOrigins = (env) => String(env.CLIENT_ORIGINS || '').split(',').map((o) => o.trim()).filter(Boolean);
export function allowedReturn(value, env = {}) {
  let u;
  try { u = new URL(String(value)); } catch { return null; }
  if (u.username || u.password) return null;
  const local = env.ALLOW_LOCAL === '1' && u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1');
  const flisk = u.protocol === 'https:' && (EXTRA.has(u.hostname) || (/^([a-z0-9-]+\.)+flisk\.si$/.test(u.hostname) && !NEVER.has(u.hostname))) && !u.port;
  // A company outside Flisk is registered by adding its exact https origin to CLIENT_ORIGINS (comma separated, no port, no
  // wildcard). Only that origin may be returned to; the token's aud is that origin, so no other site can use the token.
  const client = u.protocol === 'https:' && !u.port && clientOrigins(env).includes(u.origin);
  return local || flisk || client ? u : null;
}

async function hmac(secret, text) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(text));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const cookieOf = (req) => new RegExp(`(?:^|;\\s*)${COOKIE}=([^;]+)`).exec(req.headers.get('cookie') || '')?.[1] || '';
const stateCookie = (value, age) => `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${age}`;
const rand = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
const fail = (why, head = PAGE) => ok(page(head, 'Flisk Login: sign-in failed', `<h1>Sign-in did not work</h1><p>The reason: ${why}. Go back to the site and try again.</p>`), 400);

// The sign-in that this browser started at /start: { state, post, back, ask, own }, or null when it is too old or not ours.
async function startedBy(req, env) {
  const raw = cookieOf(req);
  const at = raw.lastIndexOf('.');
  const body = raw.slice(0, at);
  if (!raw || !env.STATE_SECRET || (await hmac(env.STATE_SECRET, body)) !== raw.slice(at + 1)) return null;
  const [state, flag, ...rest] = body.split('.');
  const about = decodeURIComponent(rest.join('.'));
  if (flag === 'm') return { state, post: false, back: null, own: true }; // for our own page /manage
  if (flag !== 'o') return { state, post: flag === 'p', back: allowedReturn(about, env) };
  const ask = JSON.parse(about); // ours: the signature was checked
  return { state, post: false, back: allowedReturn(ask.u, env), ask };
}

function githubUrl(env, state, { prompt, hint } = {}) {
  const g = new URL('https://github.com/login/oauth/authorize');
  g.searchParams.set('client_id', env.GITHUB_CLIENT_ID);
  g.searchParams.set('redirect_uri', `${env.PUBLIC_ORIGIN}/callback`);
  g.searchParams.set('state', state);
  if (prompt) g.searchParams.set('prompt', prompt);
  if (hint) g.searchParams.set('login', hint);
  return g.href;
}

const withCookies = (res, cookies) => { for (const c of cookies) res.headers.append('set-cookie', c); return res; };
const redirect = (location, cookies = []) => withCookies(new Response(null, { status: 302, headers: { location, 'cache-control': 'no-store' } }), cookies);

// The cookie of a sign-in that starts now: { state, cookie }. flag: p or n for /start, o for /authorize, m for /manage.
async function begin(env, flag, about) {
  const state = rand();
  const body = `${state}.${flag}.${encodeURIComponent(about)}`;
  return { state, cookie: stateCookie(`${body}.${await hmac(env.STATE_SECRET, body)}`, 600) };
}

// Back to the site with a token that says who the person is. gh is GitHub's answer; authTime is when GitHub proved it, in ms.
// gh is null for an account without GitHub. userId is the Flisk user. A site that came through /authorize gets a code, and cannot do without the user.
async function sendBack(env, { back, post, ask, own }, { gh, userId }, authTime, cookies, now) {
  if (own) return redirect('/manage', [stateCookie('', 0), ...cookies]);
  if (ask) {
    const code = userId && await newCode(env, ask, { userId, github: gh, authTime }, now).catch((e) => { console.error('code_not_saved', String(e?.message || e).slice(0, 200)); return null; });
    if (!code) return fail('the users do not answer', HEAD);
    const res = redirect(returnTo(ask.u, { code, state: ask.s }, env), [stateCookie('', 0), ...cookies]);
    res.headers.set('referrer-policy', 'no-referrer');
    return res;
  }
  if (!gh) return fail('this site needs an account with GitHub', HEAD);
  const created_at = back.hostname.endsWith('.flisk.si') && typeof gh.created_at === 'string' ? gh.created_at : undefined;
  const token = await signToken(env.SIGNING_KEY, { login: gh.login, id: gh.id, aud: back.origin, created_at, auth_time: Math.floor(authTime / 1000) }, now);
  const all = [stateCookie('', 0), ...cookies];
  if (post) {
    // Opt-in POST (post=1): the token goes in a POST body so it never sits in a URL, a log or the history.
    const esc = (v) => String(v).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
    const res = ok(`${HEAD}<title>Signing in</title></head><body onload="document.forms[0].submit()"><form method="post" action="${esc(back.href)}"><input type="hidden" name="flisk_token" value="${esc(token)}"><noscript><button>Continue</button></noscript></form></body>`);
    res.headers.set('referrer-policy', 'no-referrer');
    return withCookies(res, all);
  }
  const to = new URL(back.href);
  to.searchParams.set('flisk_token', token);
  const res = redirect(to.href, all);
  res.headers.set('referrer-policy', 'no-referrer');
  return res;
}

// The list of accounts. No visit counter here: the address holds the site's one-time state. same-origin, because with no-referrer a
// browser sends "Origin: null" with the forms, and POST /accounts asks for our own origin.
function accountsPage(o, cookies) {
  const res = ok(page(HEAD, 'Choose an account · Flisk Login', accountsBody(o), 'col pick'));
  res.headers.set('referrer-policy', 'same-origin');
  res.headers.set('content-security-policy', PRIVATE_CSP);
  return withCookies(res, cookies);
}

// Who has this GitHub number now, and when the account was made. A name can pass to someone else while an account waits in the
// list, so the name from the last sign-in is never put in a token. null when GitHub does not say.
const githubHeaders = (env) => ({ authorization: `Basic ${btoa(`${env.GITHUB_CLIENT_ID}:${env.GITHUB_CLIENT_SECRET}`)}`, 'user-agent': 'flisk-login', accept: 'application/vnd.github+json' });
async function githubNow(env, id, fetchImpl) {
  const headers = githubHeaders(env);
  const gh = await (async () => fetchImpl(`https://api.github.com/user/${id}`, { headers, signal: AbortSignal.timeout(5000) }))().then((r) => (r.ok ? r.json() : null)).catch(() => null);
  return String(gh?.id) === String(id) && typeof gh.login === 'string' && GITHUB_NAME.test(gh.login) ? gh : null;
}

// Whom a GitHub name belongs to now, for an invitation to a team: { id, login }, or { error: status }. Only a person can be in a team.
async function githubNamed(env, name, fetchImpl) {
  const res = await (async () => fetchImpl(`https://api.github.com/users/${name}`, { headers: githubHeaders(env), signal: AbortSignal.timeout(5000) }))().catch(() => null);
  if (!res?.ok) return { error: res?.status === 404 ? 404 : 502 };
  const gh = await res.json().catch(() => null);
  if (gh?.type !== 'User') return { error: gh?.type ? 404 : 502 };
  return Number.isSafeInteger(gh.id) && typeof gh.login === 'string' && GITHUB_NAME.test(gh.login) ? { id: gh.id, login: gh.login } : { error: 502 };
}

// The accounts of this browser. Without the database there are none, and GitHub's own picker does the job.
async function accountsHere(req, env, now) {
  const secrets = await secretsOf(req);
  if (!secrets.length) return { accounts: [] };
  return (async () => usersOf(env).accountsOf(secrets.map((s) => s.hash), now))().catch((e) => { console.error('accounts_not_read', String(e?.message || e).slice(0, 200)); return { accounts: [] }; });
}

// OpenID Connect (flisk-sh/connectors ADR 0140). Somebody with one account here goes straight back to the site; with more they choose.
async function authorizeRoute(req, env, now, fetchImpl) {
  if (req.method !== 'GET') return new Response('Method Not Allowed', { status: 405, headers: { allow: 'GET' } });
  const query = new URL(req.url).searchParams;
  if (!env.GITHUB_CLIENT_ID || !env.STATE_SECRET || !env.SIGNING_KEY) return fail('login is not set up yet');
  const { bad, error, back, ask } = readAuthorize(query);
  if (bad) return fail(bad);
  const prompt = query.get('prompt') || '';
  const refuse = (answer) => redirect(returnTo(back.href, answer, env));
  if (error) return refuse(error);
  if (!['', 'select_account', 'login'].includes(prompt)) return refuse({ error: 'invalid_request', error_description: 'that prompt is not known', state: ask.s });
  const given = query.get('login_hint') || '';
  const hint = GITHUB_NAME.test(given) ? given : '';
  const { state, cookie } = await begin(env, 'o', JSON.stringify(ask));
  const github = githubUrl(env, state, { prompt: prompt && 'select_account', hint });
  const started = { state, back, ask };
  const any = anyAccount(env, started);
  const { accounts, limit } = prompt === 'login' ? { accounts: [] } : await accountsHere(req, env, now);
  if (!prompt && accounts.length === 1 && accounts[0].state === 'active' && canUse(env, started, accounts[0]) && (!hint || hint.toLowerCase() === accounts[0].handle.toLowerCase())) return useAccount(env, started, accounts[0], now, fetchImpl, (why) => fail(why, HEAD), [cookie]);
  if (accounts.length) return accountsPage({ accounts, limit, state, origin: back.origin, hint, addUrl: any ? '/ways' : github, canUse: usable(env, started) }, [cookie]);
  return any ? withCookies(await waysPage(go, env, started), [cookie]) : redirect(github, [cookie]);
}
const usable = (env, started) => (a) => a.state === 'active' && canUse(env, started, a);
// What own-routes.js needs from here.
const go = { begin, startedBy, githubUrl, sendBack, fail, redirect, ok, hmac };

// A press on the list: use an account, take one off the list, or all of them, here or in every browser.
async function accountsRoute(req, env, now, fetchImpl) {
  if (req.method !== 'POST') return new Response('Method Not Allowed', { status: 405, headers: { allow: 'POST' } });
  // Pages that visitors publish on pages.flisk.si count as the same site for a browser, so SameSite alone does not stop them.
  if (req.headers.get('origin') !== env.PUBLIC_ORIGIN) return fail('that press did not come from this page', HEAD);
  // Without the visit counter: it would send on the address that the person came from, the list with the site's one-time state.
  const no = (why) => fail(why, HEAD);
  const form = await req.formData().catch(() => null);
  const [action, hash] = [form?.get('do'), form?.get('account')];
  const users = usersOf(env);
  const secrets = await secretsOf(req);
  const { accounts, limit } = await users.accountsOf(secrets.map((s) => s.hash), now);
  const started = await startedBy(req, env);
  const goesOn = started?.back && started.state === form?.get('state') && showsList(started.back.origin);

  if (['forget', 'forget-all', 'forget-everywhere'].includes(action)) {
    // An agent goes with its owner: its hash starts with the owner's.
    const gone = accounts.filter((a) => action !== 'forget' || a.hash === hash || a.hash.startsWith(`${hash}.`));
    const people = gone.filter((a) => a.kind !== 'agent');
    if (action === 'forget-everywhere') await users.endUsers(people.map((a) => a.userId));
    else await users.endSessions(people.map((a) => a.hash));
    const left = accounts.filter((a) => !gone.includes(a));
    const cookie = accountsCookie(secrets, left.map((a) => a.hash));
    if (!goesOn) return withCookies(ok(page(HEAD, 'Signed out · Flisk Login', '<h1>Signed out here</h1><p>Go back to the site to go on.</p>')), [cookie]);
    return accountsPage({ accounts: left, limit, state: started.state, origin: started.back.origin, hint: '', addUrl: anyAccount(env, started) ? '/ways' : githubUrl(env, started.state, { prompt: 'select_account' }), canUse: usable(env, started) }, [cookie]);
  }
  if (action !== 'use') return no('that press is not known');
  if (!goesOn) return no('the sign-in expired');
  if (!env.SIGNING_KEY) return no('login is not set up yet');
  const account = accounts.find((a) => a.hash === hash);
  if (!account) return no('that account is not signed in here any more');
  return useAccount(env, started, account, now, fetchImpl, no);
}

// Sends the person on with an account of this browser. cookies: of a sign-in that starts in the same answer.
async function useAccount(env, started, account, now, fetchImpl, no, cookies = []) {
  if (account.state === 'blocked' || onBlockList(account.githubId, env)) return no('this account is blocked');
  if (account.state !== 'active') return no('this account has no second way to sign in yet');
  if (!canUse(env, started, account)) return no('this site needs an account with GitHub');
  if (account.kind !== 'github') {
    if (account.kind === 'agent') await usersOf(env).agentOpened(account.userId, started.back.origin, now);
    return sendBack(env, started, { gh: null, userId: account.userId }, account.signedIn, [], now);
  }
  const gh = await githubNow(env, account.githubId, fetchImpl);
  if (!gh) return redirect(githubUrl(env, started.state, { prompt: 'select_account', hint: account.handle }), cookies); // GitHub asks the person itself
  return sendBack(env, started, { gh, userId: account.userId }, account.signedIn, [], now);
}

export async function handle(req, env, deps = {}) {
  const fetchImpl = deps.fetch || fetch;
  const now = deps.now ?? Date.now();
  const url = new URL(req.url);

  const asked = await personRoutes(req, env, now);
  if (asked) return asked;
  const oidc = await oidcRoutes(req, env, now);
  if (oidc) return oidc;
  const own = await ownRoutes(go, req, env, now, fetchImpl).catch((e) => { console.error('own_accounts_failed', url.pathname, String(e?.message || e).slice(0, 200)); return url.pathname.startsWith('/passkey/') ? Response.json({ error: 'Flisk Login does not answer. Try again.' }, { status: 503 }) : fail('the accounts do not answer', HEAD); });
  if (own) return own;
  const team = await teamRoutes(req, env, { now, findName: (name) => githubNamed(env, name, fetchImpl) });
  if (team) return team;

  if (url.pathname === '/key') return ok(env.PUBLIC_KEY || '', 200, 'text/plain', 'public, max-age=300');
  if (url.pathname === '/') {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return new Response('Method Not Allowed', {
        status: 405,
        headers: {
          'Allow': 'GET, HEAD',
          'Content-Type': 'text/plain; charset=utf-8',
        },
      });
    }

    return ok(page(PAGE, 'Flisk Login', homeBody(), 'wrap'));
  }
  if (url.pathname === '/sites') return ok(page(PAGE, 'Where you can sign in · Flisk Login', sitesBody(), 'col wide'), 200, 'text/html; charset=utf-8', 'public, max-age=300');
  if (url.pathname === '/sites.json') {
    const res = ok(JSON.stringify({ sites: SITES }), 200, 'application/json; charset=utf-8', 'public, max-age=300');
    res.headers.set('access-control-allow-origin', '*');
    return res;
  }
  if (url.pathname === "/llms.txt") {
    const content = `# Flisk Login

> Flisk Login signs people in to every Flisk site with GitHub. It keeps a user id, the GitHub name and number, and the day of the last sign-in; no email. A person's account page is https://account.flisk.si/.

## Main Website
- [Flisk](https://flisk.sh/)

## Flisk Services
${SITES.filter((s) => s.signIn).map((s) => `- [${s.name}](${s.url}/)`).join('\n')}
`;
    return ok(content, 200, "text/plain", "public, max-age=3600");
  }

  if (url.pathname === '/favicon.ico') return ok(ICON_SVG, 200, 'image/svg+xml', 'public, max-age=86400');

  if (url.pathname === '/start') {
    const back = allowedReturn(url.searchParams.get('return'), env);
    if (!back) return fail('that return address is not a Flisk site');
    if (!isReturnPage(back)) { console.error('not_the_return_page', back.origin, back.pathname.slice(0, 100)); return fail('that return address is not the sign-in page of the site'); }
    // Only logged for now. When the log stays empty, a site that is not on the list is refused here (flisk-sh/connectors ADR 0163).
    if (back.hostname !== 'localhost' && back.hostname !== '127.0.0.1' && !isListed(back.origin) && !clientOrigins(env).includes(back.origin)) console.error('site_not_on_list', back.origin);
    if (!env.GITHUB_CLIENT_ID || !env.STATE_SECRET) return fail('login is not set up yet');
    // Login only says who a person is. Connecting a service is connectors.flisk.si's work (flisk-sh/connectors ADR 0142).
    if (url.searchParams.has('connect')) return fail('that connect option is not known');
    // Switching accounts (flisk-sh/connectors ADR 0133 and 0139). select_account: the person chooses. login: they go to GitHub
    // again and never get the list, for a site that needs a recent sign-in. The hint only helps the person choose.
    const prompt = url.searchParams.get('prompt');
    if (prompt && !['select_account', 'login'].includes(prompt)) return fail('that prompt option is not known');
    const hint = url.searchParams.get('login_hint') || '';
    if (hint && !GITHUB_NAME.test(hint)) return fail('that is not a GitHub name');
    const post = url.searchParams.get('post') === '1';
    const { state, cookie } = await begin(env, post ? 'p' : 'n', back.href);
    const github = githubUrl(env, state, { prompt: prompt && 'select_account', hint });
    if (prompt === 'select_account' && showsList(back.origin)) {
      const { accounts, limit } = await accountsHere(req, env, now);
      if (accounts.length) return accountsPage({ accounts, limit, state, origin: back.origin, hint, addUrl: github }, [cookie]);
    }
    return redirect(github, [cookie]);
  }

  if (url.pathname === '/authorize') return authorizeRoute(req, env, now, fetchImpl).catch((e) => { console.error('authorize_failed', String(e?.message || e).slice(0, 200)); return fail('login does not answer', HEAD); });

  if (url.pathname === '/accounts') return accountsRoute(req, env, now, fetchImpl).catch((e) => { console.error('accounts_failed', String(e?.message || e).slice(0, 200)); return fail('the list of accounts does not answer', HEAD); });

  if (url.pathname === '/callback') {
    const started = await startedBy(req, env);
    if (!started) return fail('the sign-in expired');
    const code = url.searchParams.get('code');
    if ((!started.back && !started.own) || !code || url.searchParams.get('state') !== started.state) return fail('the sign-in did not match');
    if (!env.SIGNING_KEY) return fail('login is not set up yet');
    let why = '';
    const tok = await fetchImpl('https://github.com/login/oauth/access_token', { method: 'POST', headers: { accept: 'application/json', 'content-type': 'application/json', 'user-agent': 'flisk-login' }, body: JSON.stringify({ client_id: env.GITHUB_CLIENT_ID, client_secret: env.GITHUB_CLIENT_SECRET, code }) })
      .then(async (r) => { const t = await r.text(); try { return JSON.parse(t); } catch { why = `http ${r.status}, not json`; return null; } })
      .catch((e) => { why = `fetch failed: ${e?.message || e}`; return null; });
    // Logged so `wrangler tail` shows why GitHub refused. Only GitHub's error code: never the code, secret or token.
    if (!tok?.access_token) { console.error('token_exchange_failed', why || String(tok?.error || 'no access_token')); return fail('GitHub did not accept the code'); }
    const gh = await fetchImpl('https://api.github.com/user', { headers: { authorization: `Bearer ${tok.access_token}`, 'user-agent': 'flisk-login', accept: 'application/vnd.github+json' } }).then((r) => r.json()).catch(() => null);
    // The GitHub token is never stored and never sent on.
    const login = gh?.login;
    if (!Number.isSafeInteger(gh?.id) || typeof login !== 'string' || !GITHUB_NAME.test(login)) return fail('GitHub did not say who you are');
    if (onBlockList(gh.id, env)) return fail('this account is blocked');
    // Until a site uses the Flisk user id (ADR 0142, step 8) a sign-in does not need the users, so a failure is only logged. The
    // account is then not in the list either.
    const secrets = await secretsOf(req);
    const fresh = await newSecret();
    const user = await (async () => usersOf(env).signInAt({ provider: 'github', subject: String(gh.id), handle: login }, { hashes: secrets.map((s) => s.hash), hash: fresh.hash }, now))().catch((e) => { console.error('user_not_saved', String(e?.message || e).slice(0, 200)); return null; });
    if (user?.state === 'blocked') {
      console.error('blocked_user_not_on_block_list'); // Add them to BLOCKED_GITHUB_IDS too.
      return fail('this account is blocked');
    }
    if (started.own && user && !user.hashes.includes(fresh.hash)) return fail(FULL, HEAD);
    return sendBack(env, started, { gh, userId: user?.id }, now, user?.hashes ? [accountsCookie([...secrets, fresh], user.hashes)] : [], now);
  }

  return ok('not found', 404, 'text/plain');
}

// Every response carries the baseline security headers (see security-headers.js). A header a route sets itself, such as the
// callback's no-referrer, is kept.
export default { fetch: async (req, env, ctx) => withSecurityHeaders(await handle(req, env), { ownOnly: kindsOf(env).size > 0 }) };
