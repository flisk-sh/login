import { personRoutes } from './person.js';
import { signToken } from './token.js';
import { onBlockList, usersOf } from './users.js';
import { ICON_SVG } from './icon.js';
import { SITES, isListed, sitesBody } from './sites.js';
import { withSecurityHeaders } from './security-headers.js';

const enc = new TextEncoder();
const COOKIE = 'login_state';
const GITHUB_NAME = /^[A-Za-z0-9-]{1,39}$/;
const ok = (body, status = 200, type = 'text/html; charset=utf-8', cache = 'no-store') => new Response(body, { status, headers: { 'content-type': type, 'cache-control': cache, 'x-robots-tag': 'noindex' } });
// The tab icon travels inline so the Worker needs no static assets; /favicon.ico answers with the same drawing for the
// browsers and crawlers that ask for it by name.
const ICON = `data:image/svg+xml,${ICON_SVG.replace(/</g, '%3C').replace(/>/g, '%3E').replace(/#/g, '%23').replace(/"/g, '%22')}`;
// The sign-in pages carry redirects and state, so they are never stored; /key is a public value that only changes when the
// signing key is rotated, so a site may reuse it for a few minutes instead of asking the Worker on every check.
const PAGE = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="Flisk Login signs you in to every Flisk site with GitHub, and sends you back. Your account page is account.flisk.si."><link rel="icon" href="${ICON}"><link rel="stylesheet" href="https://flisk.si/assets/fonts/flisk-sans.css?v=1"><style>body{font:400 16px/1.5 'Flisk Sans',ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif}h1,h2{font-weight:450;letter-spacing:-.016em}</style><script defer data-domain="login.flisk.si" src="https://flisk.sh/a.js"></script>`;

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
const fail = (why) => ok(`${PAGE}<title>Flisk Login: sign-in failed</title><script src="https://flisk.si/assets/bar.js" defer></script><script src="https://flisk.si/assets/footer.js" defer></script><p>Sign-in did not work: ${why}. Go back to the site and try again.</p>`, 400);

export async function handle(req, env, deps = {}) {
  const fetchImpl = deps.fetch || fetch;
  const now = deps.now ?? Date.now();
  const url = new URL(req.url);

  const asked = await personRoutes(req, env, now);
  if (asked) return asked;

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

    return ok(`${PAGE}<title>Flisk Login</title><script src="https://flisk.si/assets/bar.js" defer></script><script src="https://flisk.si/assets/footer.js" defer></script><h1>Flisk Login</h1><p>This page signs you in to Flisk sites with GitHub, and sends you back. There is nothing to do here: open a Flisk site and press Sign in.</p><p>To see your account and your connections, go to <a href="https://account.flisk.si/">account.flisk.si</a>.</p><p><a href="/sites">All sites where you can sign in</a></p>`);
  }
  if (url.pathname === '/sites') return ok(`${PAGE}<title>Where you can sign in · Flisk Login</title><script src="https://flisk.si/assets/bar.js" defer></script><script src="https://flisk.si/assets/footer.js" defer></script>${sitesBody()}`, 200, 'text/html; charset=utf-8', 'public, max-age=300');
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
    // Only logged for now. When the log stays empty, a site that is not on the list is refused here (flisk-sh/connectors ADR 0163).
    if (back.hostname !== 'localhost' && back.hostname !== '127.0.0.1' && !isListed(back.origin) && !clientOrigins(env).includes(back.origin)) console.error('site_not_on_list', back.origin);
    if (!env.GITHUB_CLIENT_ID || !env.STATE_SECRET) return fail('login is not set up yet');
    // Login only says who a person is. Connecting a service is connectors.flisk.si's work (flisk-sh/connectors ADR 0142).
    if (url.searchParams.has('connect')) return fail('that connect option is not known');
    // Switching accounts (flisk-sh/connectors ADR 0133). GitHub shows its own account picker, or suggests one account. Both only
    // help the person choose: who they are still comes from GitHub's answer alone.
    const prompt = url.searchParams.get('prompt');
    if (prompt && prompt !== 'select_account') return fail('that prompt option is not known');
    const hint = url.searchParams.get('login_hint');
    if (hint && !GITHUB_NAME.test(hint)) return fail('that is not a GitHub name');
    const post = url.searchParams.get('post') === '1';
    const state = rand();
    const body = `${state}.${post ? 'p' : 'n'}.${encodeURIComponent(back.href)}`;
    const g = new URL('https://github.com/login/oauth/authorize');
    g.searchParams.set('client_id', env.GITHUB_CLIENT_ID);
    g.searchParams.set('redirect_uri', `${env.PUBLIC_ORIGIN}/callback`);
    g.searchParams.set('state', state);
    if (prompt) g.searchParams.set('prompt', prompt);
    if (hint) g.searchParams.set('login', hint);
    return new Response(null, { status: 302, headers: { location: g.href, 'set-cookie': stateCookie(`${body}.${await hmac(env.STATE_SECRET, body)}`, 600), 'cache-control': 'no-store' } });
  }

  if (url.pathname === '/callback') {
    const raw = cookieOf(req);
    const at = raw.lastIndexOf('.');
    const body = raw.slice(0, at);
    if (!raw || !env.STATE_SECRET || (await hmac(env.STATE_SECRET, body)) !== raw.slice(at + 1)) return fail('the sign-in expired');
    const [state, flag, enc2] = [body.slice(0, body.indexOf('.')), body.split('.')[1], body.split('.').slice(2).join('.')];
    const back = allowedReturn(decodeURIComponent(enc2), env);
    const code = url.searchParams.get('code');
    if (!back || !code || url.searchParams.get('state') !== state) return fail('the sign-in did not match');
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
    // Until a site uses the Flisk user id (ADR 0142, step 8) a sign-in does not need the users, so a failure is only logged.
    const user = await (async () => usersOf(env).userAt({ provider: 'github', subject: String(gh.id), handle: login }, now))().catch((e) => { console.error('user_not_saved', String(e?.message || e).slice(0, 200)); return null; });
    if (user?.state === 'blocked') {
      console.error('blocked_user_not_on_block_list'); // Add them to BLOCKED_GITHUB_IDS too.
      return fail('this account is blocked');
    }
    const token = await signToken(env.SIGNING_KEY, { login, id: gh.id, aud: back.origin, created_at: back.hostname.endsWith('.flisk.si') && typeof gh.created_at === 'string' ? gh.created_at : undefined }, now);
    if (flag === 'p') {
      // Opt-in POST (post=1): the token goes in a POST body so it never sits in a URL, a log or the history.
      const esc = (v) => String(v).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
      return new Response(`${PAGE}<title>Signing in</title><body onload="document.forms[0].submit()"><form method="post" action="${esc(back.href)}"><input type="hidden" name="flisk_token" value="${esc(token)}"><noscript><button>Continue</button></noscript></form></body>`, { status: 200, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'referrer-policy': 'no-referrer', 'set-cookie': stateCookie('', 0), 'x-robots-tag': 'noindex' } });
    }
    const to = new URL(back.href);
    to.searchParams.set('flisk_token', token);
    return new Response(null, { status: 302, headers: { location: to.href, 'set-cookie': stateCookie('', 0), 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' } });
  }

  return ok('not found', 404, 'text/plain');
}

// Every response carries the baseline security headers (see security-headers.js). A header a route sets itself, such as the
// callback's no-referrer, is kept.
export default { fetch: async (req, env, ctx) => withSecurityHeaders(await handle(req, env)) };
