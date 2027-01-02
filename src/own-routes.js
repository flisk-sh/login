// The routes for accounts without GitHub (flisk-sh/connectors ADR 0163). Nothing here answers until ACCOUNT_KINDS (wrangler.toml) says
// which kinds are on. `go` is what index.js does for every sign-in: { begin, startedBy, githubUrl, sendBack, fail, redirect, ok }.
import { accountsCookie, hashOf, newSecret, secretsOf } from './accounts.js';
import { googlePerson, googleUrl } from './google.js';
import { HEAD, page } from './look.js';
import { cleanName, CODES } from './own-accounts.js';
import { codesBody, manageBody, SCRIPT, waysBody } from './own-pages.js';
import { takesAnyAccount } from './sites.js';
import { newId, onBlockList, usersOf } from './users.js';
import { ALG_IDS, b64u, challengeIn, isSignedBy, readNewPasskey } from './webauthn.js';

export const FULL = 'this browser has the most accounts we allow. Sign out of one in the list of a site first';
const FRESH = 3600_000; // for a change to the account itself
const KINDS = ['google', 'flisk', 'agent'];

/** The kinds of account that are on, besides GitHub. */
export function kindsOf(env) {
  const on = new Set(String(env.ACCOUNT_KINDS || '').split(/[\s,]+/).filter((k) => KINDS.includes(k)));
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) on.delete('google');
  return on;
}
/** May an account without GitHub go on with this sign-in? A site must have said so (sites.js). Our own page takes all. */
export const anyAccount = (env, started) => kindsOf(env).size > 0 && !!started && (started.own || (!!started.ask && !!started.back && takesAnyAccount(started.back.origin)));
export const canUse = (env, started, account) => account.kind === 'github' || (anyAccount(env, started) && kindsOf(env).has(account.kind));

// Only our own script may run on these pages, and nobody may frame them.
function strictPage(go, title, body, status = 200) {
  const nonce = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const res = go.ok(page(HEAD, `${title} · Flisk Login`, `${body}<script nonce="${nonce}">${SCRIPT}</script>`, 'col own', false), status);
  res.headers.set('referrer-policy', 'same-origin');
  res.headers.set('content-security-policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline' https://flisk.si; font-src https://raw.githubusercontent.com; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'self' https:; frame-ancestors 'none'`);
  return res;
}
const nonceFor = (go, env, state) => go.hmac(env.STATE_SECRET, `google.${state}`);

/** The page with every way to sign in, for a sign-in that index.js started. */
export const waysPage = async (go, env, started) => strictPage(go, 'Sign in', waysBody({
  kinds: kindsOf(env), state: started.state, origin: started.back?.origin ?? null,
  githubUrl: go.githubUrl(env, started.state, { prompt: 'select_account' }),
  googleUrl: kindsOf(env).has('google') ? googleUrl(env, started.state, await nonceFor(go, env, started.state)) : '',
}));

// 100 random bits in letters and digits that are not mixed up (no I, L, O, U): XXXXX-XXXXX-XXXXX-XXXXX.
const LETTERS = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const newCode = () => [...crypto.getRandomValues(new Uint8Array(20))].map((b) => LETTERS[b & 31]).join('').match(/.{5}/g).join('-');
const codeHash = (typed) => hashOf(String(typed ?? '').toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1').replace(/[^0-9A-Z]/g, ''));

const json = (body, status = 200, cookies = []) => { const res = Response.json(body, { status, headers: { 'cache-control': 'no-store' } }); for (const c of cookies) res.headers.append('set-cookie', c); return res; };
const no = (error, status = 400) => json({ error }, status);

// Many tries from one place are slowed down. Without the binding (a test, a local copy) nothing is counted.
async function tooMany(req, env) {
  if (!env.TRIES) return false;
  const { success } = await env.TRIES.limit({ key: req.headers.get('cf-connecting-ip') || 'unknown' });
  return !success;
}

// The list cookie after a sign-in, and where the person goes: on to the site, or to /manage while the account has no second way in.
// A full list does not hold up a sign-in to a site, as with GitHub.
async function signedIn(go, env, started, user, { secrets, fresh, now }) {
  // Our own page shows only the accounts of the list, so there a full list is in the way.
  if ((started.own || user.state === 'pending') && !user.hashes.includes(fresh.hash)) return go.fail(FULL, HEAD);
  const cookies = [accountsCookie([...secrets, fresh], user.hashes)];
  if (user.state === 'pending') return go.redirect('/manage', cookies);
  return go.sendBack(env, started, { gh: null, userId: user.id }, now, cookies, now);
}
const browserOf = (secrets, fresh) => ({ hashes: secrets.map((s) => s.hash), hash: fresh.hash });
// The script follows `next` itself, because a fetch cannot leave the page.
const asJson = (res) => (res.headers.get('location') ? json({ next: res.headers.get('location') }, 200, res.headers.getSetCookie()) : no('The sign-in did not work. Start again on the site.'));

const isBlocked = (a, env) => a.state === 'blocked' || (!!a.githubId && onBlockList(a.githubId, env));
// The account of this browser that a press is about, when its owner signed in within the last hour. Agents have none of this.
async function freshAccount(env, secrets, hash, now) {
  const { accounts } = await usersOf(env).accountsOf(secrets.map((s) => s.hash), now);
  const account = accounts.find((a) => a.hash === hash && a.kind !== 'agent' && !isBlocked(a, env));
  return account && now - account.signedIn < FRESH ? account : null;
}

async function passkeyRoute(go, req, env, now, step) {
  if (req.headers.get('origin') !== env.PUBLIC_ORIGIN || !(req.headers.get('content-type') || '').startsWith('application/json')) return no('That did not come from our page.');
  if (!kindsOf(env).has('flisk')) return no('Passkeys are switched off.', 404);
  if (await tooMany(req, env)) return no('Too many tries. Wait a minute.', 429);
  const body = await req.json().catch(() => null);
  const what = body?.what;
  if (!['signin', 'make', 'add'].includes(what)) return no('That is not known here.');
  const users = usersOf(env);
  const secrets = await secretsOf(req);
  const started = await go.startedBy(req, env);
  let account = null;
  if (what === 'add') {
    account = await freshAccount(env, secrets, body.account, now);
    if (!account) return no('Sign in to this account again first.');
    if (account.kind !== 'flisk') return no('This account signs in with GitHub or Google.');
  } else if (!started || started.state !== body.state || !anyAccount(env, started)) return no('The sign-in expired. Start again on the site.');
  const browser = account ? account.hash : started.state;

  if (step === 'start') {
    const challenge = b64u(crypto.getRandomValues(new Uint8Array(32)));
    const rpId = new URL(env.PUBLIC_ORIGIN).hostname; // login.flisk.si, never flisk.si: pages.flisk.si could then ask for these passkeys
    const options = { challenge, rpId };
    const row = { challenge, what, userId: '', name: '', browser };
    if (what === 'make') {
      row.name = cleanName(body.name);
      if (!row.name) return no('Use 1 to 40 letters and digits for the name. An address with @ is not a name.');
      const { accounts, limit } = await users.accountsOf(secrets.map((s) => s.hash), now);
      if (accounts.length >= limit) return no(`You have ${accounts.length} accounts in this browser, the most we allow. Sign out of one first.`);
      row.userId = newId();
    }
    if (account) Object.assign(row, { userId: account.userId, name: account.name });
    if (what !== 'signin') Object.assign(options, { userId: row.userId, name: row.name, algs: ALG_IDS, known: account ? await users.passkeyIds(account.userId) : [] });
    await users.addChallenge(row, now);
    return json({ options });
  }

  const challenge = challengeIn(body.answer);
  const asked = await users.useChallenge(challenge, { what, browser }, now);
  if (!asked) return no('That took too long. Try again.');
  const here = { challenge, origin: env.PUBLIC_ORIGIN };
  if (what === 'signin') {
    const id = String(body.answer.id);
    const key = await users.passkeyAt(id);
    if (!key || !(await isSignedBy(key, body.answer, here))) return no('We do not know this passkey. If you deleted the account, delete the passkey on your device too.');
    if (key.state === 'blocked') return no('This account is blocked.');
    const fresh = await newSecret();
    const user = await users.signInWithPasskey(id, browserOf(secrets, fresh), now);
    return user?.hashes ? asJson(await signedIn(go, env, started, user, { secrets, fresh, now })) : no('The sign-in did not work. Try again.');
  }
  const key = await readNewPasskey(body.answer, here);
  if (!key) return no('Your device gave an answer that we cannot use. Try another one.');
  if (what === 'add') return (await users.addPasskey(asked.userId, key, now)) ? json({ next: '/manage?done=passkey' }) : no('This passkey is known already, or the account has 10.');
  const fresh = await newSecret();
  const user = await users.makeAccount({ userId: asked.userId, name: asked.name, key }, browserOf(secrets, fresh), now);
  if (!user?.hashes?.includes(fresh.hash)) return no('The account could not be made. Try again.');
  return asJson(await signedIn(go, env, started, user, { secrets, fresh, now }));
}

async function recoverRoute(go, req, env, now) {
  if (req.headers.get('origin') !== env.PUBLIC_ORIGIN) return go.fail('that press did not come from this page', HEAD);
  if (!kindsOf(env).has('flisk')) return go.fail('recovery codes are switched off', HEAD);
  if (await tooMany(req, env)) return go.fail('too many tries, wait a minute', HEAD);
  const form = await req.formData().catch(() => null);
  const started = await go.startedBy(req, env);
  if (!started || started.state !== form?.get('state') || !anyAccount(env, started)) return go.fail('the sign-in expired', HEAD);
  const [secrets, fresh] = [await secretsOf(req), await newSecret()];
  if (started.own) { // before the code is used up
    const { accounts, limit } = await usersOf(env).accountsOf(secrets.map((s) => s.hash), now);
    if (accounts.length >= limit) return go.fail(FULL, HEAD);
  }
  const user = await usersOf(env).signInWithCode(await codeHash(form.get('code')), browserOf(secrets, fresh), now);
  if (user?.state === 'blocked') return go.fail('this account is blocked', HEAD);
  if (!user?.hashes) return go.fail('that code is wrong or was used before', HEAD);
  return signedIn(go, env, started, user, { secrets, fresh, now });
}

async function googleRoute(go, req, env, now, fetchImpl) {
  const query = new URL(req.url).searchParams;
  const started = await go.startedBy(req, env);
  if (!kindsOf(env).has('google') || !started) return go.fail('the sign-in expired', HEAD);
  const code = query.get('code');
  if (!code || query.get('state') !== started.state || !anyAccount(env, started)) return go.fail('the sign-in did not match', HEAD);
  const who = await googlePerson(env, code, await nonceFor(go, env, started.state), now, fetchImpl);
  if (!who) return go.fail('Google did not say who you are', HEAD);
  const [secrets, fresh] = [await secretsOf(req), await newSecret()];
  const user = await usersOf(env).signInAt({ provider: 'google', ...who }, browserOf(secrets, fresh), now);
  if (user.state === 'blocked') return go.fail('this account is blocked', HEAD);
  return signedIn(go, env, started, user, { secrets, fresh, now });
}

const NOTICES = { passkey: 'The passkey was added.', removed: 'The passkey was removed. This account is signed out in every other browser, and on the sites that can be told.', saved: 'Your recovery codes are on.', agent: 'The agent account was made.', 'agent-gone': 'The agent account was deleted.', deleted: 'The account was deleted.' };
async function managePage(go, req, env, now) {
  const users = usersOf(env);
  const { accounts } = await users.accountsOf((await secretsOf(req)).map((s) => s.hash), now);
  const people = accounts.filter((a) => a.kind !== 'agent' && !isBlocked(a, env));
  if (!people.length) return go.redirect('/manage/sign-in');
  const full = await Promise.all(people.map(async (a) => ({ ...a, ...(await users.manageAt(a.userId)), fresh: now - a.signedIn < FRESH })));
  const started = await go.startedBy(req, env);
  const goOn = started?.back && anyAccount(env, started) ? { state: started.state, origin: started.back.origin } : null;
  const done = new URL(req.url).searchParams.get('done');
  return strictPage(go, 'Your accounts', manageBody({ accounts: full, kinds: kindsOf(env), goOn, notice: Object.hasOwn(NOTICES, done ?? '') ? NOTICES[done] : '' }));
}

async function manageRoute(go, req, env, now) {
  if (req.method === 'GET') return managePage(go, req, env, now);
  if (req.method !== 'POST') return new Response('Method Not Allowed', { status: 405, headers: { allow: 'GET, POST' } });
  if (req.headers.get('origin') !== env.PUBLIC_ORIGIN) return go.fail('that press did not come from this page', HEAD);
  const form = await req.formData().catch(() => null);
  const secrets = await secretsOf(req);
  const account = await freshAccount(env, secrets, form?.get('account'), now);
  if (!account) return go.redirect('/manage');
  const users = usersOf(env);
  const done = (what) => go.redirect(`/manage?done=${what}`);
  const own = account.kind === 'flisk';
  switch (form.get('do')) {
    case 'codes': {
      if (!own) break;
      const codes = Array.from({ length: CODES }, newCode);
      await users.setCodes(account.userId, await Promise.all(codes.map(codeHash)), now);
      return strictPage(go, 'Recovery codes', codesBody(codes, account.hash));
    }
    case 'saved': if (!own) break; await users.codesSaved(account.userId); return done('saved');
    case 'remove-passkey': return (await users.removePasskey(account.userId, String(form.get('passkey')), account.hash)) ? done('removed') : go.fail('the last passkey stays, or it is gone already', HEAD);
    case 'add-agent': {
      const name = kindsOf(env).has('agent') ? cleanName(form.get('name')) : null;
      if (!name) return go.fail('use 1 to 40 letters and digits for the name', HEAD);
      const { accounts, limit } = await users.accountsOf(secrets.map((s) => s.hash), now);
      if (accounts.length >= limit) return go.fail('this browser has the most accounts we allow', HEAD);
      return (await users.addAgent(account.userId, name, now)) ? done('agent') : go.fail('this account cannot have another agent', HEAD);
    }
    case 'remove-agent': return (await users.removeAgent(account.userId, String(form.get('agent')))) ? done('agent-gone') : go.fail('that agent is blocked, or it is gone already', HEAD);
    // Somebody with GitHub goes to account.flisk.si, which asks every service.
    case 'copy': {
      if (account.kind === 'github') break;
      const res = go.ok(JSON.stringify(await users.readUser(account.userId), null, 2), 200, 'application/json; charset=utf-8');
      res.headers.set('content-disposition', 'attachment; filename="flisk-login.json"');
      return res;
    }
    case 'delete':
      if (account.kind === 'github') break;
      if ((await users.manageAt(account.userId)).agents.some((a) => a.state === 'blocked')) return go.fail('an agent account of yours is blocked. Write to us: flisk.si/contact', HEAD);
      await users.deleteUser(account.userId); return done('deleted');
    default:
  }
  return go.fail('that press is not known', HEAD);
}

/** The answer, or null for every other path and while every kind is off. */
export async function ownRoutes(go, req, env, now, fetchImpl) {
  if (!kindsOf(env).size || !env.STATE_SECRET) return null;
  const { pathname } = new URL(req.url);
  const isPost = req.method === 'POST';
  if (isPost && pathname === '/passkey/start') return passkeyRoute(go, req, env, now, 'start');
  if (isPost && pathname === '/passkey/finish') return passkeyRoute(go, req, env, now, 'finish');
  if (isPost && pathname === '/recover') return recoverRoute(go, req, env, now);
  if (pathname === '/callback/google') return googleRoute(go, req, env, now, fetchImpl);
  if (pathname === '/manage') return manageRoute(go, req, env, now);
  if (pathname === '/manage/sign-in') {
    const { state, cookie } = await go.begin(env, 'm', '');
    const res = await waysPage(go, env, { state, own: true });
    res.headers.append('set-cookie', cookie);
    return res;
  }
  if (pathname === '/ways') {
    const started = await go.startedBy(req, env);
    return anyAccount(env, started) ? waysPage(go, env, started) : go.fail('the sign-in expired', HEAD);
  }
  return null;
}
