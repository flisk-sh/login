// OpenID Connect for Flisk's own sites (flisk-sh/connectors ADR 0138 and 0140): the code flow with PKCE, and nothing more of the
// standard than we use. A site has no secret: its code works once, for 60 seconds, only for the page that asked and only with the
// verifier that the site kept. /start and flisk_token stay until the last site has moved.
//
//   GET  /.well-known/openid-configuration, /jwks    where everything is, and the public key
//   GET  /authorize                                  the person signs in or is signed in already (index.js). Gives a code
//   POST /token                                      the code for an ID token and an access token, which opens nothing but /introspect
//   POST /introspect                                 is this site's session still open? RFC 7662
//   POST /revoke                                     the person signed out of the site. RFC 7009
import { calculateJwkThumbprint, importPKCS8, SignJWT } from 'jose';
import { hashOf, newSecret } from './accounts.js';
import { SITES } from './sites.js';
import { onBlockList, usersOf } from './users.js';

const ID_TOKEN_SECONDS = 60;
const SHORT = /^[\x21-\x7e]{1,200}$/;  // state and nonce: they travel in our cookie
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const MOST_REDIRECT = 600;
const json = (body, status = 200, cache = 'no-store') => Response.json(body, { status, headers: { 'cache-control': cache } });
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

const clientOf = (id) => SITES.find((s) => s.oidc && s.url === id);

/**
 * What a site asks of /authorize. { bad } is for a page here, because the address to return to is not to be trusted. { error, back }
 * goes back to the site, as the standard says. Else { ask, back }: `ask` is what the cookie keeps until the person returns.
 */
export function readAuthorize(query) {
  const one = (name) => (query.getAll(name).length > 1 ? null : query.get(name) ?? '');
  const client = clientOf(one('client_id'));
  if (!client) return { bad: 'that site is not known here' };
  const uri = one('redirect_uri') || '';
  let back = null;
  try { back = new URL(uri); } catch { /* answered below */ }
  if (!back || back.origin !== client.url || back.username || back.password || back.hash || uri.includes('#') || uri.length > MOST_REDIRECT) return { bad: 'that return address is not a page of the site' };
  const ask = { u: uri, s: one('state'), n: one('nonce'), c: one('code_challenge') };
  const no = (error, error_description) => ({ back, error: { error, error_description, ...(SHORT.test(ask.s || '') && { state: ask.s }) } });
  if (!SHORT.test(ask.s || '') || !SHORT.test(ask.n || '')) return no('invalid_request', 'state and nonce are needed, 200 characters at most');
  if (one('response_type') !== 'code') return no('unsupported_response_type', 'response_type must be code');
  if (one('code_challenge_method') !== 'S256' || !CHALLENGE.test(ask.c || '')) return no('invalid_request', 'PKCE with S256 is needed');
  if (!(one('scope') || '').split(' ').includes('openid')) return no('invalid_scope', 'scope must have openid');
  return { ask, back };
}

/** The address of the site with these answers in it. iss is RFC 9207: the site sees who answered. */
export function returnTo(uri, answer, env) {
  const to = new URL(uri);
  for (const [name, value] of Object.entries({ ...answer, iss: env.PUBLIC_ORIGIN })) to.searchParams.set(name, value);
  return to.href;
}

/** A code for the person who signed in: only its hash is kept. `github` is { login, id, created_at }, or null. */
export async function newCode(env, ask, { userId, github, authTime }, now) {
  const { secret, hash } = await newSecret();
  await usersOf(env).addCode({ hash, userId, redirectUri: ask.u, challenge: ask.c, nonce: ask.n, signedIn: authTime, github: github ? JSON.stringify({ id: github.id, login: github.login, created_at: github.created_at }) : '' }, now);
  return secret;
}

const publicJwk = (env) => ({ kty: 'OKP', crv: 'Ed25519', x: env.PUBLIC_KEY });
const kidOf = (env) => calculateJwkThumbprint(publicJwk(env));
async function signIdToken(env, claims, now) {
  const pem = `-----BEGIN PRIVATE KEY-----\n${env.SIGNING_KEY.replace(/-/g, '+').replace(/_/g, '/')}\n-----END PRIVATE KEY-----`;
  const iat = Math.floor(now / 1000);
  return new SignJWT(claims).setProtectedHeader({ alg: 'EdDSA', typ: 'JWT', kid: await kidOf(env) }).setIssuer(env.PUBLIC_ORIGIN).setIssuedAt(iat).setExpirationTime(iat + ID_TOKEN_SECONDS).sign(await importPKCS8(pem, 'EdDSA'));
}

const configuration = (o) => ({
  issuer: o, authorization_endpoint: `${o}/authorize`, token_endpoint: `${o}/token`, introspection_endpoint: `${o}/introspect`, revocation_endpoint: `${o}/revoke`, jwks_uri: `${o}/jwks`,
  response_types_supported: ['code'], response_modes_supported: ['query'], grant_types_supported: ['authorization_code'], subject_types_supported: ['public'], id_token_signing_alg_values_supported: ['EdDSA'],
  scopes_supported: ['openid'], prompt_values_supported: ['login', 'select_account'], token_endpoint_auth_methods_supported: ['none'], introspection_endpoint_auth_methods_supported: ['none'], revocation_endpoint_auth_methods_supported: ['none'],
  code_challenge_methods_supported: ['S256'], authorization_response_iss_parameter_supported: true,
  claims_supported: ['iss', 'aud', 'iat', 'exp', 'nonce', 'sub', 'sid', 'auth_time', 'name', 'github_id', 'github_login', 'github_created_at'],
});

async function tokenRoute(form, env, now) {
  const no = (error, error_description) => json({ error, error_description }, 400);
  if (form.get('grant_type') !== 'authorization_code') return no('unsupported_grant_type', 'grant_type must be authorization_code');
  const [code, verifier, client] = [form.get('code'), form.get('code_verifier'), clientOf(form.get('client_id'))];
  if (!client) return no('invalid_client', 'That site is not known here.');
  if (typeof code !== 'string' || typeof verifier !== 'string' || !VERIFIER.test(verifier)) return no('invalid_request', 'code and code_verifier are needed.');
  if (!env.SIGNING_KEY || !env.PUBLIC_KEY) throw new Error('no signing key');
  const access = await newSecret();
  const challenge = b64u(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
  const got = await usersOf(env).useCode(await hashOf(code), { challenge, site: client.url, redirectUri: String(form.get('redirect_uri')), tokenHash: access.hash }, now);
  // One answer for every reason, so nobody learns which part was wrong.
  if (!got) return no('invalid_grant', 'This code is not good any more.');
  const github = got.github ? JSON.parse(got.github) : null;
  const claims = { aud: client.url, sub: got.userId, sid: got.sid, nonce: got.nonce, auth_time: Math.floor(got.signedIn / 1000), name: github?.login ?? got.name, ...(github && { github_id: github.id, github_login: github.login, github_created_at: github.created_at }) };
  return json({ access_token: access.secret, token_type: 'Bearer', expires_in: Math.floor((got.expires - now) / 1000), scope: 'openid', id_token: await signIdToken(env, claims, now) });
}

// The token itself is the proof: 256 random bits that only this site got. So a site needs no secret here either.
async function introspectRoute(form, env, now) {
  const token = form.get('token');
  const open = typeof token === 'string' && token ? await usersOf(env).siteSession(await hashOf(token), now) : null;
  if (!open || open.site !== form.get('client_id') || (open.githubId && onBlockList(open.githubId, env))) return json({ active: false });
  return json({ active: true, iss: env.PUBLIC_ORIGIN, client_id: open.site, sub: open.userId, sid: open.sid, auth_time: Math.floor(open.signedIn / 1000), exp: Math.floor(open.expires / 1000) });
}

const POSTS = {
  '/token': tokenRoute,
  '/introspect': introspectRoute,
  // RFC 7009: the answer is the same for a token that we do not know.
  '/revoke': async (form, env) => { const token = form.get('token'); if (typeof token === 'string' && token) await usersOf(env).endSiteSession(await hashOf(token), String(form.get('client_id'))); return new Response(null, { status: 200, headers: { 'cache-control': 'no-store' } }); },
};

/** The answer to a site's server or a library, or null for every other path. */
export async function oidcRoutes(req, env, now) {
  const { pathname } = new URL(req.url);
  if (pathname === '/.well-known/openid-configuration') return json(configuration(env.PUBLIC_ORIGIN), 200, 'public, max-age=300');
  if (pathname === '/jwks') return json({ keys: env.PUBLIC_KEY ? [{ ...publicJwk(env), alg: 'EdDSA', use: 'sig', kid: await kidOf(env) }] : [] }, 200, 'public, max-age=300');
  const run = Object.hasOwn(POSTS, pathname) ? POSTS[pathname] : null;
  if (!run) return null;
  if (req.method !== 'POST') return new Response('Method Not Allowed', { status: 405, headers: { allow: 'POST' } });
  const form = (req.headers.get('content-type') || '').startsWith('application/x-www-form-urlencoded') ? new URLSearchParams(await req.text()) : null;
  if (!form) return json({ error: 'invalid_request', error_description: 'Send a form (application/x-www-form-urlencoded).' }, 400);
  try { return await run(form, env, now); } catch (e) {
    console.error('oidc_failed', pathname, String(e?.message || e).slice(0, 200));
    return json({ error: 'server_error' }, 503); // never { active: false }: a site must not sign everybody out because we are down
  }
}
