// Sign in with Google (flisk-sh/connectors ADR 0137 and 0163): who the person is, and nothing else. No email is asked for. Google's
// tokens are never stored and never sent on.
import { decodeJwt } from 'jose';

const ISS = ['https://accounts.google.com', 'accounts.google.com'];
const back = (env) => `${env.PUBLIC_ORIGIN}/callback/google`;

export function googleUrl(env, state, nonce) {
  const to = new URL('https://accounts.google.com/o/oauth2/v2/auth');
  to.search = new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, redirect_uri: back(env), response_type: 'code', scope: 'openid profile', state, nonce, prompt: 'select_account' });
  return to.href;
}

// Google's name for the person, without what could make it look like something else.
const nameIn = (claims) => String(claims.name ?? '').replace(/[^\p{L}\p{M}\p{N} .'’-]/gu, '').replace(/ +/g, ' ').trim().slice(0, 40) || 'Google account';

/** { subject, name } of the person behind a code, or null. */
export async function googlePerson(env, code, nonce, now, fetchImpl) {
  try {
    const res = await fetchImpl('https://oauth2.googleapis.com/token', { method: 'POST', body: new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, code, grant_type: 'authorization_code', redirect_uri: back(env) }), signal: AbortSignal.timeout(10_000) });
    const body = await res.json();
    // It comes straight from Google over HTTPS, for our secret, so the signature says nothing new (OpenID Connect Core, 3.1.3.7).
    const c = decodeJwt(body.id_token);
    if (!ISS.includes(c.iss) || c.aud !== env.GOOGLE_CLIENT_ID || c.nonce !== nonce || !(c.exp * 1000 > now) || typeof c.sub !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(c.sub)) throw new Error('not a good id token');
    return { subject: c.sub, name: nameIn(c) };
  } catch (e) {
    console.error('google_failed', String(e?.message || e).slice(0, 200)); // never the code, secret or token
    return null;
  }
}
