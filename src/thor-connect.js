// Connect a Thor Commerce store from chat (the login side). Off unless THOR_CONNECT=1 is set on the Worker.
// Flow: the visitor signs in with GitHub only to prove who they are (identity, no repo scope); login then sends them to Thor's
// own authorize page with PKCE (S256, public client, no secret); Thor returns a code to /oauth/thor/callback, which swaps it for
// Thor's tokens. The tokens go into an opaque grant sealed under a key of their own (not the GitHub grant key), so a GitHub
// grant can never be used as a Thor one or the reverse. The grant reaches chat in a POST body, never in a URL.
export const THOR_AUTHORIZE = 'https://auth.thorcommerce.io/oauth2/authorize';
export const THOR_TOKEN = 'https://auth.thorcommerce.io/oauth2/token';
export const THOR_SCOPE = 'openid email profile offline_access';
const PENDING_SECONDS = 600;
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

// RFC 7636: a 43-character verifier from 32 random bytes; the challenge is its SHA-256, base64url.
export async function pkce() {
  const verifier = b64u(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64u(await crypto.subtle.digest('SHA-256', enc.encode(verifier)));
  return { verifier, challenge };
}

export function authorizeUrl({ clientId, redirectUri, state, challenge }) {
  const u = new URL(THOR_AUTHORIZE);
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('redirect_uri', redirectUri);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('scope', THOR_SCOPE);
  u.searchParams.set('state', state);
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  return u.href;
}

async function thorKey(secret) {
  const hmac = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const raw = await crypto.subtle.sign('HMAC', hmac, enc.encode('flisk-login-thor-v1'));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

// Seals a JSON object with its own expiry (seconds from now). The sealed text is "t1.<iv>.<ciphertext>".
export async function sealThor(secret, data, now = Date.now(), seconds = PENDING_SECONDS) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = JSON.stringify({ ...data, e: Math.floor(now / 1000) + seconds });
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('thor-v1') }, await thorKey(secret), enc.encode(body));
  return `t1.${b64u(iv)}.${b64u(ct)}`;
}

// The object sealed by sealThor, or null when it is forged, from another key, malformed or expired.
export async function openThor(secret, sealed, now = Date.now()) {
  try {
    const [v, iv, ct] = String(sealed).split('.');
    if (v !== 't1' || !iv || !ct) return null;
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(iv), additionalData: enc.encode('thor-v1') }, await thorKey(secret), unb64u(ct));
    const d = JSON.parse(dec.decode(plain));
    if (!(d.e * 1000 > now)) return null;
    return d;
  } catch { return null; }
}

// Swaps the authorization code for Thor's tokens. Public client: no secret is sent, only the PKCE verifier.
export async function exchangeCode({ fetchImpl, clientId, redirectUri, code, verifier }) {
  const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, client_id: clientId, code_verifier: verifier });
  const r = await fetchImpl(THOR_TOKEN, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }, body, redirect: 'error' }).catch(() => null);
  if (!r || !r.ok) return null;
  const t = await r.json().catch(() => null);
  if (typeof t?.access_token !== 'string' || !t.access_token) return null;
  return { access_token: t.access_token, refresh_token: typeof t.refresh_token === 'string' ? t.refresh_token : '', expires_in: Number.isSafeInteger(t.expires_in) && t.expires_in > 0 ? t.expires_in : 3600 };
}
