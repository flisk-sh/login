// The GitHub read connector. A site asks for it with /start?connect=github-read. After the visitor signs in, the GitHub token
// is NOT thrown away: it is sealed into an opaque grant (AES-GCM, key derived from STATE_SECRET) that lasts GRANT_SECONDS. The
// grant is handed to the site in a POST body, never in a URL. The site cannot read it; it sends it back to /github/<path> and
// this Worker makes the read-only GitHub call. Nothing is stored, so there is no vault and no database to look after.
// The token itself has GitHub's "repo read:org" scopes (GitHub has no read-only repo scope), so the limit is enforced HERE:
// GET only, and only the paths in READ_PATHS.
export const GRANT_SECONDS = 8 * 3600;
export const SCOPES = 'repo read:org';
const enc = new TextEncoder();
const dec = new TextDecoder();
const b64u = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

async function grantKey(secret) {
  const hmac = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const raw = await crypto.subtle.sign('HMAC', hmac, enc.encode('flisk-login-grant-v1'));
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function sealGrant(secret, { token, login }, now = Date.now()) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = JSON.stringify({ t: token, l: login, e: Math.floor(now / 1000) + GRANT_SECONDS });
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode('grant-v1') }, await grantKey(secret), enc.encode(body));
  return `g1.${b64u(iv)}.${b64u(ct)}`;
}

// { token, login, exp } for a genuine, unexpired grant; otherwise null.
export async function openGrant(secret, grant, now = Date.now()) {
  try {
    const [v, iv, ct] = String(grant).split('.');
    if (v !== 'g1' || !iv || !ct) return null;
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64u(iv), additionalData: enc.encode('grant-v1') }, await grantKey(secret), unb64u(ct));
    const d = JSON.parse(dec.decode(plain));
    if (typeof d.t !== 'string' || typeof d.l !== 'string' || !(d.e * 1000 > now)) return null;
    return { token: d.t, login: d.l, exp: d.e };
  } catch { return null; }
}

// The only GitHub reads a grant may make. Each one is a read the board and other Flisk sites need (connectors/github.json).
const SEG = '[A-Za-z0-9._-]{1,100}';
const READ_PATHS = [
  /^\/user$/,
  /^\/user\/orgs$/,
  /^\/user\/repos$/,
  new RegExp(`^/orgs/${SEG}/repos$`),
  /^\/search\/issues$/,
  new RegExp(`^/repos/${SEG}/${SEG}/actions/workflows/${SEG}/runs$`),
  new RegExp(`^/repos/${SEG}/${SEG}/actions/runs/\\d{1,15}/jobs$`),
  new RegExp(`^/repos/${SEG}/${SEG}/actions/jobs/\\d{1,15}/logs$`),
  new RegExp(`^/repos/${SEG}/${SEG}/check-runs/\\d{1,15}/annotations$`),
  new RegExp(`^/repos/${SEG}/${SEG}/pulls$`),
];
// "/github/<path>?<query>" -> the GitHub path and query to call, or null when the read is not allowed.
export function allowedRead(pathname, search) {
  if (!pathname.startsWith('/github/')) return null;
  const path = pathname.slice('/github'.length);
  if (path.includes('//') || path.includes('..') || /%2f|%5c|%00/i.test(path) || !READ_PATHS.some((re) => re.test(path))) return null;
  if (search.length > 400) return null;
  return path + search;
}
