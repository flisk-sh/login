// Connect a Thor Commerce store from chat (the login side). Off unless THOR_CONNECT=1 is set on the Worker.
// Flow: the visitor signs in with GitHub only to prove who they are (identity, no repo scope); login then sends them to Thor's
// own authorize page with PKCE (S256, public client, no secret); Thor returns a code to /oauth/thor/callback, which swaps it for
// Thor's tokens. The tokens go into an opaque grant sealed under a key of their own (not the GitHub grant key), so a GitHub
// grant can never be used as a Thor one or the reverse. The grant reaches chat in a POST body, never in a URL.
// Every Thor-specific address comes from the connector description (a copy of flisk-sh/connectors' connectors/thor.json;
// that repo's check fails when the two differ). Adding another OAuth connector is a description, not new constants.
import THOR from '../connectors/thor.json';
export { THOR };
export const THOR_AUTHORIZE = THOR.oauth.authorize;
export const THOR_TOKEN = THOR.oauth.token;
export const THOR_SCOPE = THOR.oauth.scope;
// Thor's MCP server (Admin reads). Asked for as the token's resource (RFC 8707), so the token is valid there.
export const THOR_RESOURCE = THOR.oauth.resource;
// A grant lives this long; the access token inside it is refreshed with its refresh token when it runs out.
export const GRANT_SECONDS = 90 * 24 * 3600;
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
  u.searchParams.set('resource', THOR_RESOURCE);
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
  const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, client_id: clientId, code_verifier: verifier, resource: THOR_RESOURCE });
  return tokenCall(fetchImpl, body);
}

// Swaps a refresh token for a fresh access token (Thor may rotate the refresh token too).
export async function refreshTokens({ fetchImpl, clientId, refresh }) {
  if (!refresh) return null;
  return tokenCall(fetchImpl, new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refresh, client_id: clientId, resource: THOR_RESOURCE }));
}

async function tokenCall(fetchImpl, body) {
  const r = await fetchImpl(THOR_TOKEN, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' }, body, redirect: 'manual' }).catch((e) => { console.log(JSON.stringify({ event: 'thor_token_fetch_failed', message: String(e?.message || e).slice(0, 160) })); return null; });
  if (!r || !r.ok) {
    // Thor's error code only (e.g. invalid_grant, invalid_target); never the code, verifier or a token.
    const e = r ? await r.json().catch(() => ({})) : {};
    console.log(JSON.stringify({ event: 'thor_token_refused', status: r?.status ?? 0, error: String(e.error || '').slice(0, 60), detail: String(e.error_description || '').slice(0, 160) }));
    return null;
  }
  const t = await r.json().catch(() => null);
  if (typeof t?.access_token !== 'string' || !t.access_token) return null;
  return { access_token: t.access_token, refresh_token: typeof t.refresh_token === 'string' ? t.refresh_token : '', expires_in: Number.isSafeInteger(t.expires_in) && t.expires_in > 0 ? t.expires_in : 3600 };
}

// One JSON-RPC call to Thor's MCP server. It may answer as JSON or as a server-sent event stream.
async function mcpCall(fetchImpl, token, session, id, method, params) {
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18' };
  if (session) headers['mcp-session-id'] = session;
  const r = await fetchImpl(THOR_RESOURCE, { method: 'POST', headers, body: JSON.stringify(id == null ? { jsonrpc: '2.0', method, params } : { jsonrpc: '2.0', id, method, params }), redirect: 'manual' });
  const next = r.headers.get('mcp-session-id') || session;
  if (id == null || r.status >= 400) return { status: r.status, session: next };
  const text = await r.text();
  let msg = null;
  if ((r.headers.get('content-type') || '').includes('text/event-stream')) {
    for (const line of text.split('\n')) {
      if (!line.startsWith('data:')) continue;
      const m = JSON.parse(line.slice(5).trim());
      if (m.id === id) msg = m;
    }
  } else msg = text ? JSON.parse(text) : null;
  return { status: r.status, session: next, msg };
}

// The read-only tools chat may call. Anything else is refused before it reaches Thor.
// query_graphql runs one Admin query; Thor itself rejects mutations and subscriptions there. mutate_graphql is never allowed.
// Only the description's read actions run; a write tool (mutate_graphql) is not in it, so it is refused.
export const READ_TOOLS = new Set(THOR.capabilities.filter((c) => c.access === 'read' && c.mcpTool).map((c) => c.mcpTool));

// Opens an MCP session and runs reads: the tool names, then each allowed call. Returns plain results, never the token.
export async function thorRead(fetchImpl, token, calls = []) {
  let id = 0;
  const init = await mcpCall(fetchImpl, token, null, ++id, 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'flisk-login', version: '1' } });
  if (init.status === 401) return { status: 401 };
  if (init.status >= 400 || !init.msg?.result) return { status: 502, error: `Thor MCP answered ${init.status}` };
  await mcpCall(fetchImpl, token, init.session, null, 'notifications/initialized', {});
  const list = await mcpCall(fetchImpl, token, init.session, ++id, 'tools/list', {});
  const tools = (list.msg?.result?.tools || []).map((t) => ({ name: t.name, description: String(t.description || '').slice(0, 300), input: t.inputSchema }));
  const results = [];
  for (const c of calls) {
    if (!READ_TOOLS.has(c?.name)) { results.push({ name: c?.name, error: 'not an allowed read' }); continue; }
    const r = await mcpCall(fetchImpl, token, init.session, ++id, 'tools/call', { name: c.name, arguments: c.arguments || {} });
    results.push({ name: c.name, result: r.msg?.result ?? null, error: r.msg?.error?.message });
  }
  return { status: 200, tools, results };
}
