// Baseline security response headers for every response this Worker's own routes send.
// A header the route already set is kept as it is (never duplicated or weakened); only the missing ones are added.
// The response is copied because the headers of a response from fetch() or a cache are immutable.
// Default policy for a response that sets none: https-only sources, inline code allowed, no plugins, no foreign framing.
// Who may frame these pages: this origin and the Flisk analytics dashboard.
const FRAME_ANCESTORS = "'self' https://analytics.flisk.si";
const DEFAULT_CSP = `default-src 'self'; script-src 'self' 'unsafe-inline' https:; style-src 'self' 'unsafe-inline' https://flisk.si; img-src 'self' data: blob: https:; font-src https://raw.githubusercontent.com; connect-src 'self' https: wss:; media-src 'self' https:; frame-src 'self' https:; worker-src 'self' blob:; object-src 'none'; frame-ancestors ${FRAME_ANCESTORS}; base-uri 'self'; form-action 'self' https:`;

// The same for a page with buttons that act for a signed-in person: nobody may frame it, so nobody can hide it under a page of theirs.
export const PRIVATE_CSP = DEFAULT_CSP.replace(`frame-ancestors ${FRAME_ANCESTORS}`, "frame-ancestors 'none'");

// While accounts without GitHub are on, this origin holds passkeys and recovery codes. A script on any page of an origin can use every
// other page of it, so then no script of another host runs on any page here, those of flisk.si and the visitor counter included.
const ownScriptsOnly = (csp) => csp.replace("script-src 'self' 'unsafe-inline' https:", "script-src 'self' 'unsafe-inline'").replace("connect-src 'self' https: wss:", "connect-src 'self'");

const BASELINE = {
  'x-content-type-options': 'nosniff',
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
};

export function withSecurityHeaders(response, { ownOnly = false } = {}) {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(BASELINE)) if (!headers.has(name)) headers.set(name, value);
  // Content-Security-Policy: add only frame-ancestors, and only when the policy has none. An existing policy is otherwise untouched.
  const csp = headers.get('content-security-policy');
  if (!csp) headers.set('content-security-policy', DEFAULT_CSP);
  else if (!/(^|;)\s*frame-ancestors\s/i.test(csp)) headers.set('content-security-policy', `${csp.replace(/;\s*$/, '')}; frame-ancestors ${FRAME_ANCESTORS}`);
  if (ownOnly) headers.set('content-security-policy', ownScriptsOnly(headers.get('content-security-policy')));
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers, webSocket: response.webSocket });
}
