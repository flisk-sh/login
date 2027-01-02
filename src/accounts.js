// The accounts signed in to login in one browser, and the page that shows them (flisk-sh/connectors ADR 0139 and 0163). The cookie
// holds one random secret for each account; the database keeps only its SHA-256, so a copy of the database opens nothing.
// A pick is not a new sign-in: the site gets the time of the real one (auth_time in the token).
import { SITES } from './sites.js';

export const DAYS = 30;
export const ACCOUNTS = 20;      // in one browser, unless Flisk gave one of its users a higher number (account_limits)
export const MOST_ACCOUNTS = 50; // 50 secrets are about 2.2 KB, and a browser must accept only 4 KB in one cookie
const COOKIE = '__Host-flisk_accounts';
const SECRET = /^[A-Za-z0-9_-]{43}$/;

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
export const hashOf = async (secret) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));

/** A secret for the cookie, and the hash that the database keeps: { secret, hash }. */
export async function newSecret() {
  const secret = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return { secret, hash: await hashOf(secret) };
}

/** The accounts this browser says it has: [{ secret, hash }]. The database decides which of them are real. */
export async function secretsOf(req) {
  const raw = (req.headers.get('cookie') || '').split(/;\s*/).find((c) => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1) || '';
  const good = [...new Set(raw.split('.'))].filter((s) => SECRET.test(s)).slice(0, MOST_ACCOUNTS);
  return Promise.all(good.map(async (secret) => ({ secret, hash: await hashOf(secret) })));
}

/** The set-cookie line with the secrets of these hashes, in this order. Without any it deletes the cookie. */
export function accountsCookie(secrets, hashes) {
  const value = hashes.map((h) => secrets.find((s) => s.hash === h)?.secret).filter(Boolean).join('.');
  return `${COOKIE}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${value ? DAYS * 86400 : 0}`;
}

export const esc = (v) => String(v).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
const SEARCH = `<script>{const box=document.getElementById('find');box.addEventListener('input',()=>{const q=box.value.trim().toLowerCase();for(const li of document.querySelectorAll('.pick li'))li.hidden=!li.dataset.name.includes(q)})}</script>`;

/**
 * The page behind "Switch account".
 * @param {{ accounts: { hash: string, githubId: string, handle: string, kind: string, state: string, owner?: string }[], limit: number, state: string, origin: string, hint: string, addUrl: string, canUse?: (account: any) => boolean }} o
 *   hint: the account that a link suggested. It is only shown first: nobody is switched without a press.
 */
export function accountsBody({ accounts, limit, state, origin, hint, addUrl, canUse = (a) => a.kind === 'github' }) {
  const site = SITES.find((s) => s.url === origin)?.name || new URL(origin).hostname;
  const hidden = (what, hash = '') => `<input type="hidden" name="state" value="${esc(state)}"><input type="hidden" name="do" value="${what}">${hash && `<input type="hidden" name="account" value="${hash}">`}`;
  const isHint = (a) => !!hint && a.handle.toLowerCase() === hint.toLowerCase();
  const sorted = [...accounts].sort((a, b) => isHint(b) - isHint(a));
  const kind = (a) => ({ github: 'GitHub', google: 'Google', flisk: 'Flisk account', agent: `Agent of ${esc(a.owner)}` })[a.kind];
  const picture = (a) => (a.kind === 'github' ? `<img src="https://avatars.githubusercontent.com/u/${esc(a.githubId)}?s=80" width="40" height="40" alt="" referrerpolicy="no-referrer">` : `<span class="letter" aria-hidden="true">${esc([...a.handle][0].toUpperCase())}</span>`);
  const label = (a, more = '') => `${picture(a)}<span>${esc(a.handle)}<small>${kind(a)}${more}</small></span>`;
  // An agent comes and goes with its owner, so it has no "Sign out" of its own.
  const row = (a) => `<li data-name="${esc(a.handle.toLowerCase())}">${canUse(a) ? `<form class="use" method="post" action="/accounts">${hidden('use', a.hash)}<button>${label(a)}</button></form>` : `<div class="use cannot">${label(a, a.state === 'blocked' ? '. Blocked' : a.state === 'pending' ? '. Not ready yet' : `. ${esc(site)} needs GitHub`)}</div>`}${a.kind === 'agent' ? '' : `<form method="post" action="/accounts">${hidden('forget', a.hash)}<button class="out" aria-label="Sign out ${esc(a.handle)}">Sign out</button></form>`}</li>`;
  const full = accounts.length >= limit;
  const more = limit < MOST_ACCOUNTS ? ' Need more? <a href="https://flisk.si/contact/">Write to us</a>.' : '';
  const add = `<p><a class="add" href="${esc(addUrl)}">${!accounts.length ? (addUrl === '/ways' ? 'Sign in' : 'Sign in with GitHub') : hint && !accounts.some(isHint) ? `Sign in as ${esc(hint)}` : 'Use another account'}</a></p>${full ? `<p>You have ${accounts.length} accounts in this browser, the most we allow. Another one can open ${esc(site)}, but it is not kept in this list.${more}</p>` : ''}`;
  const list = accounts.length
    ? `<h1>Choose an account</h1><p>to go on to ${esc(site)}</p>${accounts.length > 8 ? '<input type="search" id="find" placeholder="Find an account" aria-label="Find an account">' : ''}<ul>${sorted.map(row).join('')}</ul>${add}<form method="post" action="/accounts">${hidden('forget-all')}<button class="all">Sign out of all accounts in this list</button></form><form method="post" action="/accounts">${hidden('forget-everywhere')}<button class="all">Sign out of them in every browser</button></form><p><small>Signing out here takes an account off the list. A site where it is open stays open until you sign out there. Lost a computer? Sign out in every browser.</small></p>`
    : `<h1>You are signed out here</h1><p>No account is left in this list. A site that is still open stays open until you sign out there.</p>${add}`;
  return `${list}${accounts.length > 8 ? SEARCH : ''}`;
}
