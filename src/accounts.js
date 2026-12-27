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
const hashOf = async (secret) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret)));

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

const esc = (v) => String(v).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');
const STYLE = `<style>:root{color-scheme:light dark}.pick{max-width:26rem;margin:2rem auto;padding:0 1rem}.pick h1{margin:0 0 .25rem}.pick ul{list-style:none;margin:1.25rem 0;padding:0}.pick li{display:flex;align-items:center;gap:.5rem;border-bottom:1px solid #8884}.pick li[hidden]{display:none}.pick form{margin:0}.pick form.use{flex:1;min-width:0}.pick button{font:inherit;color:inherit;background:none;border:0;border-radius:.5rem;cursor:pointer;min-height:2.75rem;padding:.5rem}.use button{display:flex;align-items:center;gap:.75rem;width:100%;text-align:left}.use img{border-radius:50%;background:#8883;flex:none}.use span{min-width:0;overflow-wrap:anywhere}.pick small{display:block;opacity:.75}.pick button:hover{background:#8882}.pick :focus-visible{outline:2px solid currentColor;outline-offset:2px}.pick .out,.pick .all{font-size:.875rem;text-decoration:underline}.pick .add{display:block;text-align:center;padding:.65rem;border:1px solid #8888;border-radius:.5rem;color:inherit;text-decoration:none}.pick input[type=search]{font:inherit;width:100%;box-sizing:border-box;padding:.5rem .75rem;margin-top:1rem;border:1px solid #8888;border-radius:.5rem;background:none;color:inherit}</style>`;
const SEARCH = `<script>{const box=document.getElementById('find');box.addEventListener('input',()=>{const q=box.value.trim().toLowerCase();for(const li of document.querySelectorAll('.pick li'))li.hidden=!li.dataset.name.includes(q)})}</script>`;

/**
 * The page behind "Switch account".
 * @param {{ accounts: { hash: string, githubId: string, handle: string }[], limit: number, state: string, origin: string, hint: string, addUrl: string }} o
 *   hint: the account that a link suggested. It is only shown first: nobody is switched without a press.
 */
export function accountsBody({ accounts, limit, state, origin, hint, addUrl }) {
  const site = SITES.find((s) => s.url === origin)?.name || new URL(origin).hostname;
  const hidden = (what, hash = '') => `<input type="hidden" name="state" value="${esc(state)}"><input type="hidden" name="do" value="${what}">${hash && `<input type="hidden" name="account" value="${hash}">`}`;
  const isHint = (a) => !!hint && a.handle.toLowerCase() === hint.toLowerCase();
  const sorted = [...accounts].sort((a, b) => isHint(b) - isHint(a));
  const row = (a) => `<li data-name="${esc(a.handle.toLowerCase())}"><form class="use" method="post" action="/accounts">${hidden('use', a.hash)}<button><img src="https://avatars.githubusercontent.com/u/${esc(a.githubId)}?s=80" width="40" height="40" alt="" referrerpolicy="no-referrer"><span>${esc(a.handle)}<small>GitHub</small></span></button></form><form method="post" action="/accounts">${hidden('forget', a.hash)}<button class="out" aria-label="Sign out ${esc(a.handle)}">Sign out</button></form></li>`;
  const full = accounts.length >= limit;
  const more = limit < MOST_ACCOUNTS ? ' Need more? <a href="https://flisk.si/contact/">Write to us</a>.' : '';
  const add = `<p><a class="add" href="${esc(addUrl)}">${!accounts.length ? 'Sign in with GitHub' : hint && !accounts.some(isHint) ? `Sign in as ${esc(hint)}` : 'Use another account'}</a></p>${full ? `<p>You have ${accounts.length} accounts in this browser, the most we allow. Another one can open ${esc(site)}, but it is not kept in this list.${more}</p>` : ''}`;
  const list = accounts.length
    ? `<h1>Choose an account</h1><p>to go on to ${esc(site)}</p>${accounts.length > 8 ? '<input type="search" id="find" placeholder="Find an account" aria-label="Find an account">' : ''}<ul>${sorted.map(row).join('')}</ul>${add}<form method="post" action="/accounts">${hidden('forget-all')}<button class="all">Sign out of all accounts in this list</button></form><form method="post" action="/accounts">${hidden('forget-everywhere')}<button class="all">Sign out of them in every browser</button></form><p><small>Signing out here takes an account off the list. A site where it is open stays open until you sign out there. Lost a computer? Sign out in every browser.</small></p>`
    : `<h1>You are signed out here</h1><p>No account is left in this list. A site that is still open stays open until you sign out there.</p>${add}`;
  return `${STYLE}<main class="pick">${list}</main>${accounts.length > 8 ? SEARCH : ''}`;
}
