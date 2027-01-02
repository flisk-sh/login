// Every Flisk site where a person signs in (flisk-sh/connectors ADR 0163). login.flisk.si/sites shows this list and /sites.json
// gives it to programs, such as account.flisk.si. scripts/check-sites.mjs opens each address once a day and fails when a line is wrong.
//
//   signIn       the address on the site that sends a person to login, or null when the site does not use Flisk Login yet
//   picker       signIn with ?switch=1 opens GitHub's account picker
//   switching    the person sees "Switch account"
//   list         "Switch account" opens login's own list of accounts, not GitHub's picker (src/accounts.js). Only for a site that never
//                asks for a recent sign-in, or that reads auth_time from the token: a pick is not a new sign-in
//   oidc         the site signs in with OpenID Connect (src/oidc.js), so "Sign out everywhere" ends it. Set it when the site has moved
//   donePath     the one page of the site that a person may be sent back to. Another page may redirect to another host, and would take
//                the sign-in along. The daily check compares it with what the site asks for
//   anyAccount   the site keeps everything under the Flisk user id, and can download and delete it by that id, so an account without
//                GitHub works there. Needs oidc, and ACCOUNT_KINDS in wrangler.toml
//   needsGithub  the site cannot work for an account without GitHub
//   note         what a person should know, or ''
const site = (name, url, signIn, more = {}) => ({ name, url, signIn, picker: signIn !== null, switching: false, list: false, oidc: false, anyAccount: false, donePath: '/auth/done', needsGithub: false, note: '', ...more });

export const SITES = [
  site('Platform', 'https://platform.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Business', 'https://business.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Ship', 'https://ship.flisk.si', '/auth/start', { switching: true, list: true, needsGithub: true }),
  site('Account', 'https://account.flisk.si', '/auth/start', { switching: true, list: true, donePath: '/auth' }),
  site('Ads', 'https://partners.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Analytics', 'https://analytics.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Chat', 'https://chat.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Fleet', 'https://fleet.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Founder', 'https://founder.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Games', 'https://games.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Grow', 'https://grow.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Host', 'https://host.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Inference', 'https://inference.flisk.si', '/auth/start'),
  site('Jobs', 'https://jobs.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Learn', 'https://learn.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Ranker', 'https://ranker.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Search', 'https://search.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Traces', 'https://traces.flisk.si', '/auth/start', { switching: true, list: true, note: "Flisk's own people only" }),
  site('Voto', 'https://voto.flisk.si', '/auth/start', { switching: true, list: true }),
  site('Publish', 'https://publish.flisk.si', null, { needsGithub: true, note: 'Signs in through Flisk Login, for one hour at a time' }),
  site('Tools', 'https://tools.flisk.si', null, { needsGithub: true, note: 'Signs in through Publish' }),
  site('Diagram', 'https://diagram.flisk.si', null, { needsGithub: true, note: 'GitHub sign-in of its own' }),
  site('Code', 'https://code.flisk.si', null, { note: 'A sign-in page of its own' }),
];

// Places that use login for one step and keep nobody signed in: an agent's consent page, the trial key, and Publish, which gives the
// page that asked (Tools, the roadmap) a session of one hour.
const ONE_STEP = ['https://connectors.flisk.si', 'https://flisk.sh', 'https://publish.flisk.si'];
// Sites that send a person here from a page of their own, so they have no signIn address for the daily check to open.
const OWN_PAGE = ['https://code.flisk.si'];
const KNOWN = new Set([...SITES.filter((s) => s.signIn).map((s) => s.url), ...ONE_STEP, ...OWN_PAGE]);

/** Is this origin on the list? Companies outside Flisk are in CLIENT_ORIGINS, which index.js checks. */
export const isListed = (origin) => KNOWN.has(origin);

/** May a sign-in go back to this page (a URL)? A site with a sign-in address takes it on one page only. The other places have no such rule yet. */
export const isReturnPage = (to) => SITES.every((s) => s.url !== to.origin || !s.signIn || s.donePath === to.pathname);

/** Does "Switch account" on this site open login's own list? */
export const showsList = (origin) => SITES.some((s) => (s.list || s.oidc) && s.url === origin);

/** Does an account without GitHub work on this site? */
export const takesAnyAccount = (origin) => SITES.some((s) => s.oidc && s.anyAccount && s.url === origin);

const row = (s) => `<tr><th scope="row"><a href="${s.url}/">${s.name}</a></th><td>${s.signIn ? 'Yes' : 'No'}</td><td>${s.switching ? 'Yes' : 'Not yet'}</td><td>${[s.needsGithub ? 'Needs GitHub' : '', s.note].filter(Boolean).join('. ')}</td></tr>`;

/** The front page. A person who opens it by hand finds the sites, because there is nothing to sign in to here. */
export const homeBody = () => `<div class="big"><h1>Open a site. <span class="px">Press Sign in.</span></h1>
<p class="lede">This page signs you in to Flisk sites with GitHub, and sends you back. There is nothing else to do here.</p>
<p class="acts"><a class="btn main" href="https://account.flisk.si/">See your account</a></p></div>
<div class="card"><h2>Sites that use it</h2><ul>${SITES.filter((s) => s.signIn).map((s) => `<li><a href="${s.url}/">${s.name}</a></li>`).join('')}</ul><p><a href="/sites">All sites where you can sign in</a></p></div>`;

export function sitesBody() {
  const own = SITES.filter((s) => s.signIn);
  return `<h1>Where you can sign in</h1><p>One account for ${own.length} Flisk sites. On ${own.filter((s) => s.switching).length} of them you can switch to another account without signing out.</p><div class="scroll"><table><thead><tr><th scope="col">Site</th><th scope="col">Flisk Login</th><th scope="col">Switch account</th><th scope="col">Good to know</th></tr></thead><tbody>${SITES.map(row).join('')}</tbody></table></div><p>Your account and connections: <a href="https://account.flisk.si/">account.flisk.si</a>.</p>`;
}
