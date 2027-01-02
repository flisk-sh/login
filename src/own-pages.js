// The pages for accounts without GitHub (flisk-sh/connectors ADR 0163): the ways to sign in, and login.flisk.si/manage. They ask a
// person's device for a passkey, so they load no script from another place, and only the script below may run.
import { esc } from './accounts.js';
import { OPENS_DAYS } from './own-accounts.js';
import { SITES } from './sites.js';

// A press on a button with data-passkey. What the device answers goes to our server, which decides.
export const SCRIPT = `const say=(t)=>{document.getElementById('say').textContent=t};
const un=(s)=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),(c)=>c.charCodeAt(0));
const b64=(b)=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');
const send=async(path,body)=>{const r=await fetch(path,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||'Flisk Login did not answer. Try again.');return j};
async function run(what,base){
  if(!window.PublicKeyCredential)throw new Error('This browser does not know passkeys. Try another browser.');
  const {options:o}=await send('/passkey/start',{...base,what});
  const list=(l)=>(l||[]).map((id)=>({type:'public-key',id:un(id)}));
  let a;
  try{
    if(what==='signin'){
      const c=await navigator.credentials.get({publicKey:{challenge:un(o.challenge),rpId:o.rpId,userVerification:'required',timeout:300000}});
      const r=c.response;
      a={id:c.id,clientDataJSON:b64(r.clientDataJSON),authenticatorData:b64(r.authenticatorData),signature:b64(r.signature),userHandle:r.userHandle?b64(r.userHandle):''};
    }else{
      const c=await navigator.credentials.create({publicKey:{challenge:un(o.challenge),rp:{id:o.rpId,name:'Flisk'},user:{id:new TextEncoder().encode(o.userId),name:o.name,displayName:o.name},pubKeyCredParams:o.algs.map((alg)=>({type:'public-key',alg})),excludeCredentials:list(o.known),authenticatorSelection:{residentKey:'required',requireResidentKey:true,userVerification:'required'},attestation:'none',timeout:300000}});
      const r=c.response;const key=r.getPublicKey();
      if(!key)throw new Error('This device makes a kind of passkey that we cannot use yet.');
      a={id:c.id,clientDataJSON:b64(r.clientDataJSON),authenticatorData:b64(r.getAuthenticatorData()),publicKey:b64(key),alg:r.getPublicKeyAlgorithm()};
    }
  }catch(e){
    if(e.name==='NotAllowedError')throw new Error('Nothing was changed. Try again when you are ready.');
    if(e.name==='InvalidStateError')throw new Error('This device has a passkey for this account already. Use another device, or take recovery codes.');
    throw e;
  }
  location.assign((await send('/passkey/finish',{...base,what,answer:a})).next);
}
for(const f of document.querySelectorAll('form[data-passkey]'))f.addEventListener('submit',async(ev)=>{
  ev.preventDefault();const b=f.querySelector('button');b.disabled=true;say('');
  try{await run(f.dataset.passkey,Object.fromEntries(new FormData(f)))}catch(e){say(e.message);b.disabled=false}
});`;

const hidden = (o) => Object.entries(o).map(([name, value]) => `<input type="hidden" name="${name}" value="${esc(value)}">`).join('');
const SAY = '<p id="say" role="status"></p><noscript><p>Passkeys need JavaScript.</p></noscript>';
const siteName = (origin) => SITES.find((s) => s.url === origin)?.name || new URL(origin).hostname;

/** The ways to sign in. origin: the site, or null for our own page. kinds: what is switched on. */
export function waysBody({ kinds, state, origin, githubUrl, googleUrl }) {
  return `<h1>Sign in</h1><p>${origin ? `to go on to ${esc(siteName(origin))}` : 'to see your accounts'}</p>
<div class="ways"><a class="btn" href="${esc(githubUrl)}">Continue with GitHub</a>${kinds.has('google') ? `<a class="btn" href="${esc(googleUrl)}">Continue with Google</a>` : ''}
${kinds.has('flisk') ? `<form data-passkey="signin">${hidden({ state })}<button>Use a passkey</button></form></div>${SAY}
<section class="card"><h2>New here, without GitHub?</h2><p>Make a Flisk account. You sign in with your finger, your face or the PIN of your device. There is no password, and we do not ask for your email.</p>
<form data-passkey="make">${hidden({ state })}<label>Your name <small>shown to you and on Flisk sites</small><input name="name" required maxlength="40" autocomplete="nickname"></label><button class="main">Make a Flisk account</button></form></section>
<details><summary>I have no device with my passkey</summary><form method="post" action="/recover">${hidden({ state })}<label>A recovery code <small>each one works once</small><input name="code" required autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="40"></label><button>Sign in with the code</button></form></details>` : '</div>'}`;
}

const day = (ms) => new Date(ms).toISOString().slice(0, 10);
const KIND = { github: 'GitHub', google: 'Google', flisk: 'Flisk account' };
const press = (hash, what, label, more = {}, css = '') => `<form method="post" action="/manage">${hidden({ account: hash, do: what, ...more })}<button${css && ` class="${css}"`}>${label}</button></form>`;

function accountCard(a, kinds) {
  const own = a.kind === 'flisk';
  const waiting = a.state === 'pending';
  const add = (main) => `<form data-passkey="add">${hidden({ account: a.hash })}<button${main ? ' class="main"' : ''}>Add a passkey on another device</button></form>`;
  const keys = own ? `<h3>Passkeys</h3><ul>${a.passkeys.map((p, i) => `<li><span>Passkey ${i + 1}, added ${day(p.created)}</span>${a.passkeys.length > 1 && a.fresh ? press(a.hash, 'remove-passkey', 'Remove', { passkey: p.id }) : ''}</li>`).join('')}</ul>${waiting ? '' : `<p>${a.codes ? `You have ${a.codes} recovery codes left.` : 'You have no recovery codes.'}</p>`}` : '';
  const agents = kinds.has('agent') && !waiting ? `<h3>Agent accounts</h3><p>An account that you open when you act as your agent on a site. The agent itself gets no access by it.</p>${a.agents.length ? `<ul>${a.agents.map((g) => `<li><span>${esc(g.name)}</span>${a.fresh ? press(a.hash, 'remove-agent', 'Delete', { agent: g.id }) : ''}</li>`).join('')}</ul>` : ''}
${a.opens.length ? `<details><summary>When you opened them</summary><ul>${a.opens.map((o) => `<li>${esc(o.name)} on ${esc(siteName(o.site))}, ${new Date(o.at).toISOString().slice(0, 16).replace('T', ' ')} UTC</li>`).join('')}</ul><p><small>The last 10, for ${OPENS_DAYS} days.</small></p></details>` : ''}
${a.fresh ? `<form method="post" action="/manage">${hidden({ account: a.hash, do: 'add-agent' })}<label>Name of the agent<input name="name" required maxlength="40" autocomplete="off"></label><button>Make an agent account</button></form>` : ''}` : '';
  const head = `<section class="card"><h2>${esc(a.handle)}</h2><p><small>${KIND[a.kind]}</small></p>`;
  if (waiting) return `${head}<h3>One more step</h3><p>If you lose your only device, you lose this account. So give it a second way in. An account without one is deleted after a day.</p>${a.fresh ? `<div class="acts">${press(a.hash, 'codes', 'Get recovery codes', {}, 'main')}${add(false)}</div>` : AGAIN}</section>`;
  const gone = a.kind === 'github' ? '<p><a href="https://account.flisk.si/your-data">Get a copy of your data, or delete it</a></p>'
    : a.fresh ? `<div class="acts">${press(a.hash, 'copy', 'Get a copy of what login keeps')}</div><details><summary>Delete this account</summary><p>This deletes the account, its ways to sign in and its agent accounts here. What you kept on a Flisk site stays there, so delete it on the site first. Nobody can bring the account back.</p>${press(a.hash, 'delete', 'Delete this account')}</details>` : '';
  return `${head}${keys}${own && a.fresh ? `<div class="acts">${add(false)}${press(a.hash, 'codes', 'Make new recovery codes')}</div>` : ''}${agents}${gone}${a.fresh ? '' : AGAIN}</section>`;
}
const AGAIN = '<p>To change something here, sign in to this account again. Your last sign-in is more than an hour ago.</p><p><a class="btn" href="/manage/sign-in">Sign in again</a></p>';

/** login.flisk.si/manage. accounts: those of this browser with what manageAt says. goOn: { state, origin } of a sign-in that waits. */
export function manageBody({ accounts, kinds, goOn, notice = '' }) {
  const ready = goOn ? accounts.filter((a) => a.kind === 'flisk' && a.state === 'active' && a.fresh) : [];
  const on = ready.length ? `<div class="acts">${ready.map((a) => `<form method="post" action="/accounts">${hidden({ state: goOn.state, do: 'use', account: a.hash })}<button class="main">Go on to ${esc(siteName(goOn.origin))} as ${esc(a.handle)}</button></form>`).join('')}</div>` : '';
  return `<h1>Your accounts here</h1>${notice && `<p role="status"><b>${esc(notice)}</b></p>`}${on}${SAY}${accounts.map((a) => accountCard(a, kinds)).join('') || '<p>No account is signed in here.</p>'}<p><a class="btn" href="/manage/sign-in">Sign in to another account</a></p>`;
}

/** The only time a person sees the codes. */
export const codesBody = (codes, hash) => `<h1>Your recovery codes</h1><p>Each code signs you in once, when you have no device with your passkey. Keep them where you keep important papers. We cannot show them again, and older codes do not work any more.</p>
<ol class="codes">${codes.map((c) => `<li><code>${c}</code></li>`).join('')}</ol>${press(hash, 'saved', 'I saved them', {}, 'main')}`;
