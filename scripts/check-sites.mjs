#!/usr/bin/env bun
// Opens the sign-in address of every site in src/sites.js and compares what happens with its line. Run once a day by
// .github/workflows/sites.yml. It signs nobody in: it reads only where the site sends a browser.
import { SITES } from '../src/sites.js';

export async function problemsOf(sites, fetchImpl = fetch) {
  const checks = sites.filter((s) => s.signIn).map(async (s) => {
    const res = await fetchImpl(`${s.url}${s.signIn}?switch=1`, { redirect: 'manual', signal: AbortSignal.timeout(15000) }).catch((e) => e);
    if (!(res instanceof Response)) return `${s.name}: no answer (${res?.message || res})`;
    let to;
    try { to = new URL(res.headers.get('location') || '', s.url); } catch { to = null; }
    if (to?.origin !== 'https://login.flisk.si') return `${s.name}: ${s.signIn} does not go to Flisk Login (${res.status})`;
    let back = '';
    try { back = new URL(to.searchParams.get('return') ?? to.searchParams.get('redirect_uri') ?? '').pathname; } catch { /* said below */ }
    if (back !== s.donePath) return `${s.name}: comes back to ${back || 'no page'}, but sites.js says donePath: ${s.donePath}. Login refuses it`;
    const picker = to.searchParams.get('prompt') === 'select_account';
    return picker === s.picker ? '' : `${s.name}: the account picker ${picker ? 'works' : 'does not work'}, but sites.js says picker: ${s.picker}`;
  });
  return (await Promise.all(checks)).filter(Boolean);
}

if (import.meta.main) {
  const problems = await problemsOf(SITES);
  for (const p of problems) console.error(p);
  if (problems.length) process.exit(1);
  console.log('Every site does what the list says.');
}
