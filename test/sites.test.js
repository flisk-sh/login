import { expect, spyOn, test } from 'bun:test';
import { problemsOf } from '../scripts/check-sites.mjs';
import { allowedReturn, handle } from '../src/index.js';
import { SITES } from '../src/sites.js';

const env = { PUBLIC_ORIGIN: 'https://login.flisk.si', GITHUB_CLIENT_ID: 'cid', STATE_SECRET: 's' };
const get = (path, e = env) => handle(new Request(`https://login.flisk.si${path}`), e);

test('every site on Flisk Login is one that login sends people back to, once', () => {
  for (const s of SITES.filter((x) => x.signIn)) expect(allowedReturn(`${s.url}/`)).not.toBeNull();
  expect(new Set(SITES.map((s) => s.url)).size).toBe(SITES.length);
  // A button without a picker would sign the same person in again.
  for (const s of SITES.filter((x) => x.switching)) expect(s.picker).toBe(true);
});

test('the page, the JSON and llms.txt show the list', async () => {
  const page = await (await get('/sites')).text();
  for (const s of SITES) expect(page).toContain(`<a href="${s.url}/">${s.name}</a>`);
  const json = await get('/sites.json');
  expect(json.headers.get('access-control-allow-origin')).toBe('*');
  expect((await json.json()).sites).toEqual(SITES);
  expect(await (await get('/llms.txt')).text()).toContain('- [Ship](https://ship.flisk.si/)');
});

test('a sign-in for a site that is not on the list works and is logged', async () => {
  const log = spyOn(console, 'error').mockImplementation(() => {});
  try {
    const start = (site, e) => get(`/start?return=${encodeURIComponent(`${site}/auth/done`)}`, e);
    expect((await start('https://new.flisk.si')).status).toBe(302);
    expect(log.mock.calls).toEqual([['site_not_on_list', 'https://new.flisk.si']]);
    log.mockClear();
    for (const s of ['https://chat.flisk.si', 'https://flisk.sh', 'https://connectors.flisk.si']) await start(s);
    await start('https://app.acme.com', { ...env, CLIENT_ORIGINS: 'https://app.acme.com' });
    expect(log).not.toHaveBeenCalled();
  } finally { log.mockRestore(); }
});

test('a sign-in goes back only to the one page of a site that takes it', async () => {
  const log = spyOn(console, 'error').mockImplementation(() => {});
  try {
    const status = async (to) => (await get(`/start?return=${encodeURIComponent(to)}`)).status;
    for (const s of SITES.filter((x) => x.signIn)) expect([s.name, await status(`${s.url}${s.donePath}?s=1`), await status(`${s.url}/privacy`), await status(`${s.url}${s.donePath}/../privacy`), await status(`${s.url}/`)]).toEqual([s.name, 302, 400, 400, 400]);
  } finally { log.mockRestore(); }
});

// code.flisk.si answers a visitor with its own page, whose link comes here with post=1 (flisk-sh/code app/hosted/gateway.ts).
test('a sign-in from the sign-in page of code.flisk.si is not logged', async () => {
  const log = spyOn(console, 'error').mockImplementation(() => {});
  try {
    const back = encodeURIComponent('https://code.flisk.si/__hosted/handoff?s=abc');
    expect((await get(`/start?post=1&return=${back}`)).status).toBe(302);
    expect(log).not.toHaveBeenCalled();
  } finally { log.mockRestore(); }
});

test('the daily check names each site that does not do what its line says', async () => {
  const site = { name: 'A', url: 'https://a.flisk.si', signIn: '/in', picker: true, donePath: '/done' };
  const back = `return=${encodeURIComponent('https://a.flisk.si/done?s=1')}`;
  const answer = (location) => async () => new Response(null, { status: 302, headers: { location } });
  expect(await problemsOf([site], answer(`https://login.flisk.si/start?${back}&prompt=select_account`))).toEqual([]);
  expect((await problemsOf([site], answer(`https://login.flisk.si/start?${back}`)))[0]).toContain('does not work');
  expect((await problemsOf([{ ...site, donePath: '/auth/done' }], answer(`https://login.flisk.si/start?${back}`)))[0]).toContain('comes back to /done');
  expect((await problemsOf([site], answer('https://github.com/')))[0]).toContain('does not go to Flisk Login');
  expect((await problemsOf([site], async () => { throw new Error('down'); }))[0]).toContain('no answer');
  expect(await problemsOf([{ ...site, signIn: null }], async () => { throw new Error('not asked'); })).toEqual([]);
});
