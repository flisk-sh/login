// The Thor OAuth client metadata document: public, self-describing, and served only for GET/HEAD.
import { describe, expect, test } from 'bun:test';
import { handle, THOR_CLIENT } from '../src/index.js';

const env = { PUBLIC_ORIGIN: 'https://login.flisk.si' };
const get = (path, init = {}) => handle(new Request('https://login.flisk.si' + path, init), env, {});

describe('/oauth/thor-client.json', () => {
  test('serves the document as JSON, and its client_id is its own URL', async () => {
    const r = await get('/oauth/thor-client.json');
    expect(r.status).toBe(200);
    expect(r.headers.get('content-type')).toContain('application/json');
    const doc = await r.json();
    expect(doc.client_id).toBe('https://login.flisk.si/oauth/thor-client.json');
    expect(doc).toEqual(THOR_CLIENT);
  });

  test('is a public PKCE client: no secret and no secret-like field', async () => {
    const doc = await (await get('/oauth/thor-client.json')).json();
    expect(doc.token_endpoint_auth_method).toBe('none');
    expect(Object.keys(doc).some((k) => /secret|password|private|^access_token|^refresh_token$|^api_?key/i.test(k))).toBe(false);
    expect(JSON.stringify(doc)).not.toMatch(/gho_|ghp_|BEGIN /);
  });

  test('redirect URIs are https on this host only', async () => {
    const doc = await (await get('/oauth/thor-client.json')).json();
    for (const u of doc.redirect_uris) expect(new URL(u).origin).toBe('https://login.flisk.si');
  });

  test('HEAD works, other methods are refused', async () => {
    expect((await get('/oauth/thor-client.json', { method: 'HEAD' })).status).toBe(200);
    expect((await get('/oauth/thor-client.json', { method: 'POST' })).status).toBe(405);
  });

  test('scope lists only the standard OpenID scopes plus offline_access', () => {
    expect(THOR_CLIENT.scope.split(' ').sort()).toEqual(['email', 'offline_access', 'openid', 'profile']);
  });
});
