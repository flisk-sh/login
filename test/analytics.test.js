import { expect, test } from 'bun:test';
import worker from '../src/index.js';

test('the sign-in page carries the Flisk analytics snippet in the head, and the CSP allows it', async () => {
  const res = await worker.fetch(new Request('https://login.flisk.si/'), { PUBLIC_ORIGIN: 'https://login.flisk.si' });
  const html = await res.text();
  expect(html).toContain('<script defer data-domain="login.flisk.si" src="https://flisk.sh/a.js"></script>');
  expect(html.indexOf('a.js')).toBeLessThan(html.indexOf('<title>'));
  const csp = res.headers.get('content-security-policy') || '';
  expect(csp).toMatch(/script-src[^;]*https:/);
  expect(csp).toMatch(/connect-src[^;]*https:/);
});
