import { test, expect } from 'bun:test';
import { handle } from '../src/index.js';

test('the home page carries the shared Flisk header', async () => {
  const res = await handle(new Request('https://login.flisk.si/'), {});
  expect(await res.text()).toContain('https://flisk.si/assets/bar.js');
});
