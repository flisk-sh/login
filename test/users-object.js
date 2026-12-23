// Test-only: the real Users object on bun's SQLite, with just enough of a Durable Object's storage.
import { Database } from 'bun:sqlite';
import { mock } from 'bun:test';

mock.module('cloudflare:workers', () => ({ DurableObject: class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } } }));
const { Users } = await import('../src/users-object.js');

// The binding login has in wrangler.toml. `raw` is the object's database; `asked` is what the Worker asked for.
export function fakeUsers() {
  const raw = new Database(':memory:');
  const exec = (sql, ...args) => {
    if (!args.length && sql.includes(';\n')) { raw.exec(sql); return { toArray: () => [] }; }
    const rows = raw.query(sql).all(...args);
    return { toArray: () => rows };
  };
  const object = new Users({ storage: { sql: { exec }, transactionSync: (run) => raw.transaction(run)() } }, {});
  const asked = [];
  return { raw, asked, object, jurisdiction: (where) => ({ getByName: (name) => (asked.push(`${where}/${name}`), object) }) };
}
