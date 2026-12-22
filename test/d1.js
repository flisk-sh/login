// Test-only: enough of D1 on bun's SQLite. batch is one transaction, as on Cloudflare.
import { Database } from 'bun:sqlite';
import { readFileSync } from 'node:fs';

export const SCHEMA = readFileSync(new URL('../schema.sql', import.meta.url), 'utf8');
export function fakeD1() {
  const raw = new Database(':memory:');
  raw.exec(SCHEMA);
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    first: async () => raw.query(sql).get(...args),
    all: async () => ({ results: raw.query(sql).all(...args) }),
    run: async () => ({ meta: raw.query(sql).run(...args) }),
    now: () => raw.query(sql).run(...args),
  });
  return { raw, prepare: (sql) => stmt(sql), batch: async (list) => raw.transaction(() => list.map((s) => s.now()))() };
}
