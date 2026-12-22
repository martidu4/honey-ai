// /api/v1/ioc must never invent data: empty list and no date without a feed file.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import handler from '../api/v1/ioc.js';

async function call(file) {
  const dir = mkdtempSync(join(tmpdir(), 'ioc-'));
  mkdirSync(join(dir, 'public'));
  if (file !== undefined) writeFileSync(join(dir, 'public', 'ioc-data.json'), file);
  const cwd = process.cwd();
  process.chdir(dir);
  const res = { setHeader() {}, status(c) { this.code = c; return this; }, json(o) { this.obj = o; return this; } };
  try { await handler({}, res); } finally { process.chdir(cwd); }
  assert.equal(res.code, 200);
  assert.doesNotMatch(JSON.stringify(res.obj), /openclaw|localhost/i);
  return res.obj;
}

test('no feed file, broken JSON or no indicators list: empty feed without a date', async () => {
  for (const file of [undefined, '{', 'null', '{"generated":"2026-01-01"}']) {
    const o = await call(file);
    assert.deepEqual(o.indicators, []);
    assert.equal(o.generated, null);
  }
});

test('feed file is served as is, without the LAN dashboard address', async () => {
  const o = await call(JSON.stringify({
    feed: 'OpenClaw Threat Intelligence', generated: '2026-12-22T10:00', dashboard: 'http://localhost:9090 (LAN only)',
    indicators: [{ type: 'ip', value: '203.0.113.7' }],
  }));
  assert.equal(o.generated, '2026-12-22T10:00');
  assert.equal(o.indicators[0].value, '203.0.113.7');
});
