import assert from 'node:assert/strict';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { createCore } from '../src/core.js';

test('each core coordinates its own scan and audit callers without a transport', async () => {
  const workspace = fileURLToPath(new URL('../examples/', import.meta.url));
  const first = createCore({ workspace }).operations;
  const second = createCore({ workspace }).operations;
  const started = Promise.withResolvers();
  const resume = Promise.withResolvers();
  const scope = { path: 'inventory.json' };
  const pending = first.scan.run(scope, { onProgress() {
    started.resolve();
    return resume.promise;
  } });
  try {
    await started.promise;
    await assert.rejects(first.audit.run(scope), /already running/);
    assert.equal((await second.audit.run(scope)).staticScan.coverage.filesScanned, 1);
  } finally {
    resume.resolve();
    await pending;
  }
  assert.equal((await first.audit.run(scope)).staticScan.coverage.filesScanned, 1);
});
