import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { readDocument } from '../src/documents.js';
import { reviewCbom } from '../src/cbom.js';

test('document citations, paging and lookup errors describe fetched text', async () => {
  const body = Array.from({ length: 40 }, (_, i) => 'Section ' + i).join('\n');
  const request = async (url, options) => {
    assert.equal(url, 'https://www.rfc-editor.org/rfc/rfc10024.txt');
    assert.equal(options.redirect, 'error');
    return new Response(body, { headers: { 'last-modified': 'Tue, 10 Nov 2026 12:00:00 GMT' } });
  };
  const first = await readDocument({ source: 'hybrid', find: 'section 8' }, request);
  assert.equal(first.startLine, 9);
  assert.equal(first.nextLine, 25);
  const second = await readDocument({ source: 'hybrid', startLine: first.nextLine }, request);
  assert.match(second.passage, /^Section 24/);
  assert.equal(first.sha256, second.sha256);
  assert.equal(second.nextLine, null);
  assert.equal((await readDocument({ source: 'hybrid', find: 'absent' }, request)).startLine, null);
  await assert.rejects(readDocument({ source: 'https://example.org' }, request));
  await assert.rejects(readDocument({ source: 'hybrid' }, async () => new Response('login', { headers: { 'content-type': 'text/html' } })), /unexpected document format/);
  await assert.rejects(readDocument({ source: 'hybrid' }, async () => new Response('x'.repeat(1048577))), /1 MiB/);
});

test('CBOM review follows nested algorithms and keeps evidence static', async () => {
  const root = fileURLToPath(new URL('../examples/', import.meta.url));
  const result = await reviewCbom(root, 'crypto-bom.json');
  assert.equal(result.coverage.components, 3);
  assert.deepEqual(result.assessment.observations.map(row => row.status), ['pq-kex-indicated', 'classical-authentication']);
  assert.ok(result.assessment.observations.every(row => row.evidence === 'static'));
  await assert.rejects(reviewCbom(root, '../package.json'), /workspace/);
  await assert.rejects(reviewCbom(root, 'inventory.json'), /CycloneDX/);
});
