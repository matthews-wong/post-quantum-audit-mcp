import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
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

test('CLI and MCP paginate the same CBOM and reject a cursor after a change', async t => {
  const root = await mkdtemp(join(tmpdir(), 'cbom-pages-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const components = Array.from({ length: 101 }, (_, i) => ({
    type: 'cryptographic-asset', name: i === 100 ? 'ECDSA' : 'ML-DSA-65',
    cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'signature' } }
  }));
  components.splice(99, 0, { type: 'cryptographic-asset', name: 'certificate', cryptoProperties: { assetType: 'certificate' } });
  const file = join(root, 'bom.json');
  const body = JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components });
  await writeFile(file, body);
  const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));
  const first = JSON.parse(execFileSync(process.execPath, [cli, 'cbom', 'bom.json', '--workspace', root]));
  assert.equal(first.page.total, 101);
  assert.equal(first.page.returned, 100);
  const client = new Client({ name: 'pagination-test', version: '1' });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [cli, 'serve', '--workspace', root] }));
  t.after(() => client.close());
  const args = { name: 'pqc_review_cbom', arguments: { path: 'bom.json', cursor: first.page.nextCursor } };
  const last = (await client.callTool(args)).structuredContent;
  assert.equal(last.coverage.unsupportedAssets, 1);
  assert.equal(last.page.nextCursor, null);
  assert.equal(last.page.returned, 1);
  assert.equal(last.assessment.observations[0].status, 'classical-authentication');
  await writeFile(file, body + '\n');
  const stale = await client.callTool(args);
  assert.equal(stale.isError, true);
  assert.match(stale.content[0].text, /changed/);
});

test('document continuation can require identical publisher bytes and honor cancellation', async () => {
  const request = async () => new Response('a\nb\nc');
  const first = await readDocument({ source: 'hybrid' }, request);
  const next = { source: 'hybrid', startLine: 2, expectedSha256: first.sha256 };
  assert.equal((await readDocument(next, request)).passage, 'b\nc');
  await assert.rejects(readDocument(next, async () => new Response('a\nc')), /changed/);
  const controller = new AbortController();
  await assert.rejects(readDocument(next, async (_url, { signal }) => {
    controller.abort();
    signal.throwIfAborted();
  }, controller.signal), { name: 'AbortError' });
});
