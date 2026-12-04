import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createCore } from '../src/core.js';
import { createMcpServer } from '../src/server.js';

const workspace = fileURLToPath(new URL('../examples/', import.meta.url));

async function connect(t, options = {}) {
  const core = createCore({ workspace, request: () => assert.fail('Unexpected publisher request'), ...options });
  const server = createMcpServer(core);
  const client = new Client({ name: 'workflow-eval', version: '1' });
  const [toServer, toClient] = InMemoryTransport.createLinkedPair();
  await server.connect(toClient);
  await client.connect(toServer);
  t.after(() => client.close());
  return { core, client, call: (name, args) => client.callTool({ name, arguments: args }) };
}

test('planning can discover a dated guide without touching the workspace or a publisher', async t => {
  const { client, core, call } = await connect(t, { workspace: workspace + 'absent-planning-workspace' });
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map(t => t.name), Object.keys(core.operations).map(id => 'pqc_' + id));
  assert.ok(!core.operations.tls_observe);
  assert.ok(createCore({ workspace, allowTls: true }).operations.tls_observe);
  const prompt = await client.getPrompt({ name: 'pqc_migration_review', arguments: { stack: 'OpenSSH' } });
  const instructions = prompt.messages[0].content.text;
  for (const name of instructions.match(/pqc_\w+/g)) assert.ok(tools.some(tool => tool.name === name), name);
  const found = (await call('pqc_search', { query: 'OpenSSH' })).structuredContent;
  const guide = (await call('pqc_read_guide', { topic: found.guides[0].id })).structuredContent;
  assert.equal(guide.id, 'stack');
  assert.ok(guide.sources.some(ref => ref.url === 'https://www.openssh.org/pq.html'));
  const resource = await client.readResource({ uri: 'pqc://knowledge/' + guide.id });
  assert.equal(resource.contents[0].text, guide.body);
  assert.deepEqual(await core.operations.read_guide.run({ topic: guide.id }), guide);
  await assert.rejects(core.operations.scan.run({ pth: '.' }), /pth/);
});

test('a deployment review distinguishes static declarations, observed groups and missing authentication', async t => {
  const { call, core } = await connect(t);
  const cbom = (await call('pqc_review_cbom', { path: 'crypto-bom.json' })).structuredContent;
  assert.equal(cbom.page.nextCursor, null);
  assert.ok(cbom.assessment.observations.every(row => row.evidence === 'static'));
  const telemetry = (await call('pqc_cloudflare_traffic_file', { path: 'cloudflare-logpush.ndjson' })).structuredContent;
  assert.equal(telemetry.visitor.hybrid, 2);
  assert.equal(telemetry.origin.hybrid, 0);
  assert.equal(telemetry.origin.missing, 1);
  const inventory = JSON.parse(await readFile(new URL('../examples/inventory.json', import.meta.url)));
  inventory.assets.push({ id: 'visitor-to-edge', role: 'authentication', algorithm: '  ', evidence: 'verified-chain' });
  const args = { inventory, path: 'inventory.json' };
  const result = (await call('pqc_audit', args)).structuredContent;
  assert.deepEqual(result, await core.operations.audit.run(args));
  assert.deepEqual(result.assessment.evidenceGaps, [
    { id: 'visitor-to-edge', role: 'authentication', gap: 'deployment-evidence-needed' },
    { id: 'edge-to-origin', role: 'authentication', gap: 'deployment-evidence-needed' }
  ]);
  assert.ok(result.assessment.observations.some(row => row.id === 'edge-to-origin' && row.status === 'classical-kex' && row.priority === 'high'));
});

test('a changed publisher passage invalidates the continuation and a restart yields one citable version', async t => {
  const lines = Array.from({ length: 32 }, (_, i) => 'Example line ' + i).join('\n');
  let body = lines;
  const { call } = await connect(t, { request: () => new Response(body) });
  const { sources } = (await call('pqc_sources', { query: 'cf-origin', liveOnly: true })).structuredContent;
  const source = sources[0].id;
  const first = (await call('pqc_read_document', { source })).structuredContent;
  body = 'Revised\n' + lines;
  const stale = await call('pqc_read_document', { source, startLine: first.nextLine, expectedSha256: first.sha256 });
  assert.equal(stale.isError, true);
  assert.equal(stale.structuredContent, undefined);
  const updated = (await call('pqc_read_document', { source })).structuredContent;
  const next = (await call('pqc_read_document', { source, startLine: updated.nextLine, expectedSha256: updated.sha256 })).structuredContent;
  assert.equal(next.startLine, updated.endLine + 1);
  assert.equal(next.sha256, updated.sha256);
  assert.notEqual(next.sha256, first.sha256);
  assert.equal(next.citation, sources[0].url);
  assert.ok(Number.isFinite(Date.parse(next.retrievedAt)));
});

test('publisher outage leaves dated fallback evidence available and supplies no live citation', async t => {
  let requests = 0;
  const { call } = await connect(t, { request() {
    requests++;
    return new Response('unavailable', { status: 503 });
  } });
  const failure = await call('pqc_read_document', { source: 'cf-origin' });
  assert.equal(failure.isError, true);
  assert.match(failure.content[0].text, /503/);
  assert.equal(failure.structuredContent, undefined);
  const guide = (await call('pqc_read_guide', { topic: 'cloudflare' })).structuredContent;
  assert.match(guide.reviewed, /^\d{4}-\d{2}-\d{2}$/);
  assert.ok(guide.sources.some(source => source.id === 'cf-origin'));
  assert.equal(guide.retrievedAt, undefined);
  assert.equal(requests, 1);
});
