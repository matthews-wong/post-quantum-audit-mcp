import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:tls';
import { createServer as createTcpServer } from 'node:net';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { assess } from '../src/assess.js';
import { guide, index, search } from '../src/knowledge.js';
import { rules } from '../src/rules.js';
import { scanWorkspace } from '../src/scan.js';
import { observeTls } from '../src/tls.js';
import { summarizeCloudflare } from '../src/cloudflare.js';

const cli = fileURLToPath(new URL('../src/cli.js', import.meta.url));

async function scratch(t) {
  const root = await mkdtemp(join(tmpdir(), 'pqc-helper-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

function generateCert(dir) {
  const key = join(dir, 'fixture.key');
  const cert = join(dir, 'fixture.crt');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-nodes', '-keyout', key, '-out', cert, '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-days', '1'], { stdio: 'ignore' });
  return { key, cert };
}

test('dated guides resolve every registered source and search by topic', () => {
  const ids = new Set(index.sources.map(source => source.id));
  assert.equal(ids.size, index.sources.length);
  for (const entry of index.guides) {
    const item = guide(entry.id);
    assert.match(item.body, /^#/);
    for (const source of item.sources) assert.equal(new URL(source.url).protocol, 'https:');
  }
  for (const rule of rules) assert.ok(rule.sources.every(id => ids.has(id)));
  assert.equal(search('Cloudflare origin').guides[0].id, 'cloudflare');
  assert.equal(search('').guides.length, index.guides.length);
  assert.equal(search('zzzzzzzz').guides.length, 0);
});

test('scan finds configuration and algorithms without emitting source or skipped secrets', async t => {
  const root = await scratch(t);
  await mkdir(join(root, 'dist'));
  await mkdir(join(root, 'service'));
  await mkdir(join(root, 'node_modules'));
  await writeFile(join(root, '.gitignore'), 'dist/\nservice/*.json\n');
  await writeFile(join(root, 'dist/compiled.js'), 'X25519');
  await writeFile(join(root, 'node_modules/fake.js'), 'X25519');
  await writeFile(join(root, 'service/.gitignore'), '!config.json\n');
  await writeFile(join(root, 'service/config.json'), '{"verify":false,"jwt":"RS256","value":"synthetic-secret"}');
  await writeFile(join(root, 'app.go'), 'var min = tls.VersionTLS11\nvar group = tls.X25519MLKEM768\n// sha256\n');
  await writeFile(join(root, '.env'), 'TOKEN=synthetic-env-secret');
  await writeFile(join(root, 'secrets.txt'), '-----BEGIN PRIVATE KEY-----\nsynthetic-key');
  await symlink(join(root, 'app.go'), join(root, 'copy.go'));
  const report = await scanWorkspace(root);
  assert.equal(report.coverage.secretsSkipped, 2);
  assert.equal(report.coverage.linksSkipped, 1);
  assert.equal(report.coverage.ignored, 2);
  assert.ok(report.findings.some(finding => finding.id === 'tls-legacy' && finding.line === 1));
  assert.ok(report.findings.some(finding => finding.id === 'pqc-key-establishment' && finding.line === 2));
  assert.ok(report.findings.some(finding => finding.id === 'tls-validation' && finding.path === 'service/config.json'));
  assert.doesNotMatch(JSON.stringify(report), /synthetic|compiled\.js|copy\.go/);
  await assert.rejects(scanWorkspace(root, { path: '..' }), /configured workspace/);
  await assert.rejects(scanWorkspace(root, { path: 'copy.go' }), /real workspace/);
  assert.equal((await scanWorkspace(root, { path: 'dist/compiled.js' })).coverage.ignored, 1);
  assert.equal((await scanWorkspace(root, { maxFiles: 1 })).coverage.traversalLimitReached, true);
  const capped = await scanWorkspace(root, { maxFindings: 1 });
  assert.equal(capped.coverage.findingsOmitted, report.findings.length - 1);
  assert.equal(capped.findings[0].priority, 'high');
});

test('assessment evaluates role, evidence, retention and provider individually', () => {
  const report = assess({ stack: ['cloudflare'], assets: [
    { id: 'edge', role: 'key-establishment', algorithm: 'X25519MLKEM768', evidence: 'negotiated' },
    { id: 'edge', role: 'authentication', algorithm: 'RSA', evidence: 'verified-chain' },
    { id: 'origin', role: 'key-establishment', algorithm: 'X25519', evidence: 'negotiated', retentionYears: 10 },
    { id: 'origin', role: 'authentication' },
    { id: 'internal', role: 'key-establishment', algorithm: 'ML-KEM-768', evidence: 'static' },
    { id: 'cache', role: 'hashing', algorithm: 'SHA-256', evidence: 'static' },
    { id: 'passwords', role: 'password-storage', algorithm: 'SHA-256', evidence: 'static' }
  ] });
  assert.deepEqual(report.observations.map(item => item.status), [
    'pq-kex-observed', 'classical-authentication', 'classical-kex', 'evidence-gap', 'pq-kex-indicated',
    'symmetric-review', 'password-kdf-review'
  ]);
  assert.equal(report.observations[2].priority, 'high');
  assert.equal(report.recommendations[0].stack, 'cloudflare');
  assert.ok(report.sources.some(source => source.id === 'cf-guide'));
});

test('CLI and MCP transport work from a separate working directory', async t => {
  const root = await scratch(t);
  await writeFile(join(root, 'tls.conf'), 'ssl_protocols TLSv1.1;\n');
  const cwd = fileURLToPath(new URL('..', import.meta.url));
  for (const name of ['post-quantum-audit', 'post-quantum-migrate']) {
    assert.equal(await readFile(join(cwd, '.agents/skills', name, 'SKILL.md'), 'utf8'),
      await readFile(join(cwd, '.claude/skills', name, 'SKILL.md'), 'utf8'));
  }
  const transport = new StdioClientTransport({ command: process.execPath, args: [cli, 'serve', '--workspace', root], cwd: root, stderr: 'pipe' });
  const client = new Client({ name: 'integration-test', version: '1.0.0' });
  t.after(() => client.close());
  await client.connect(transport);
  assert.deepEqual((await client.listTools()).tools.map(tool => tool.name),
    ['pqc_search', 'pqc_read_guide', 'pqc_scan', 'pqc_audit', 'pqc_assess', 'pqc_cloudflare_traffic', 'pqc_cloudflare_traffic_file', 'pqc_sources', 'pqc_read_document', 'pqc_review_cbom']);
  assert.equal((await client.listResources()).resources.length, 5);
  assert.match((await client.readResource({ uri: 'pqc://knowledge/cloudflare' })).contents[0].text, /Origin authentication/);
  const catalog = await client.callTool({ name: 'pqc_sources', arguments: { query: 'cloudflare', liveOnly: true } });
  assert.ok(catalog.structuredContent.sources.some(item => item.id === 'cf-origin'));
  const prompt = await client.getPrompt({ name: 'pqc_migration_review', arguments: { stack: 'Go' } });
  assert.match(prompt.messages[0].content.text, /Go/);
  const read = await client.callTool({ name: 'pqc_read_guide', arguments: { topic: 'briefing' } });
  assert.equal(read.structuredContent.id, 'briefing');
  const mcpReport = await client.callTool({ name: 'pqc_scan', arguments: {} });
  const cliReport = JSON.parse(execFileSync(process.execPath, [cli, 'scan'], { cwd: root, encoding: 'utf8' }));
  assert.deepEqual(mcpReport.structuredContent, cliReport);
  assert.equal(cliReport.findings[0].id, 'tls-legacy');
  const audit = await client.callTool({ name: 'pqc_audit', arguments: {
    inventory: {
      assets: [{ id: 'edge', role: 'key-establishment', algorithm: 'X25519MLKEM768', evidence: 'negotiated' }],
      expected: [{ id: 'edge', roles: ['key-establishment', 'authentication'] }]
    },
    cloudflareRows: [{ ClientTLSKeyExchangeGroup: 'X25519MLKEM768' }]
  } });
  assert.equal(audit.structuredContent.staticScan.findings[0].id, 'tls-legacy');
  assert.deepEqual(audit.structuredContent.assessment.evidenceGaps,
    [{ id: 'edge', role: 'authentication', gap: 'missing-observation' }]);
  assert.equal(audit.structuredContent.cloudflareTraffic.origin.missing, 1);
  const rejected = await client.callTool({ name: 'pqc_scan', arguments: { path: '..' } });
  assert.equal(rejected.isError, true);
});

test('verified hybrid negotiation and local CA certificate detection', async t => {
  const root = await scratch(t);
  let files;
  try {
    files = generateCert(root);
  } catch {
    return t.skip('Certificate fixture needs OpenSSL with req -addext.');
  }
  const report = await scanWorkspace(root);
  assert.ok(report.findings.some(item => item.id === 'chrome-p256-ca'));
  assert.equal(report.coverage.secretsSkipped, 1);
  let server;
  try {
    server = createServer({
      key: await readFile(files.key), cert: await readFile(files.cert),
      minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768'
    }, socket => socket.end()).listen(0, '127.0.0.1');
    await once(server, 'listening');
  } catch (error) {
    if (error.code === 'ERR_CRYPTO_OPERATION_FAILED') return t.skip('Node.js TLS library lacks the hybrid group.');
    throw error;
  }
  t.after(() => new Promise(resolve => server.close(resolve)));
  const prior = process.env.SSL_CERT_FILE;
  process.env.SSL_CERT_FILE = files.cert;
  t.after(() => {
    if (prior === undefined) delete process.env.SSL_CERT_FILE;
    else process.env.SSL_CERT_FILE = prior;
  });
  const options = { host: '127.0.0.1', port: server.address().port, hybridOnly: true };
  const result = await observeTls(options);
  if (result.status === 'local-openssl-capability') return t.skip('OpenSSL executable lacks the hybrid group.');
  assert.equal(result.status, 'verified-handshake', JSON.stringify(result));
  assert.match(result.group, /^X25519MLKEM768$/i);
  assert.equal(result.hybridKeyEstablishment, true);
  delete process.env.SSL_CERT_FILE;
  const untrusted = await observeTls(options);
  assert.equal(untrusted.status, 'certificate-verification-failed');
  assert.equal(untrusted.hybridKeyEstablishment, null);
  await assert.rejects(observeTls({ host: '-help' }), /hostname/);
});

test('Cloudflare log summary preserves per-leg coverage and counts across unknowns', () => {
  const report = summarizeCloudflare({ rows: [
    { ClientTLSKeyExchangeGroup: 'X25519MLKEM768', OriginTLSKeyExchangeGroup: 'X25519' },
    { ClientTLSKeyExchangeGroup: 'x25519mlkem768', OriginTLSKeyExchangeGroup: '' },
    { ClientTLSKeyExchangeGroup: 'X25519Kyber768Draft00', OriginTLSKeyExchangeGroup: 'X25519MLKEM768' }
  ] });
  assert.equal(report.visitor.hybrid, 2);
  assert.equal(report.visitor.other, 1);
  assert.equal(report.origin.missing, 1);
  assert.equal(report.origin.classical, 1);
  assert.equal(report.origin.hybridShareOfReportedGroups, 0.5);
});

test('workspace Logpush tool matches inline and CLI results and recovers from invalid files and arguments', async t => {
  const root = await scratch(t);
  const client = new Client({ name: 'log-file-test', version: '1' });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [cli, 'serve', '--workspace', root] }));
  t.after(() => client.close());
  const call = args => client.callTool({ name: 'pqc_cloudflare_traffic_file', arguments: args });
  const rows = [
    { ClientTLSKeyExchangeGroup: 'X25519MLKEM768', OriginTLSKeyExchangeGroup: 'X25519', ClientRequestURI: '/private-request' },
    { ClientTLSKeyExchangeGroup: null }
  ];
  const expected = (await client.callTool({ name: 'pqc_cloudflare_traffic', arguments: { rows } })).structuredContent;
  for (const text of [JSON.stringify(rows), '\n' + rows.map(row => JSON.stringify(row)).join('\r\n\n')]) {
    await writeFile(join(root, 'log.json'), text);
    const result = await call({ path: 'log.json' });
    assert.deepEqual(result.structuredContent, expected);
    assert.ok(!JSON.stringify(result).includes('private-request'));
    assert.deepEqual(JSON.parse(execFileSync(process.execPath, [cli, 'cloudflare-traffic', 'log.json'], { cwd: root })), expected);
  }
  await symlink(join(root, 'log.json'), join(root, 'link'));
  for (const path of ['link', '../outside', 'absent']) assert.equal((await call({ path })).isError, true);
  for (const [text, message] of [
    ['{}\n\nprivate-request', /NDJSON at line 3/], ['[{}', /Invalid JSON array/],
    ['[false]', /record 1/], ['[]', /1 and 10,000/], ['{}\n'.repeat(10001), /10,000/],
    [' '.repeat(4 * 1024 * 1024 + 1), /4 MiB/]
  ]) {
    await writeFile(join(root, 'log.json'), text);
    const error = await call({ path: 'log.json' });
    assert.equal(error.isError, true);
    assert.match(error.content[0].text, message);
    assert.ok(!error.content[0].text.includes('private-request'));
  }
  const bad = await client.callTool({ name: 'pqc_scan', arguments: { pth: 'log.json' } });
  assert.equal(bad.isError, true);
  assert.match(bad.content[0].text, /pth/);
  assert.equal((await client.callTool({ name: 'pqc_scan', arguments: { maxFiles: 1 } })).structuredContent.coverage.entriesVisited, 1);
});

test('a client can cancel an audit at a progress notification and run a new scan', async t => {
  const root = await scratch(t);
  for (let batch = 0; batch < 10; batch++) {
    await Promise.all(Array.from({ length: 64 }, (_, i) => writeFile(join(root, (batch * 64 + i) + '.txt'), 'fixture')));
  }
  const client = new Client({ name: 'scan-cancel-test', version: '1' });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: [cli, 'serve', '--workspace', root] }));
  t.after(() => client.close());
  const controller = new AbortController();
  const progress = [];
  const audit = client.callTool({ name: 'pqc_audit', arguments: {} }, undefined, {
    signal: controller.signal, onprogress: update => {
      progress.push(update.progress);
      if (update.progress >= 256) controller.abort();
    }
  });
  await assert.rejects(audit);
  assert.deepEqual(progress, [0, 256]);
  const result = await client.callTool({ name: 'pqc_scan', arguments: { path: '0.txt' } });
  assert.equal(result.structuredContent.coverage.filesScanned, 1);
});

test('cancelling a TLS observation closes the pending handshake', { timeout: 5000 }, async t => {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); }
  catch { return t.skip('Handshake cancellation needs OpenSSL.'); }
  const server = createTcpServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const connected = once(server, 'connection');
  const controller = new AbortController();
  const observed = observeTls({ host: '127.0.0.1', port: server.address().port }, controller.signal);
  const rejected = assert.rejects(observed, { name: 'AbortError' });
  const [socket] = await connected;
  t.after(() => socket.destroy());
  const closed = once(socket, 'close');
  socket.resume();
  controller.abort();
  await rejected;
  await closed;
});
