import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const workspace = fileURLToPath(new URL('../examples/', import.meta.url));
const composeFile = fileURLToPath(new URL('../compose.yaml', import.meta.url));
const composeArgs = ['compose', '-f', composeFile, 'run', '--rm', '-T', 'mcp'];
const dockerArgs = [
  'run', '--rm', '-i', '--read-only', '--mount', 'type=bind,source=' + workspace + ',target=/workspace,readonly',
  'post-quantum-audit-mcp:local'
];

async function check(args, tlsEnabled) {
  const client = new Client({ name: 'docker-smoke', version: '1' });
  const env = { ...process.env, PQC_WORKSPACE: workspace };
  try {
    await client.connect(new StdioClientTransport({ command: 'docker', args, env }));
    const { tools } = await client.listTools();
    assert.equal(tools.some(tool => tool.name === 'pqc_tls_observe'), tlsEnabled);
    const result = await client.callTool({ name: 'pqc_review_cbom', arguments: { path: 'crypto-bom.json' } });
    assert.ok(!result.isError, result.content[0]?.text);
    assert.equal(result.structuredContent.page.total, 2);
    console.log(args[0] + ' passed with ' + tools.length + ' tools and two mounted CBOM assets');
  } finally {
    await client.close();
  }
}

await check(dockerArgs, false);
await check(composeArgs, false);
await check([...composeArgs, 'serve', '--allow-tls'], true);
