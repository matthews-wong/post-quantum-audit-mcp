#!/usr/bin/env node
import { readFile, realpath } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { createCore } from './core.js';
import { readTrafficFile } from './cloudflare.js';

const usage = `Usage:
  pqc-helper serve [--workspace PATH] [--allow-tls]
  pqc-helper sources [QUERY] [--live-only]
  pqc-helper document SOURCE [--find PHRASE] [--start-line N] [--expected-sha256 HEX]
  pqc-helper cbom PATH [--workspace PATH] [--cursor CURSOR]
  pqc-helper search [QUERY]
  pqc-helper guide briefing|cloudflare|stack|primitives|audit
  pqc-helper scan [PATH] [--workspace PATH] [--max-files N] [--max-findings N]
  pqc-helper audit [PATH] [--workspace PATH] [--inventory FILE] [--cloudflare-log FILE]
  pqc-helper assess INVENTORY.json
  pqc-helper cloudflare-traffic LOGPUSH.json
  pqc-helper tls HOST [--port N] [--hybrid-only]
`;

const scanFlags = { workspace: { type: 'string' }, 'max-files': { type: 'string' }, 'max-findings': { type: 'string' } };
const commands = {
  serve: { workspace: { type: 'string' }, 'allow-tls': { type: 'boolean' } },
  sources: { 'live-only': { type: 'boolean' } },
  document: { find: { type: 'string' }, 'start-line': { type: 'string' }, 'expected-sha256': { type: 'string' } },
  cbom: { workspace: { type: 'string' }, cursor: { type: 'string' } },
  search: {},
  guide: {},
  scan: scanFlags,
  audit: { ...scanFlags, inventory: { type: 'string' }, 'cloudflare-log': { type: 'string' } },
  assess: {},
  'cloudflare-traffic': {},
  tls: { port: { type: 'string' }, 'hybrid-only': { type: 'boolean' } }
};
const print = data => process.stdout.write(JSON.stringify(data, null, 2) + '\n');
const optionalNumber = value => value === undefined ? undefined : Number(value);
const [command, ...args] = process.argv.slice(2);

try {
  if (!command || command === '--help') {
    process.stdout.write(usage);
  } else {
    if (!Object.hasOwn(commands, command)) throw new Error('Unknown command. Run --help.');
    const { positionals, values } = parseArgs({ args, allowPositionals: true, options: commands[command] });
    const [first] = positionals;
    if (positionals.length > (command === 'serve' ? 0 : 1)) throw new Error('Unexpected positional argument.');
    const workspace = values.workspace ?? process.cwd();
    const scope = { path: first, maxFiles: optionalNumber(values['max-files']), maxFindings: optionalNumber(values['max-findings']) };
    if (command === 'serve') {
      const { serve } = await import('./server.js');
      await serve(workspace, { allowTls: values['allow-tls'] });
    } else {
      const { operations } = createCore({ workspace, allowTls: command === 'tls' });
      switch (command) {
        case 'sources':
          print(await operations.sources.run({ query: first, liveOnly: values['live-only'] }));
          break;
        case 'document':
          print(await operations.read_document.run({ source: first, find: values.find, startLine: optionalNumber(values['start-line']), expectedSha256: values['expected-sha256'] }));
          break;
        case 'cbom':
          if (!first) throw new Error('Select a workspace-relative CBOM file.');
          print(await operations.review_cbom.run({ path: first, cursor: values.cursor }));
          break;
        case 'search':
          print(await operations.search.run({ query: first }));
          break;
        case 'guide':
          process.stdout.write((await operations.read_guide.run({ topic: first })).body);
          break;
        case 'scan':
          print(await operations.scan.run(scope));
          break;
        case 'audit':
          print(await operations.audit.run({
            ...scope,
            inventory: values.inventory ? JSON.parse(await readFile(values.inventory, 'utf8')) : undefined,
            cloudflareRows: values['cloudflare-log'] ? await readTrafficFile(await realpath(values['cloudflare-log'])) : undefined
          }));
          break;
        case 'assess':
          if (!first) throw new Error('Provide an inventory JSON file.');
          print(await operations.assess.run(JSON.parse(await readFile(first, 'utf8'))));
          break;
        case 'cloudflare-traffic':
          if (!first) throw new Error('Provide a Cloudflare JSON or NDJSON export.');
          print(await operations.cloudflare_traffic.run({ rows: await readTrafficFile(await realpath(first)) }));
          break;
        case 'tls':
          print(await operations.tls_observe.run({ host: first, port: optionalNumber(values.port), hybridOnly: values['hybrid-only'] }));
          break;
      }
    }
  }
} catch (error) {
  process.stderr.write(error.message + '\n');
  process.exitCode = 1;
}
