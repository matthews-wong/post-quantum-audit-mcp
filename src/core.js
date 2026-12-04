import { resolve } from 'node:path';
import { realpath } from 'node:fs/promises';
import { catalogInput, documentInput, listSources, readDocument } from './documents.js';
import { reviewCbom, cbomInput } from './cbom.js';
import { z } from 'zod';
import { guide, index, search } from './knowledge.js';
import { resolveWithin, scanWorkspace } from './scan.js';
import { assess, assessInput } from './assess.js';
import { observeTls, tlsInput } from './tls.js';
import { logInput, readTrafficFile, summarizeCloudflare } from './cloudflare.js';

export const scanInput = {
  path: z.string().max(4096).default('.'),
  maxFiles: z.number().int().min(1).max(50000).default(20000),
  maxFindings: z.number().int().min(1).max(1000).default(500)
};
export const scanSchema = z.object(scanInput).strict();
export const auditInput = {
  ...scanInput,
  inventory: z.object(assessInput).strict().optional(),
  cloudflareRows: logInput.rows.optional()
};
export const auditSchema = z.object(auditInput).strict();

export async function auditWorkspace(workspace, { inventory, cloudflareRows, ...scope }, context) {
  return {
    staticScan: await scanWorkspace(workspace, scope, context),
    assessment: inventory ? assess(inventory) : null,
    cloudflareTraffic: cloudflareRows ? summarizeCloudflare({ rows: cloudflareRows }) : null,
    review: {
      inventorySupplied: Boolean(inventory),
      cloudflareTelemetrySupplied: Boolean(cloudflareRows),
      runbook: 'pqc://knowledge/audit'
    }
  };
}

export function createCore({ workspace = process.cwd(), allowTls = false, request = fetch } = {}) {
  workspace = resolve(workspace);
  const operations = Object.create(null);
  let activeScan;

  async function scanOnce({ signal }, run) {
    while (activeScan) {
      if (!activeScan.signal?.aborted) throw new Error('A workspace scan is already running.');
      await activeScan.finished;
    }
    signal?.throwIfAborted();
    const { promise: finished, resolve: release } = Promise.withResolvers();
    activeScan = { signal, finished };
    try {
      return await run();
    } finally {
      activeScan = undefined;
      release();
    }
  }

  function define(name, description, shape, handler, external = false) {
    const schema = z.strictObject(shape);
    operations[name] = Object.freeze({
      description, schema, external,
      async run(input = {}, context = {}) {
        context.signal?.throwIfAborted();
        return handler(schema.parse(input), context);
      }
    });
  }

  define('search', 'Find dated PQC research guides and primary sources by keyword. An empty query lists every guide.',
    { query: z.string().max(500).default('') }, ({ query }) => search(query));
  define('read_guide', 'Read the full standards, Cloudflare, stack, primitives or audit guide.',
    { topic: z.enum(index.guides.map(item => item.id)) }, ({ topic }) => guide(topic));
  define('scan', 'Read the configured workspace and report static crypto indicators with locations, coverage and source-backed actions.',
    scanInput, (input, context) => scanOnce(context, () => scanWorkspace(workspace, input, context)));
  define('audit', 'Combine workspace scanning with supplied inventory and Cloudflare traffic evidence in one audit. Supply expected roles per connection to flag evidence gaps.',
    auditInput, (input, context) => scanOnce(context, () => auditWorkspace(workspace, input, context)));
  define('assess', 'Triage supplied cryptographic inventory observations and get stack-specific migration actions.',
    assessInput, assess);
  define('cloudflare_traffic', 'Summarize hybrid, classical and missing negotiation evidence on both legs from selected Cloudflare Logpush request fields.',
    logInput, summarizeCloudflare);
  define('cloudflare_traffic_file', 'Summarize a workspace Cloudflare Logpush JSON array or NDJSON file locally. Accepts up to 4 MiB and 10,000 requests.',
    { path: z.string().min(1).max(4096).describe('Path to a log file inside the configured workspace.') },
    async ({ path }) => {
      const file = await resolveWithin(await realpath(workspace), path);
      return summarizeCloudflare({ rows: await readTrafficFile(file) });
    });
  define('sources', 'Search the publisher catalog by title, source ID, type or URL. Filter to sources with live text.', catalogInput, listSources);
  define('read_document', 'Fetch a current passage from a cataloged publisher. Locate a literal phrase and continue by line number.', documentInput, (input, { signal }) => readDocument(input, request, signal), true);
  define('review_cbom', 'Review declared algorithm components in a workspace CycloneDX 1.6 or 1.7 JSON file.', cbomInput,
    ({ path, cursor }) => reviewCbom(workspace, path, cursor));
  if (allowTls) {
    define('tls_observe', 'Verify a TLS 1.3 handshake to one explicitly selected endpoint and report its negotiated key agreement.',
      tlsInput, (input, { signal }) => observeTls(input, signal), true);
  }

  return {
    operations: Object.freeze(operations),
    guides: index.guides.map(({ id, title }) => ({ id, title }))
  };
}
