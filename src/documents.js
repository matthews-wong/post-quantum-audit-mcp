import { createHash } from 'node:crypto';
import { z } from 'zod';
import { index } from './knowledge.js';

const catalog = index.sources.map(source => {
  const url = new URL(source.url);
  const rfc = /\/(rfc\d+)\/?$/.exec(url.pathname);
  let liveUrl = null;
  if (url.hostname === 'developers.cloudflare.com') liveUrl = source.url + 'index.md';
  if (rfc && ['www.rfc-editor.org', 'datatracker.ietf.org'].includes(url.hostname)) {
    liveUrl = 'https://www.rfc-editor.org/rfc/' + rfc[1] + '.txt';
  }
  return { ...source, liveUrl };
});

export const catalogInput = {
  query: z.string().max(200).default(''),
  liveOnly: z.boolean().default(false)
};
export function listSources({ query = '', liveOnly = false } = {}) {
  const terms = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  const sources = catalog.filter(source => {
    const haystack = [source.id, source.title, source.type, source.url, source.liveUrl].join(' ').toLowerCase();
    return (!liveOnly || source.liveUrl) && terms.every(term => haystack.includes(term));
  });
  return { catalogReviewed: index.reviewed, sources };
}

export const documentInput = {
  source: z.enum(catalog.filter(item => item.liveUrl).map(item => item.id)),
  find: z.string().trim().max(160).default(''),
  expectedSha256: z.string().regex(/^[0-9a-f]{64}$/).optional().describe('Digest from the preceding passage. Rejects a changed publisher document.'),
  startLine: z.number().int().positive().default(1)
};

export async function readDocument(input, request = fetch, signal) {
  const { source, find, startLine, expectedSha256 } = z.object(documentInput).parse(input);
  const entry = catalog.find(item => item.id === source);
  const timeout = AbortSignal.timeout(10000);
  const response = await request(entry.liveUrl, { redirect: 'error', signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
  if (!response.ok || !response.body || !/^text\/(?:markdown|plain)(?:;|$)/i.test(response.headers.get('content-type') ?? '')) {
    await response.body?.cancel();
    throw new Error('Publisher returned HTTP ' + response.status + ' or an unexpected document format. See ' + entry.url);
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.byteLength;
    if (size > 1024 * 1024) throw new Error('Publisher document exceeds 1 MiB.');
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  if (expectedSha256 && sha256 !== expectedSha256) throw new Error('Publisher document changed. Restart reading from the first passage.');
  const lines = bytes.toString('utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
  const term = find.toLowerCase();
  const offset = lines.findIndex((line, n) => n >= startLine - 1 && line.toLowerCase().includes(term));
  const passage = [];
  let chars = 0;
  let clippedLine = false;
  if (offset >= 0) {
    for (const line of lines.slice(offset, offset + 16)) {
      if (passage.length && chars + line.length + 1 > 4000) break;
      passage.push(line.slice(0, 4000));
      clippedLine ||= line.length > 4000;
      chars += line.length + 1;
    }
  }
  const end = offset + passage.length;
  return {
    source, title: entry.title, url: entry.liveUrl, citation: entry.url, retrievedAt: new Date().toISOString(),
    publisherLastModified: response.headers.get('last-modified'), sha256,
    totalLines: lines.length, startLine: offset < 0 ? null : offset + 1, endLine: offset < 0 ? null : end,
    nextLine: offset >= 0 && end < lines.length ? end + 1 : null, clippedLine, passage: passage.join('\n')
  };
}
