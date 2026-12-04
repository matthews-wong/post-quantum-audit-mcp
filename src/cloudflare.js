import { readBounded } from './scan.js';
import { z } from 'zod';
import { sourcesFor } from './knowledge.js';

const group = z.string().trim().max(64).regex(/^[a-z0-9._-]*$/i);
export const logInput = {
  rows: z.array(z.object({
    ClientTLSKeyExchangeGroup: group.nullish(),
    OriginTLSKeyExchangeGroup: group.nullish()
  })).min(1).max(10000)
};
// File contents can include request URLs and headers. Keep parse errors free of raw records.
export async function readTrafficFile(file) {
  const bytes = await readBounded(file, 4 * 1024 * 1024);
  if (!bytes) throw new Error('Select a regular Cloudflare log file of at most 4 MiB.');
  const text = bytes.toString('utf8');
  let rows;
  if (text.trimStart().startsWith('[')) {
    try { rows = JSON.parse(text.trimStart()); }
    catch { throw new Error('Invalid JSON array in Cloudflare log file.'); }
  } else {
    rows = [];
    let start = 0;
    let line = 0;
    while (start < text.length) {
      const newline = text.indexOf('\n', start);
      const end = newline === -1 ? text.length : newline;
      const record = text.slice(start, end).trim();
      start = end + 1;
      line++;
      if (!record) continue;
      if (rows.length >= 10000) throw new Error('Cloudflare logs support up to 10,000 records per batch.');
      try { rows.push(JSON.parse(record)); }
      catch { throw new Error('Invalid NDJSON at line ' + line + '.'); }
    }
  }
  if (!rows.length || rows.length > 10000) throw new Error('Supply between 1 and 10,000 Cloudflare log records.');
  return rows.map((row, index) => {
    const result = logInput.rows.element.safeParse(row);
    if (!result.success) throw new Error('Invalid Cloudflare log record ' + (index + 1) + '. Check the two TLS group fields.');
    return result.data;
  });
}

const hybridGroup = /^(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024)$/;
const classicalGroup = /^(?:x25519|x448|secp(?:256|384|521)r1|prime256v1|p-(?:256|384|521)|ffdhe\d+)$/;

export function summarizeCloudflare(input) {
  const { rows } = z.object(logInput).parse(input);
  function summarize(field) {
    const counts = { hybrid: 0, classical: 0, missing: 0, other: 0 };
    const groups = new Map();
    for (const row of rows) {
      const value = row[field]?.toLowerCase();
      if (!value) {
        counts.missing++;
      } else {
        groups.set(value, (groups.get(value) ?? 0) + 1);
        if (hybridGroup.test(value)) counts.hybrid++;
        else if (classicalGroup.test(value)) counts.classical++;
        else counts.other++;
      }
    }
    const observed = rows.length - counts.missing;
    return {
      ...counts, hybridShareOfReportedGroups: observed ? counts.hybrid / observed : null,
      groups: Object.fromEntries([...groups].sort((a, b) => b[1] - a[1]).slice(0, 32)),
      distinctGroupsOmitted: Math.max(0, groups.size - 32)
    };
  }
  return {
    requests: rows.length,
    visitor: summarize('ClientTLSKeyExchangeGroup'),
    origin: summarize('OriginTLSKeyExchangeGroup'),
    interpretation: 'Each record represents a request. Group fields can be empty when a leg has no observation, including requests that never reached an origin. Use the two legs independently and check authentication separately.',
    sources: sourcesFor(['cf-guide', 'cf-visibility', 'hybrid'])
  };
}
