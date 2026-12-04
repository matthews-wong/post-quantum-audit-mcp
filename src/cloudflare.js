import { z } from 'zod';
import { sourcesFor } from './knowledge.js';

const group = z.string().trim().max(64).regex(/^[a-z0-9._-]*$/i);
export const logInput = {
  rows: z.array(z.object({
    ClientTLSKeyExchangeGroup: group.nullish(),
    OriginTLSKeyExchangeGroup: group.nullish()
  })).min(1).max(10000)
};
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
