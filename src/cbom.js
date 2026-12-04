import { createHash } from 'node:crypto';
import { realpath } from 'node:fs/promises';
import { z } from 'zod';
import { readBounded, resolveWithin } from './scan.js';
import { assess } from './assess.js';

const roles = new Map(Object.entries({
  kem: 'key-establishment', 'key-agree': 'key-establishment', signature: 'authentication',
  mac: 'authentication', hash: 'hashing', 'block-cipher': 'data-encryption', 'stream-cipher': 'data-encryption',
  ae: 'data-encryption', 'key-wrap': 'key-management'
}));
const cursorSchema = z.string().regex(/^[0-9a-f]{64}:[1-9]\d{0,8}$/, 'Invalid CBOM cursor.');
export const cbomInput = {
  path: z.string().min(1).max(4096),
  cursor: cursorSchema.optional().describe('Use nextCursor from the preceding page of this CBOM.')
};

export async function reviewCbom(workspace, path, cursor) {
  const file = await resolveWithin(await realpath(workspace), path);
  const bytes = await readBounded(file, 4 * 1024 * 1024);
  if (!bytes) throw new Error('Select a CycloneDX JSON file of at most 4 MiB.');
  const digest = createHash('sha256').update(bytes).digest('hex');
  let offset = 0;
  if (cursor !== undefined) {
    const [expectedDigest, position] = cursorSchema.parse(cursor).split(':');
    if (expectedDigest !== digest) throw new Error('CBOM changed since the last page. Restart with the first page.');
    offset = Number(position);
  }
  let bom;
  try { bom = JSON.parse(bytes.toString('utf8')); }
  catch { throw new Error('Invalid JSON in CBOM file.'); }
  if (bom?.bomFormat !== 'CycloneDX' || !['1.6', '1.7'].includes(bom.specVersion)) {
    throw new Error('Expected CycloneDX JSON 1.6 or 1.7.');
  }
  if (bom.components !== undefined && !Array.isArray(bom.components)) throw new Error('Expected a components array.');
  const pending = [...(bom.components ?? [])].reverse();
  if (bom.metadata?.component) pending.push(bom.metadata.component);
  const coverage = { components: 0, cryptoAssets: 0, unsupportedAssets: 0, overLimit: 0 };
  const assets = [];
  let mapped = 0;
  while (pending.length) {
    const component = pending.pop();
    coverage.components++;
    if (component?.components) {
      if (!Array.isArray(component.components)) throw new Error('Expected a nested components array.');
      for (let i = component.components.length - 1; i >= 0; i--) pending.push(component.components[i]);
    }
    if (component?.type !== 'cryptographic-asset') continue;
    coverage.cryptoAssets++;
    const crypto = component.cryptoProperties;
    const role = roles.get(crypto?.algorithmProperties?.primitive);
    if (crypto?.assetType !== 'algorithm' || !role || typeof component.name !== 'string' ||
        !component.name.trim() || component.name.length > 160) {
      coverage.unsupportedAssets++;
      continue;
    }
    mapped++;
    if (mapped <= offset) continue;
    if (assets.length >= 100) {
      coverage.overLimit++;
      continue;
    }
    const ref = component['bom-ref'];
    const id = typeof ref === 'string' && ref.length && ref.length <= 160 ? ref : 'component-' + coverage.components;
    assets.push({ id, algorithm: component.name, role, evidence: 'static' });
  }
  if (offset && offset >= mapped) throw new Error('CBOM cursor is outside the available results.');
  const nextCursor = coverage.overLimit ? digest + ':' + (offset + assets.length) : null;
  return { specVersion: bom.specVersion, coverage, page: { offset, returned: assets.length, total: mapped, nextCursor },
    assessment: assets.length ? assess({ assets }) : null,
    reference: 'https://cyclonedx.org/capabilities/cbom/' };
}
