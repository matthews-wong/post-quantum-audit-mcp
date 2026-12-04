import { z } from 'zod';
import { sourcesFor } from './knowledge.js';

const role = z.enum(['key-establishment', 'authentication', 'data-encryption', 'hashing', 'password-storage', 'key-management']);
export const asset = z.object({
  id: z.string().min(1).max(160),
  role,
  algorithm: z.string().max(160).default(''),
  evidence: z.enum(['negotiated', 'verified-chain', 'deployed-config', 'provider', 'static', 'unknown']).default('unknown'),
  retentionYears: z.number().min(0).max(100).optional(),
  criticality: z.enum(['low', 'moderate', 'high']).default('moderate'),
  observedAt: z.iso.datetime({ offset: true }).optional(),
  reference: z.string().max(300).optional()
}).strict();

export const assessInput = {
  assets: z.array(asset).min(1).max(100),
  stack: z.array(z.enum(['cloudflare', 'openssl', 'go', 'node', 'java', 'ssh', 'aws', 'gcp', 'azure', 'kubernetes'])).max(10).default([]),
  expected: z.array(z.object({
    id: z.string().min(1).max(160),
    roles: z.array(role).min(1).max(6)
  })).max(100).default([])
};

const plans = {
  cloudflare: ['Inventory visitor, origin, tunnel and service legs. Compare negotiated groups in provider telemetry and audit origin authentication.', 'cf-guide', 'cf-origin', 'cf-visibility'],
  openssl: ['Use a maintained OpenSSL build with hybrid TLS support. Confirm effective groups and provider at runtime.', 'ossl', 'hybrid'],
  go: ['Confirm the deployed Go toolchain, CurvePreferences and GODEBUG. Measure the selected hybrid group.', 'go', 'hybrid'],
  node: ['Inventory process.versions.openssl and effective TLS groups on deployed clients and listeners.', 'node', 'hybrid'],
  java: ['Inspect the exact JDK and JSSE provider. Verify TLS groups separately from JCA primitive APIs.', 'java-kem', 'java-dsa', 'hybrid'],
  ssh: ['Upgrade both peers to supported OpenSSH builds. Measure KEX and inventory host and user signatures.', 'ssh'],
  aws: ['Map service and region coverage for hybrid TLS. Inspect KMS key types, policies and APIs.', 'aws', 'aws-kms'],
  gcp: ['Check KMS key purpose and service support. Trace ingress, internal and egress TLS independently.', 'gcp'],
  azure: ['Confirm Azure service and HSM tier capabilities. Check key wrapping and TLS evidence per endpoint.', 'azure', 'microsoft'],
  kubernetes: ['Trace load balancer, ingress, mesh and workload hops. Verify each proxy image and certificate issuer.', 'nccoe', 'hybrid']
};

const normalized = value => value.toLowerCase().trim().replace(/\s+/g, '-');
const pqKem = /^(?:x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?|ml-?kem-(?:512|768|1024))$/;
const pqSignature = /^(?:ml-dsa-(?:44|65|87)|slh-dsa-(?:sha2|shake)-(?:128|192|256)[sf])$/;
const classicalKex = /\b(?:rsa|dh|dhe|ecdh|ecdhe|x25519|x448|p-?(?:256|384|521)|secp(?:256|384|521)r1|prime256v1|curve25519|diffie-hellman)\b/;
const classicalSignature = /\b(?:rsa(?:pss)?|rsassa|ecdsa|dsa|ed25519|ed448|eddsa|(?:rs|ps|es)(?:256|384|512))\b/;
const legacy = /\b(?:md5|sha-?1|des|3des|rc4)\b/;
const approvedHash = /^(?:sha-?(?:224|256|384|512)|sha3-(?:224|256|384|512)|shake(?:128|256))$/;

function classify(item) {
  const name = normalized(item.algorithm);
  const result = (status, priority, action, ...sources) => ({ status, priority, action, sources });
  if (!name || item.evidence === 'unknown') {
    return result('evidence-gap', item.criticality === 'high' ? 'high' : 'medium',
      'Collect actual algorithm, role, provider and runtime or deployed evidence.', 'nccoe');
  }
  if (item.role === 'key-establishment' && pqKem.test(name)) {
    return result(item.evidence === 'negotiated' ? 'pq-kex-observed' : 'pq-kex-indicated', 'info',
      'Record the exact protocol and peers. Verify session negotiation, fallback and authentication independently.', 'fips203', 'hybrid');
  }
  if (item.role === 'authentication' && pqSignature.test(name)) {
    return result(item.evidence === 'verified-chain' || item.evidence === 'negotiated' ? 'pq-signature-observed' : 'pq-signature-indicated', 'info',
      'Check the complete trust path, proof of possession, verifier compatibility and rollover.', 'fips204', 'fips205');
  }
  if (legacy.test(name)) {
    return result('legacy-review', 'high', 'Check for security-sensitive usage and migrate the affected construction.', 'ir8547');
  }
  if (item.role === 'key-establishment' && classicalKex.test(name)) {
    const priority = (item.retentionYears ?? 0) >= 5 || item.criticality === 'high' ? 'high' : 'medium';
    return result('classical-kex', priority, 'Pilot supported hybrid key establishment and compare production negotiation across endpoints.', 'ir8547', 'hybrid');
  }
  if (item.role === 'authentication' && classicalSignature.test(name)) {
    return result('classical-authentication', item.criticality === 'high' || (item.retentionYears ?? 0) >= 5 ? 'high' : 'medium',
      'Inventory signers, trust anchors and verifiers. Pilot a protocol-supported PQ signature profile.', 'ir8547', 'fips204');
  }
  if (item.role === 'password-storage') {
    if (approvedHash.test(name)) {
      return result('password-kdf-review', 'high', 'Confirm whether this is a raw digest. Use a salted password KDF and plan credential migration.', 'argon2');
    }
    if (/^(?:argon2id|scrypt|bcrypt|pbkdf2(?:-hmac-sha256)?)$/.test(name)) {
      return result('password-kdf-review', 'info', 'Review salts, cost parameters and rehash policy.', 'argon2');
    }
  }
  if ((item.role === 'data-encryption' || item.role === 'key-management') &&
      /^(?:aes-(?:128|192|256)(?:-(?:gcm|kw|kwp))?|chacha20-poly1305)$/.test(name) ||
      item.role === 'hashing' && approvedHash.test(name) ||
      item.role === 'authentication' && /^(?:hmac-sha-?(?:256|384|512)|hs(?:256|384|512))$/.test(name)) {
    return result('symmetric-review', 'info', 'Confirm intended construction, keys and policy. Track envelope key establishment separately.', 'ir8547');
  }
  if (item.role === 'key-management' && classicalKex.test(name)) {
    return result('classical-key-management', 'medium', 'Identify the key wrapping or establishment mechanism, historical ciphertext and dependent keys.', 'ir8547', 'kem');
  }
  return result('profile-review', 'medium', 'Verify protocol profile, status, actual use and approved replacement with the relevant owner.', 'ir8547');
}

export function assess(input) {
  const { assets, stack, expected } = z.object(assessInput).parse(input);
  const observations = assets.map(item => ({ ...item, ...classify(item) }));
  const recommendations = [...new Set(stack)].map(id => {
    const [action, ...sources] = plans[id];
    return { stack: id, action, sources };
  });
  const evidenceGaps = expected.flatMap(({ id, roles }) => [...new Set(roles)].flatMap(role => {
    const matches = observations.filter(item => item.id === id && item.role === role);
    if (!matches.length) return [{ id, role, gap: 'missing-observation' }];
    const accepted = role === 'key-establishment' ? ['negotiated']
      : role === 'authentication' ? ['negotiated', 'verified-chain']
      : ['deployed-config', 'provider'];
    if (!matches.some(item => item.algorithm.trim() && accepted.includes(item.evidence))) {
      return [{ id, role, gap: 'deployment-evidence-needed' }];
    }
    return [];
  }));
  return {
    observations,
    recommendations,
    evidenceGaps,
    sources: sourcesFor([...observations, ...recommendations].flatMap(item => item.sources)),
    policy: 'Priorities are triage defaults. A five-year retention threshold raises urgency for public-key exposure. Validate priorities against actual risk and applicable requirements.'
  };
}
