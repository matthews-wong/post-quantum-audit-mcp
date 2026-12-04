import { constants } from 'node:fs';
import { lstat, open, opendir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { X509Certificate } from 'node:crypto';
import ignore from 'ignore';
import { rules } from './rules.js';
import { sourcesFor } from './knowledge.js';

const ignoredDirs = new Set(['.git', '.hg', '.svn', 'node_modules', '.venv', '.terraform', '.cache']);
const knownText = /(?:\.(?:[cm]?[jt]sx?|py|go|rs|java|kt|kts|cs|fs|rb|php|swift|c|h|cc|cpp|hpp|sh|bash|ps1|jsonc?|ya?ml|toml|ini|conf|cfg|tf|tfvars|hcl|xml|gradle|properties|mod|sum|lock|txt|md|rst|sql|pem|crt|cer|der|service|config|props|targets|lua|zig|exs?|erl|hrl|dart|scala|bzl|nix|plist|vb|tsx|proto)|(?:^|\/)(?:Dockerfile[^/]*|Containerfile[^/]*|Makefile|Gemfile|Pipfile|requirements[^/]*|go\.work|Kconfig|(?:sshd?|openssl)_config|\.gitignore))$/i;
const sensitiveName = /(?:^\.(?:env(?:\.|$)|git-credentials$|npmrc$|netrc$)|^id_(?:rsa|dsa|ecdsa|ed25519)(?:$|[._])|\.(?:key|p12|pfx|jks|keystore|kdbx)$)/i;
const sensitiveContent = /-----BEGIN [^-\r\n]*PRIVATE KEY-----/;

export async function resolveWithin(root, requested) {
  const target = path.resolve(root, requested);
  const within = candidate => candidate === root || candidate.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
  if (!within(target) || !within(await realpath(target))) throw new Error('Path must remain within the configured workspace.');
  const relative = path.relative(root, target);
  let prefix = root;
  for (const part of relative.split(path.sep).filter(Boolean)) {
    prefix = path.join(prefix, part);
    if ((await lstat(prefix)).isSymbolicLink()) throw new Error('Scan paths must use real workspace files or directories.');
  }
  return target;
}

export async function readBounded(filename, cap) {
  const handle = await open(filename, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stats = await handle.stat();
    if (!stats.isFile() || stats.size > cap) return null;
    const buffer = Buffer.alloc(stats.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset > stats.size) return null;
    return buffer.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

export async function scanWorkspace(workspace, options = {}, { signal, onProgress } = {}) {
  signal?.throwIfAborted();
  await onProgress?.(0);
  const root = await realpath(workspace);
  const target = await resolveWithin(root, options.path ?? '.');
  const maxFiles = options.maxFiles ?? 20000;
  const maxFindings = options.maxFindings ?? 500;
  const coverage = {
    entriesVisited: 0, filesScanned: 0, bytesScanned: 0, ignored: 0, secretsSkipped: 0,
    linksSkipped: 0, unsupported: 0, oversized: 0, binary: 0, unreadable: 0,
    traversalLimitReached: false, findingsOmitted: 0
  };
  const findings = [];
  const byRule = {};
  const buckets = { high: [], medium: [], info: [] };

  function record(finding) {
    byRule[finding.id] = (byRule[finding.id] ?? 0) + 1;
    if (buckets[finding.priority].length < maxFindings) buckets[finding.priority].push(finding);
  }

  async function inspect(filename, relative) {
    if (sensitiveName.test(path.basename(filename))) {
      coverage.secretsSkipped++;
      return;
    }
    if (!knownText.test(relative)) {
      coverage.unsupported++;
      return;
    }
    try {
      const buffer = await readBounded(filename, 2 * 1024 * 1024);
      if (!buffer) {
        coverage.oversized++;
        return;
      }
      const content = buffer.toString('utf8');
      if (sensitiveContent.test(content)) {
        coverage.secretsSkipped++;
        return;
      }
      if (/\.(?:pem|crt|cer|der)$/i.test(filename)) {
        const blocks = content.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
        if (blocks || !/-----BEGIN/.test(content)) {
          let foundCertificate = false;
          for (const [ordinal, block] of (blocks ?? [buffer]).entries()) {
            try {
              const cert = new X509Certificate(block);
              const key = cert.publicKey;
              const algorithm = key.asymmetricKeyType ?? 'unknown';
              const curve = key.asymmetricKeyDetails?.namedCurve;
              record({
                id: 'certificate-key', path: relative, certificate: ordinal + 1, role: 'authentication',
                priority: /^(?:rsa|rsa-pss|ec|ed25519|ed448|dsa)$/.test(algorithm) ? 'medium' : 'info',
                algorithm, curve, ca: cert.ca, expires: cert.validTo, evidence: 'parsed-public-certificate',
                action: 'Review certificate and issuer profiles and verify the deployed chain.', sources: ['ir8547', 'fips204']
              });
              if (cert.ca && /^(?:prime256v1|secp256r1|P-256)$/i.test(curve ?? '')) {
                record({
                  id: 'chrome-p256-ca', path: relative, certificate: ordinal + 1, role: 'authentication',
                  priority: 'high', evidence: 'parsed-public-certificate', sources: ['chrome'],
                  action: 'If this CA is in a public WebPKI chain used by Chrome, coordinate chain replacement before the planned March 15, 2027 trust change.'
                });
              }
              foundCertificate = true;
            } catch {
              coverage.unreadable++;
            }
          }
          if (foundCertificate) {
            coverage.filesScanned++;
            coverage.bytesScanned += buffer.length;
          }
          return;
        }
        coverage.unsupported++;
        return;
      }
      if (content.includes('\0') || content.includes('\uFFFD')) {
        coverage.binary++;
        return;
      }
      coverage.filesScanned++;
      coverage.bytesScanned += buffer.length;
      const lines = content.split(/\r?\n/);
      for (const item of rules) {
        if (!item.pattern.test(content)) continue;
        for (const [line, value] of lines.entries()) {
          if (item.pattern.test(value)) record({
            id: item.id, path: relative, line: line + 1, role: item.role, priority: item.priority, evidence: 'static-indicator',
            action: item.action, sources: item.sources
          });
        }
      }
    } catch {
      coverage.unreadable++;
    }
  }

  const relativePath = filename => path.relative(root, filename).split(path.sep).join('/');
  function excluded(relative, matchers) {
    let ignored = false;
    for (const { prefix, matcher } of matchers) {
      if (!relative.startsWith(prefix) || relative.length <= prefix.length) continue;
      const result = matcher.test(relative.slice(prefix.length));
      if (result.ignored || result.unignored) ignored = result.ignored;
    }
    return ignored;
  }

  async function localIgnore(directory, matchers) {
    try {
      const data = await readBounded(path.join(directory, '.gitignore'), 256 * 1024);
      if (!data) {
        coverage.unreadable++;
        return matchers;
      }
      const relative = relativePath(directory);
      return [...matchers, { prefix: relative ? relative + '/' : '', matcher: ignore().add(data.toString('utf8')) }];
    } catch (error) {
      if (error.code !== 'ENOENT') coverage.unreadable++;
      return matchers;
    }
  }

  async function walk(directory, parents) {
    const matchers = await localIgnore(directory, parents);
    let handle;
    try {
      handle = await opendir(directory);
    } catch {
      coverage.unreadable++;
      return;
    }
    for await (const entry of handle) {
      signal?.throwIfAborted();
      if (coverage.entriesVisited >= maxFiles || coverage.bytesScanned >= 128 * 1024 * 1024) {
        coverage.traversalLimitReached = true;
        return;
      }
      coverage.entriesVisited++;
      if (onProgress && coverage.entriesVisited % 256 === 0) await onProgress(coverage.entriesVisited);
      const filename = path.join(directory, entry.name);
      const relative = relativePath(filename);
      if (entry.isSymbolicLink()) {
        coverage.linksSkipped++;
      } else if (ignoredDirs.has(entry.name) || excluded(relative + (entry.isDirectory() ? '/' : ''), matchers)) {
        coverage.ignored++;
      } else if (entry.isDirectory()) {
        await walk(filename, matchers);
        if (coverage.traversalLimitReached) return;
      } else if (entry.isFile()) {
        await inspect(filename, relative);
      } else {
        coverage.unsupported++;
      }
    }
  }

  const ancestors = [];
  let directory = path.dirname(target);
  while (target !== root && (directory === root || relativePath(directory).split('/')[0] !== '..')) {
    ancestors.unshift(directory);
    if (directory === root) break;
    directory = path.dirname(directory);
  }
  let matchers = [];
  let skippedTarget = false;
  for (const ancestor of ancestors) {
    if (ancestor !== root && (ignoredDirs.has(path.basename(ancestor)) || excluded(relativePath(ancestor) + '/', matchers))) {
      skippedTarget = true;
      break;
    }
    matchers = await localIgnore(ancestor, matchers);
  }
  const stat = await lstat(target);
  if (target !== root && (skippedTarget || ignoredDirs.has(path.basename(target)) ||
      excluded(relativePath(target) + (stat.isDirectory() ? '/' : ''), matchers))) {
    coverage.ignored++;
  } else if (stat.isDirectory()) {
    await walk(target, matchers);
  } else if (stat.isFile()) {
    coverage.entriesVisited++;
    await inspect(target, relativePath(target));
  } else {
    coverage.unsupported++;
  }
  signal?.throwIfAborted();
  for (const priority of ['high', 'medium', 'info']) {
    findings.push(...buckets[priority].slice(0, maxFindings - findings.length));
  }
  coverage.findingsOmitted = Object.values(byRule).reduce((sum, count) => sum + count, 0) - findings.length;
  return {
    scope: relativePath(target) || '.', coverage, byRule, findings,
    sources: sourcesFor(findings.flatMap(item => item.sources)),
    interpretation: 'Static indicators require review against deployment evidence. Use pqc_assess for runtime and provider observations.'
  };
}
