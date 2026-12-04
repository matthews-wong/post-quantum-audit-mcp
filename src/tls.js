import { spawn } from 'node:child_process';
import { isIP } from 'node:net';
import { z } from 'zod';
import { sourcesFor } from './knowledge.js';

export const tlsInput = {
  host: z.string().min(1).max(253),
  port: z.number().int().min(1).max(65535).default(443),
  hybridOnly: z.boolean().default(false)
};
const hybrid = /^(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024)$/i;
const classical = /^(?:X25519|X448|P-(?:256|384|521)|secp(?:256|384|521)r1|prime256v1|ffdhe\d+)$/i;

export async function observeTls(options, signal) {
  const { host, port, hybridOnly } = z.object(tlsInput).parse(options);
  const ip = isIP(host);
  if (!ip && !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(host)) {
    throw new Error('Use a DNS hostname or IP address.');
  }
  const endpoint = ip === 6 ? '[' + host + ']:' + port : host + ':' + port;
  const args = [
    's_client', '-connect', endpoint, '-brief', '-tls1_3', '-verify_return_error',
    ...(ip ? ['-verify_ip', host] : ['-servername', host, '-verify_hostname', host]),
    ...(hybridOnly ? ['-groups', 'X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024'] : [])
  ];
  const { code, output } = await openssl(args, signal);
  const protocol = /Protocol version:\s*([^\s\r\n]+)/i.exec(output)?.[1] ?? null;
  const group = /(?:Negotiated TLS1\.3 group|Negotiated group|Peer Temp Key|Server Temp Key):\s*(?:ECDH,\s*)?([\w-]+)/i.exec(output)?.[1] ?? null;
  const verification = code === 0 && /Verification:\s*OK\b/i.test(output);
  const hybridKeyEstablishment = verification && group && hybrid.test(group) ? true
    : verification && group && classical.test(group) ? false : null;
  const alert = /verify error|certificate verify failed/i.test(output) ? 'certificate-verification-failed'
    : /unknown group|cannot be set|unknown option|error setting/i.test(output) ? 'local-openssl-capability'
    : 'handshake-or-connection-failed';
  return {
    host, port, mode: hybridOnly ? 'hybrid-only' : 'local-client-defaults',
    status: verification ? 'verified-handshake' : alert,
    protocol: verification ? protocol : null,
    group: verification ? group : null,
    hybridKeyEstablishment,
    cipherSuite: verification ? /Ciphersuite:\s*(\S+)/i.exec(output)?.[1] ?? null : null,
    handshakeSignature: verification ? /Signature type:\s*([^\r\n]+)/i.exec(output)?.[1]?.trim() ?? null : null,
    sources: sourcesFor(['hybrid', 'tls']),
    interpretation: 'One TCP TLS 1.3 handshake from the local client. Evaluate certificate-chain authentication and other traffic legs separately.'
  };
}

function openssl(args, signal) {
  signal?.throwIfAborted();
  return new Promise((resolve, reject) => {
    const child = spawn('openssl', args, { stdio: ['ignore', 'pipe', 'pipe'], signal, killSignal: 'SIGKILL' });
    const timeout = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('OpenSSL handshake exceeded 8 seconds.'));
    }, 8000);
    let output = '';
    let bytes = 0;
    const collect = chunk => {
      bytes += chunk.length;
      if (bytes > 65536) {
        child.kill('SIGKILL');
        reject(new Error('OpenSSL handshake output exceeded the limit.'));
        return;
      }
      output += chunk.toString();
    };
    child.stdout.on('data', collect);
    child.stderr.on('data', collect);
    child.once('error', error => {
      clearTimeout(timeout);
      reject(error.code === 'ENOENT' ? new Error('OpenSSL executable is required on PATH.') : error);
    });
    child.once('close', code => {
      clearTimeout(timeout);
      resolve({ code, output });
    });
  });
}
