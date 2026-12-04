import {
  createSign,
  generateKeyPairSync,
  randomBytes,
  X509Certificate,
} from 'node:crypto';
import * as fs from 'node:fs';
import { isIP } from 'node:net';
import * as path from 'node:path';
import { parseIP } from '../mask/ip.js';

export const DEFAULT_SELF_SIGNED_DAYS = 825;

// --- Minimal ASN.1 DER encoder for X.509 v3 ---

function derLen(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTLV(tag: number, value: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(value.length), value]);
}

function derSeq(...items: Buffer[]): Buffer {
  return derTLV(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTLV(0x31, Buffer.concat(items));
}

function derInt(val: number | Buffer): Buffer {
  let buf: Buffer;
  if (typeof val === 'number') {
    if (val === 0) {
      buf = Buffer.from([0]);
    } else {
      const bytes: number[] = [];
      let n = val;
      while (n > 0) {
        bytes.unshift(n & 0xff);
        n >>>= 8;
      }
      buf = Buffer.from(bytes);
    }
  } else {
    buf = val;
  }
  // Ensure positive two's complement integer
  let i = 0;
  while (i < buf.length - 1 && buf[i] === 0) i++;
  buf = buf.subarray(i);
  if (buf[0]! >= 0x80) {
    buf = Buffer.concat([Buffer.from([0]), buf]);
  }
  return derTLV(0x02, buf);
}

function derBitString(buf: Buffer): Buffer {
  return derTLV(0x03, Buffer.concat([Buffer.from([0]), buf]));
}

function derOctetString(buf: Buffer): Buffer {
  return derTLV(0x04, buf);
}

function derOID(oid: string): Buffer {
  const parts = oid.split('.').map(Number);
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i]!;
    if (v === 0) {
      out.push(0);
      continue;
    }
    const enc: number[] = [];
    while (v > 0) {
      enc.unshift(v & 0x7f);
      v >>>= 7;
    }
    for (let j = 0; j < enc.length - 1; j++) {
      enc[j]! |= 0x80;
    }
    out.push(...enc);
  }
  return derTLV(0x06, Buffer.from(out));
}

function derUTF8(s: string): Buffer {
  return derTLV(0x0c, Buffer.from(s, 'utf8'));
}

function derBool(v: boolean): Buffer {
  return derTLV(0x01, Buffer.from([v ? 0xff : 0x00]));
}

function derTime(d: Date): Buffer {
  const yyyy = d.getUTCFullYear();
  const pad = (n: number) => String(n).padStart(2, '0');
  const rest =
    pad(d.getUTCMonth() + 1) +
    pad(d.getUTCDate()) +
    pad(d.getUTCHours()) +
    pad(d.getUTCMinutes()) +
    pad(d.getUTCSeconds()) +
    'Z';
  if (yyyy >= 2050) {
    return derTLV(0x18, Buffer.from(`${yyyy}${rest}`, 'ascii'));
  }
  return derTLV(0x17, Buffer.from(`${String(yyyy).slice(-2)}${rest}`, 'ascii'));
}

function derExplicit(tagNum: number, inner: Buffer): Buffer {
  return derTLV(0xa0 | tagNum, inner);
}

function derPEM(label: string, der: Buffer): string {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

export interface GeneratedCert {
  certPem: string;
  keyPem: string;
}

/**
 * Generates an ECDSA P-256 self-signed X.509 v3 certificate with SubjectAltName.
 */
export function createSelfSignedCert(domainOrIP: string, days = DEFAULT_SELF_SIGNED_DAYS): GeneratedCert {
  if (!domainOrIP.trim()) {
    throw new Error('domain or IP is required for self-signed certificate');
  }
  if (!Number.isFinite(days) || days < 1) {
    throw new Error(`days must be >= 1, got ${days}`);
  }

  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
  });

  const spkiDer = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;

  // Positive 16-byte serial number
  const serial = randomBytes(16);
  serial[0] = serial[0]! & 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  // ecdsa-with-SHA256: 1.2.840.10045.4.3.2
  const sigAlg = derSeq(derOID('1.2.840.10045.4.3.2'));

  // Subject & Issuer: CN=<domainOrIP>
  const cnAttr = derSeq(derOID('2.5.4.3'), derUTF8(domainOrIP));
  const name = derSeq(derSet(cnAttr));

  const now = Date.now();
  const notBefore = new Date(now - 5 * 60 * 1000);
  const notAfter = new Date(now + days * 24 * 60 * 60 * 1000);
  const validity = derSeq(derTime(notBefore), derTime(notAfter));

  // Extensions: BasicConstraints (CA:TRUE), KeyUsage (digitalSignature, keyEncipherment, keyCertSign), ExtKeyUsage (serverAuth), SAN
  const extBasicConstraints = derSeq(
    derOID('2.5.29.19'),
    derBool(true),
    derOctetString(derSeq(derBool(true))),
  );

  // keyUsage BIT STRING: bit 0=digitalSignature (0x80), bit 2=keyEncipherment (0x20), bit 5=keyCertSign (0x04) => 0xA4, unused=2
  const keyUsageBits = derTLV(0x03, Buffer.from([0x02, 0xa4]));
  const extKeyUsage = derSeq(derOID('2.5.29.15'), derBool(true), derOctetString(keyUsageBits));

  // extKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
  const extExtKeyUsage = derSeq(
    derOID('2.5.29.37'),
    derOctetString(derSeq(derOID('1.3.6.1.5.5.7.3.1'))),
  );

  // subjectAltName: dNSName [2] (0x82) or iPAddress [7] (0x87)
  let sanEntry: Buffer;
  const ipKind = isIP(domainOrIP);
  if (ipKind !== 0) {
    const parsed = parseIP(domainOrIP);
    if (!parsed) throw new Error(`invalid IP ${domainOrIP}`);
    sanEntry = derTLV(0x87, Buffer.from(parsed.bytes));
  } else {
    sanEntry = derTLV(0x82, Buffer.from(domainOrIP, 'ascii'));
  }
  const extSAN = derSeq(derOID('2.5.29.17'), derOctetString(derSeq(sanEntry)));

  const extensions = derExplicit(
    3,
    derSeq(extBasicConstraints, extKeyUsage, extExtKeyUsage, extSAN),
  );

  const tbs = derSeq(
    derExplicit(0, derInt(2)), // v3
    derInt(serial),
    sigAlg,
    name,
    validity,
    name,
    spkiDer,
    extensions,
  );

  const signer = createSign('SHA256');
  signer.update(tbs);
  const sig = signer.sign(privateKey);

  const certDer = derSeq(tbs, sigAlg, derBitString(sig));
  const certPem = derPEM('CERTIFICATE', certDer);

  // Sanity check via Node's X509Certificate parser
  new X509Certificate(certPem);

  return { certPem, keyPem };
}

export function generateSelfSignedToDir(
  domainOrIP: string,
  outDir: string,
  days = DEFAULT_SELF_SIGNED_DAYS,
): { certPath: string; keyPath: string } {
  fs.mkdirSync(outDir, { recursive: true, mode: 0o755 });
  const { certPem, keyPem } = createSelfSignedCert(domainOrIP, days);
  const certPath = path.join(outDir, 'fullchain.pem');
  const keyPath = path.join(outDir, 'privkey.pem');
  fs.writeFileSync(certPath, certPem, { mode: 0o644 });
  fs.writeFileSync(keyPath, keyPem, { mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(keyPath, 0o600);
  }
  return { certPath, keyPath };
}
