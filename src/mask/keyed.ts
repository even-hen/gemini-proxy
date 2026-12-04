import { createCipheriv, createHmac, timingSafeEqual } from 'node:crypto';
import type { MaskKey } from './key.js';
import { base32Decode, base32Encode } from './tags.js';
import {
  formatIPv4Bytes,
  formatIPv6Bytes,
  isPrivateV4Bytes,
  isULA,
  parseIP,
  unmapIP,
} from './ip.js';

const DOM_NET_10 = 1;
const DOM_NET_172 = 2;
const DOM_NET_192 = 3;
const DOM_NET_ULA = 4;
const DOM_HOST_4 = 5;
const DOM_HOST_6 = 6;

const MAX_NET_PROBES = 64;

function maskPrivate4(key: MaskKey, bIn: Uint8Array): Uint8Array {
  const b = new Uint8Array(bIn);
  const realNet = BigInt(((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8)) >>> 0);

  if (b[0] === 10) {
    const n = key.ip4Net.encrypt(BigInt((b[1]! << 8) | b[2]!), 16, DOM_NET_10, 0n);
    b[1] = Number((n >> 8n) & 0xffn);
    b[2] = Number(n & 0xffn);
  } else if (b[0] === 172 && b[1]! >= 16 && b[1]! <= 31) {
    const n = key.ip4Net.encrypt(BigInt(((b[1]! & 0x0f) << 8) | b[2]!), 12, DOM_NET_172, 0n);
    b[1] = 0x10 | Number((n >> 8n) & 0x0fn);
    b[2] = Number(n & 0xffn);
  } else {
    b[2] = Number(key.ip4Net.encrypt(BigInt(b[2]!), 8, DOM_NET_192, 0n));
  }
  b[3] = Number(key.ip4Host.encryptRange(BigInt(b[3]!), 8, 1n, 254n, DOM_HOST_4, realNet));
  return b;
}

function revealPrivate4(key: MaskKey, bIn: Uint8Array): Uint8Array {
  const b = new Uint8Array(bIn);
  if (b[0] === 10) {
    const n = key.ip4Net.decrypt(BigInt((b[1]! << 8) | b[2]!), 16, DOM_NET_10, 0n);
    b[1] = Number((n >> 8n) & 0xffn);
    b[2] = Number(n & 0xffn);
  } else if (b[0] === 172 && b[1]! >= 16 && b[1]! <= 31) {
    const n = key.ip4Net.decrypt(BigInt(((b[1]! & 0x0f) << 8) | b[2]!), 12, DOM_NET_172, 0n);
    b[1] = 0x10 | Number((n >> 8n) & 0x0fn);
    b[2] = Number(n & 0xffn);
  } else {
    b[2] = Number(key.ip4Net.decrypt(BigInt(b[2]!), 8, DOM_NET_192, 0n));
  }
  const realNet = BigInt(((b[0]! << 24) | (b[1]! << 16) | (b[2]! << 8)) >>> 0);
  b[3] = Number(key.ip4Host.decryptRange(BigInt(b[3]!), 8, 1n, 254n, DOM_HOST_4, realNet));
  return b;
}

function readBigUInt64BE(b: Uint8Array, offset: number): bigint {
  return Buffer.from(b.buffer, b.byteOffset + offset, 8).readBigUInt64BE(0);
}

function writeBigUInt64BE(b: Uint8Array, offset: number, val: bigint): void {
  Buffer.from(b.buffer, b.byteOffset + offset, 8).writeBigUInt64BE(val & 0xffffffffffffffffn, 0);
}

const MASK_56 = (1n << 56n) - 1n;

function maskULA(key: MaskKey, bIn: Uint8Array): Uint8Array {
  const b = new Uint8Array(bIn);
  const realPrefix = readBigUInt64BE(b, 0);
  const n = key.ip6Net.encrypt(realPrefix & MASK_56, 56, DOM_NET_ULA, 0n);
  writeBigUInt64BE(b, 0, (realPrefix & ~MASK_56) | n);
  const host = key.ip6Host.encryptRange(
    readBigUInt64BE(b, 8),
    64,
    1n,
    0xffffffffffffffffn,
    DOM_HOST_6,
    realPrefix,
  );
  writeBigUInt64BE(b, 8, host);
  return b;
}

function revealULA(key: MaskKey, bIn: Uint8Array): Uint8Array {
  const b = new Uint8Array(bIn);
  const surPrefix = readBigUInt64BE(b, 0);
  const n = key.ip6Net.decrypt(surPrefix & MASK_56, 56, DOM_NET_ULA, 0n);
  const realPrefix = (surPrefix & ~MASK_56) | n;
  writeBigUInt64BE(b, 0, realPrefix);
  const host = key.ip6Host.decryptRange(
    readBigUInt64BE(b, 8),
    64,
    1n,
    0xffffffffffffffffn,
    DOM_HOST_6,
    realPrefix,
  );
  writeBigUInt64BE(b, 8, host);
  return b;
}

function publicNetKey(key: MaskKey, version: 4 | 6, prefixBytes: Uint8Array, probe: number): string {
  const hmac = createHmac('sha256', key.pubNet);
  hmac.update(Buffer.from([version]));
  hmac.update(version === 4 ? prefixBytes.subarray(0, 3) : prefixBytes.subarray(0, 8));
  hmac.update(Buffer.from([probe & 0xff]));
  const sum = hmac.digest();

  if (version === 4) {
    const idx = sum.readUInt16BE(0) & 0x3fff;
    return `100.${64 | (idx >> 8)}.${idx & 0xff}.0/24`;
  }
  const s = new Uint8Array(16);
  s[0] = 0x20;
  s[1] = 0x01;
  s[2] = 0x0d;
  s[3] = 0xb8;
  s.set(sum.subarray(0, 4), 4);
  return `${formatIPv6Bytes(s)}/64`;
}

export function keyedIPSurrogate(
  key: MaskKey,
  value: string,
  nets: Map<string, string>,
  usedNets: Set<string>,
): string {
  const parsed = parseIP(value);
  if (!parsed) throw new Error(`invalid IP ${value}`);
  const ip = unmapIP(parsed);

  if (ip.version === 4 && isPrivateV4Bytes(ip.bytes)) {
    return formatIPv4Bytes(maskPrivate4(key, ip.bytes));
  }
  if (ip.version === 6 && isULA(ip.bytes)) {
    return formatIPv6Bytes(maskULA(key, ip.bytes));
  }

  const realNetKey =
    ip.version === 4
      ? `${ip.bytes[0]}.${ip.bytes[1]}.${ip.bytes[2]}.0/24`
      : `${formatIPv6Bytes(Uint8Array.from([...ip.bytes.subarray(0, 8), 0, 0, 0, 0, 0, 0, 0, 0]))}/64`;

  let surNet = nets.get(realNetKey);
  if (!surNet) {
    for (let probe = 0; ; probe++) {
      if (probe >= MAX_NET_PROBES) {
        throw new Error(`surrogate subnet pool exhausted for ${value}`);
      }
      const cand = publicNetKey(key, ip.version, ip.bytes, probe);
      if (!usedNets.has(cand)) {
        surNet = cand;
        break;
      }
    }
    nets.set(realNetKey, surNet);
    usedNets.add(surNet);
  }

  const netAddrStr = surNet.split('/')[0]!;
  const netParsed = parseIP(netAddrStr)!;

  if (ip.version === 4) {
    const sb = new Uint8Array(netParsed.bytes);
    const realNet = BigInt(((ip.bytes[0]! << 24) | (ip.bytes[1]! << 16) | (ip.bytes[2]! << 8)) >>> 0);
    sb[3] = Number(key.ip4Host.encryptRange(BigInt(ip.bytes[3]!), 8, 1n, 254n, DOM_HOST_4, realNet));
    return formatIPv4Bytes(sb);
  }

  const sb = new Uint8Array(netParsed.bytes);
  const realPrefix = readBigUInt64BE(ip.bytes, 0);
  const host = key.ip6Host.encryptRange(
    readBigUInt64BE(ip.bytes, 8),
    64,
    1n,
    0xffffffffffffffffn,
    DOM_HOST_6,
    realPrefix,
  );
  writeBigUInt64BE(sb, 8, host);
  return formatIPv6Bytes(sb);
}

export function revealKeyedIP(key: MaskKey, sur: string): string {
  const parsed = parseIP(sur);
  if (!parsed) throw new Error(`invalid IP ${sur}`);
  if (parsed.version === 4 && isPrivateV4Bytes(parsed.bytes)) {
    return formatIPv4Bytes(revealPrivate4(key, parsed.bytes));
  }
  if (parsed.version === 6 && isULA(parsed.bytes)) {
    return formatIPv6Bytes(revealULA(key, parsed.bytes));
  }
  throw new Error(`public IP surrogate ${sur} cannot be reversed with key alone`);
}

// --- Keyed hostnames ---

const HOST_ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789-._';
const HOST_RADIX = BigInt(HOST_ALPHABET.length + 1);
const HOST_TAG_SIZE = 8;
const HOST_PREFIX = 'host-';
const HOST_SUFFIX = '.example';
const MAX_DNS_LABEL = 63;
const MAX_DNS_NAME = 253;

export class UnkeyableHostError extends Error {}

function hostCTR(key: MaskKey, tag: Buffer, input: Buffer): Buffer {
  const iv = Buffer.alloc(16);
  tag.copy(iv, 0, 0, Math.min(tag.length, 16));
  const cipher = createCipheriv('aes-256-ctr', key.nameEnc, iv);
  return Buffer.concat([cipher.update(input), cipher.final()]);
}

export function maskHostKeyed(key: MaskKey, rawName: string): string {
  const name = rawName.toLowerCase();
  if (!name || name.length > MAX_DNS_NAME) {
    throw new UnkeyableHostError('hostname empty or too long');
  }

  let n = 0n;
  for (let i = name.length - 1; i >= 0; i--) {
    const d = HOST_ALPHABET.indexOf(name[i]!);
    if (d < 0) {
      throw new UnkeyableHostError('hostname contains unsupported characters');
    }
    n = n * HOST_RADIX + BigInt(d + 1);
  }

  const hex = n === 0n ? '' : n.toString(16);
  const packed = hex ? Buffer.from(hex.length % 2 === 1 ? '0' + hex : hex, 'hex') : Buffer.alloc(0);

  const tag = createHmac('sha256', key.nameMAC).update(packed).digest().subarray(0, HOST_TAG_SIZE);
  const encrypted = hostCTR(key, tag, packed);
  let token = base32Encode(Buffer.concat([tag, encrypted]));

  const labels: string[] = [];
  for (let first = true; token.length > 0; first = false) {
    const size = first ? MAX_DNS_LABEL - HOST_PREFIX.length : MAX_DNS_LABEL;
    labels.push(token.slice(0, size));
    token = token.slice(size);
  }

  const sur = HOST_PREFIX + labels.join('.') + HOST_SUFFIX;
  if (sur.length > MAX_DNS_NAME) {
    throw new UnkeyableHostError('surrogate hostname exceeds 253 chars');
  }
  return sur;
}

export function revealKeyedHost(key: MaskKey, sur: string): string {
  if (!sur.startsWith(HOST_PREFIX) || !sur.endsWith(HOST_SUFFIX)) {
    throw new Error(`${JSON.stringify(sur)} is not a host surrogate`);
  }
  const token = sur.slice(HOST_PREFIX.length, sur.length - HOST_SUFFIX.length).replace(/\./g, '');
  const raw = base32Decode(token);
  if (!raw || raw.length <= HOST_TAG_SIZE) {
    throw new Error(`${JSON.stringify(sur)} is not a valid host surrogate`);
  }
  const tag = raw.subarray(0, HOST_TAG_SIZE);
  const packed = hostCTR(key, tag, raw.subarray(HOST_TAG_SIZE));
  const expected = createHmac('sha256', key.nameMAC).update(packed).digest().subarray(0, HOST_TAG_SIZE);
  if (!timingSafeEqual(tag, expected)) {
    throw new Error(`surrogate ${JSON.stringify(sur)} does not match key`);
  }

  let n = packed.length === 0 ? 0n : BigInt('0x' + packed.toString('hex'));
  let out = '';
  while (n > 0n) {
    const rem = Number(n % HOST_RADIX);
    n = n / HOST_RADIX;
    if (rem === 0) {
      throw new Error(`surrogate ${JSON.stringify(sur)} is corrupted`);
    }
    out += HOST_ALPHABET[rem - 1]!;
  }
  return out;
}
