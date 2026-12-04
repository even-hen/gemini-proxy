import { createCipheriv, createHmac, timingSafeEqual } from 'node:crypto';
import type { MaskKey } from './key.js';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

export function base32Encode(buf: Buffer): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31]!;
  }
  return out;
}

export function base32Decode(str: string): Buffer | undefined {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < str.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(str[i]!);
    if (idx < 0) return undefined;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export const TAG_OPEN = '<<m:';
export const TAG_CLOSE = '>>';
const TAG_MAC_SIZE = 8;
const MAX_TAG_HOLD = 64 * 1024;
const TAG_PATTERN = /<<m:([a-z0-9]+):([a-z2-7]+)>>/g;
const TAG_EXACT = /^<<m:([a-z0-9]+):([a-z2-7]+)>>$/;

function tagMACOf(key: MaskKey, category: string, plain: Buffer): Buffer {
  return createHmac('sha256', key.tagMAC)
    .update(category, 'utf8')
    .update(Buffer.from([0]))
    .update(plain)
    .digest()
    .subarray(0, TAG_MAC_SIZE);
}

function tagCTR(key: MaskKey, mac: Buffer, input: Buffer): Buffer {
  const iv = Buffer.alloc(16);
  mac.copy(iv, 0, 0, Math.min(mac.length, 16));
  const cipher = createCipheriv('aes-256-ctr', key.tagEnc, iv);
  return Buffer.concat([cipher.update(input), cipher.final()]);
}

export function sealTag(key: MaskKey, category: string, value: string): string {
  const normalized = category === 'host' ? value.toLowerCase() : value;
  const plain = Buffer.from(normalized, 'utf8');
  const mac = tagMACOf(key, category, plain);
  const ciphertext = tagCTR(key, mac, plain);
  const packed = Buffer.concat([mac, ciphertext]);
  return `${TAG_OPEN}${category}:${base32Encode(packed)}${TAG_CLOSE}`;
}

export function openTag(key: MaskKey, tag: string): { category: string; value: string } {
  const m = TAG_EXACT.exec(tag);
  if (!m) {
    throw new Error(`${JSON.stringify(tag)} is not a valid mask tag`);
  }
  const category = m[1]!;
  const raw = base32Decode(m[2]!);
  if (!raw || raw.length <= TAG_MAC_SIZE) {
    throw new Error(`tag ${JSON.stringify(tag)} is malformed`);
  }
  const mac = raw.subarray(0, TAG_MAC_SIZE);
  const plain = tagCTR(key, mac, raw.subarray(TAG_MAC_SIZE));
  const expected = tagMACOf(key, category, plain);
  if (!timingSafeEqual(mac, expected)) {
    throw new Error(`tag ${JSON.stringify(tag)} failed MAC verification`);
  }
  return { category, value: plain.toString('utf8') };
}

export function revealTags(
  key: MaskKey,
  text: string,
): { out: string; revealed: number; failed: number } {
  let revealed = 0;
  let failed = 0;
  const out = text.replace(TAG_PATTERN, (full) => {
    try {
      const { value } = openTag(key, full);
      revealed++;
      return value;
    } catch {
      failed++;
      return full;
    }
  });
  return { out, revealed, failed };
}

export function tagSpans(text: string): Array<[number, number]> {
  if (!text.includes(TAG_OPEN)) return [];
  const spans: Array<[number, number]> = [];
  TAG_PATTERN.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TAG_PATTERN.exec(text)) !== null) {
    spans.push([m.index, m.index + m[0].length]);
  }
  return spans;
}

export function tagTail(text: string): string {
  let p = text.lastIndexOf('<');
  if (p < 0) return '';
  if (p > 0 && text[p - 1] === '<') {
    p--;
  }
  const candidate = text.slice(p);
  if (candidate.length > MAX_TAG_HOLD || !isTagPrefix(candidate)) {
    return '';
  }
  return candidate;
}

function isTagPrefix(s: string): boolean {
  if (s.length <= TAG_OPEN.length) {
    return TAG_OPEN.startsWith(s);
  }
  if (!s.startsWith(TAG_OPEN)) return false;
  const rest = s.slice(TAG_OPEN.length);
  const colon = rest.indexOf(':');
  if (colon < 0) {
    return /^[a-z0-9]*$/.test(rest);
  }
  const cat = rest.slice(0, colon);
  if (!cat || !/^[a-z0-9]+$/.test(cat)) return false;
  let token = rest.slice(colon + 1);
  if (token.endsWith('>')) {
    token = token.slice(0, -1);
    if (!token) return false;
  }
  return /^[a-z2-7]*$/.test(token);
}
