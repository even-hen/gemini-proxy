import { isIPv4, isIPv6 } from 'node:net';

export interface ParsedIP {
  version: 4 | 6;
  bytes: Uint8Array;
  is4In6: boolean;
  canonical: string;
}

export function parseIPv4Bytes(ip: string): Uint8Array | undefined {
  if (!isIPv4(ip)) return undefined;
  const parts = ip.split('.');
  if (parts.length !== 4) return undefined;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const n = Number(parts[i]);
    if (!Number.isInteger(n) || n < 0 || n > 255) return undefined;
    out[i] = n;
  }
  return out;
}

export function formatIPv4Bytes(b: Uint8Array): string {
  return `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
}

export function parseIPv6Bytes(ip: string): { bytes: Uint8Array; hasEmbeddedV4: boolean } | undefined {
  const zoneIdx = ip.indexOf('%');
  const clean = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;
  if (!isIPv6(clean)) return undefined;

  const hasEmbeddedV4 = clean.includes('.');
  const dbl = clean.indexOf('::');
  let leftParts: string[] = [];
  let rightParts: string[] = [];

  if (dbl >= 0) {
    const left = clean.slice(0, dbl);
    const right = clean.slice(dbl + 2);
    leftParts = left ? left.split(':') : [];
    rightParts = right ? right.split(':') : [];
  } else {
    leftParts = clean.split(':');
  }

  const expand = (parts: string[]): number[] | undefined => {
    const groups: number[] = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i]!;
      if (p.includes('.')) {
        const v4 = parseIPv4Bytes(p);
        if (!v4 || i !== parts.length - 1) return undefined;
        groups.push((v4[0]! << 8) | v4[1]!, (v4[2]! << 8) | v4[3]!);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return undefined;
        groups.push(parseInt(p, 16));
      }
    }
    return groups;
  };

  const leftGroups = expand(leftParts);
  const rightGroups = expand(rightParts);
  if (!leftGroups || !rightGroups) return undefined;

  const missing = 8 - (leftGroups.length + rightGroups.length);
  if (dbl >= 0 ? missing < 1 : missing !== 0) return undefined;

  const all = [...leftGroups, ...Array<number>(Math.max(0, missing)).fill(0), ...rightGroups];
  if (all.length !== 8) return undefined;

  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (all[i]! >>> 8) & 0xff;
    bytes[i * 2 + 1] = all[i]! & 0xff;
  }
  return { bytes, hasEmbeddedV4 };
}

export function isIPv4Mapped(b: Uint8Array): boolean {
  if (b.length !== 16) return false;
  for (let i = 0; i < 10; i++) {
    if (b[i] !== 0) return false;
  }
  return b[10] === 0xff && b[11] === 0xff;
}

export function formatIPv6Bytes(b: Uint8Array): string {
  if (isIPv4Mapped(b)) {
    return `::ffff:${b[12]}.${b[13]}.${b[14]}.${b[15]}`;
  }
  const groups: number[] = [];
  for (let i = 0; i < 8; i++) {
    groups.push((b[i * 2]! << 8) | b[i * 2 + 1]!);
  }

  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart < 0) curStart = i;
      curLen++;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }

  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${left}::${right}`;
}

export function parseIP(raw: string): ParsedIP | undefined {
  const v4 = parseIPv4Bytes(raw);
  if (v4) {
    return {
      version: 4,
      bytes: v4,
      is4In6: false,
      canonical: formatIPv4Bytes(v4),
    };
  }
  const v6 = parseIPv6Bytes(raw);
  if (v6) {
    return {
      version: 6,
      bytes: v6.bytes,
      is4In6: isIPv4Mapped(v6.bytes),
      canonical: formatIPv6Bytes(v6.bytes),
    };
  }
  return undefined;
}

export function unmapIP(parsed: ParsedIP): ParsedIP {
  if (parsed.version === 6 && parsed.is4In6) {
    const v4 = parsed.bytes.slice(12, 16);
    return {
      version: 4,
      bytes: v4,
      is4In6: false,
      canonical: formatIPv4Bytes(v4),
    };
  }
  return parsed;
}

export function isLoopbackOrUnspecified(parsed: ParsedIP): boolean {
  const ip = unmapIP(parsed);
  if (ip.version === 4) {
    const b = ip.bytes;
    return b[0] === 127 || (b[0] === 0 && b[1] === 0 && b[2] === 0 && b[3] === 0);
  }
  const b = ip.bytes;
  let allZero = true;
  for (let i = 0; i < 15; i++) {
    if (b[i] !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero && (b[15] === 0 || b[15] === 1)) return true;
  return false;
}

export function isPrivateIP(parsed: ParsedIP): boolean {
  const ip = unmapIP(parsed);
  const b = ip.bytes;
  if (ip.version === 4) {
    if (b[0] === 10) return true;
    if (b[0] === 172 && b[1]! >= 16 && b[1]! <= 31) return true;
    if (b[0] === 192 && b[1] === 168) return true;
    return false;
  }
  // ULA fc00::/7
  return (b[0]! & 0xfe) === 0xfc;
}

export function isULA(b: Uint8Array): boolean {
  return b.length === 16 && (b[0]! & 0xfe) === 0xfc;
}

export function isPrivateV4Bytes(b: Uint8Array): boolean {
  if (b.length !== 4) return false;
  if (b[0] === 10) return true;
  if (b[0] === 172 && b[1]! >= 16 && b[1]! <= 31) return true;
  if (b[0] === 192 && b[1] === 168) return true;
  return false;
}
