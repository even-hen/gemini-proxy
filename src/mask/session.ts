import { randomBytes } from 'node:crypto';
import { defaultLogger, type Logger } from '../gateway/log.js';
import {
  buildSurrogateScanner,
  detectAll,
  mergeMatches,
  outsideSpans,
  type Match,
} from './detect.js';
import { formatIPv4Bytes, formatIPv6Bytes, isPrivateV4Bytes, isULA, parseIP, unmapIP } from './ip.js';
import type { MaskKey } from './key.js';
import { keyedIPSurrogate, maskHostKeyed, UnkeyableHostError } from './keyed.js';
import type { MaskRules } from './rules.js';
import { sealTag, TAG_OPEN, tagSpans, tagTail } from './tags.js';

export interface MaskStats {
  masked: Record<string, number>;
  unmasked: number;
  errors: number;
}

export function createStats(): MaskStats {
  return { masked: {}, unmasked: 0, errors: 0 };
}

function addStat(st: MaskStats, category: string): void {
  st.masked[category] = (st.masked[category] ?? 0) + 1;
}

export interface MaskRegistryOptions {
  debug?: boolean;
  logger?: Logger;
  key?: MaskKey;
  tags?: boolean;
}

export class MaskRegistry {
  readonly rules: MaskRules;
  private readonly debug: boolean;
  private readonly log: Logger;
  private readonly key?: MaskKey;
  private readonly tags: boolean;
  private readonly scanner: RegExp;
  private readonly sessions = new Map<string, MaskSession>();

  constructor(rules: MaskRules, opts: MaskRegistryOptions = {}) {
    this.rules = rules;
    this.debug = opts.debug ?? false;
    this.log = opts.logger ?? defaultLogger;
    this.key = opts.key;
    this.tags = Boolean(opts.tags && opts.key);
    this.scanner = buildSurrogateScanner(rules.regexNames(), Boolean(opts.key), this.tags);
  }

  session(label: string): MaskSession {
    let s = this.sessions.get(label);
    if (!s) {
      s = new MaskSession(label, this.rules, this.scanner, {
        debug: this.debug,
        log: this.log,
        key: this.key,
        tags: this.tags,
      });
      this.sessions.set(label, s);
    }
    return s;
  }
}

export class MaskSession {
  readonly label: string;
  readonly rules: MaskRules;
  readonly tags: boolean;

  private readonly scanner: RegExp;
  private readonly debug: boolean;
  private readonly log: Logger;
  private readonly key?: MaskKey;

  private readonly forward = new Map<string, string>();
  private readonly reverse = new Map<string, string>();
  private readonly prefixes = new Set<string>();
  private readonly regexValues = new Map<string, Match>();

  private readonly nets = new Map<string, string>();
  private readonly netHosts = new Map<string, number>();
  private readonly usedNets = new Set<string>();

  private maxLen = 0;
  private counter = 0;

  constructor(
    label: string,
    rules: MaskRules,
    scanner: RegExp,
    opts: { debug: boolean; log: Logger; key?: MaskKey; tags: boolean },
  ) {
    this.label = label;
    this.rules = rules;
    this.scanner = scanner;
    this.debug = opts.debug;
    this.log = opts.log;
    this.key = opts.key;
    this.tags = opts.tags;
  }

  size(): number {
    return this.forward.size;
  }

  private tableKey(value: string, category: string): string {
    if (category === 'host') return value.toLowerCase();
    if (category === 'ip') {
      const p = parseIP(value);
      if (p && !p.is4In6) return p.canonical;
    }
    return value;
  }

  private record(key: string, original: string, surrogate: string, m: Match): void {
    this.forward.set(key, surrogate);
    if (!this.reverse.has(surrogate)) {
      this.reverse.set(surrogate, original);
    }
    if (m.regexName) {
      this.regexValues.set(original, m);
    }
    if (surrogate.length > this.maxLen) {
      this.maxLen = surrogate.length;
    }
    for (let i = 1; i < surrogate.length; i++) {
      this.prefixes.add(surrogate.slice(0, i));
    }
    if (this.debug) {
      this.log.info('mask mapping', {
        token: this.label,
        category: m.category,
        value: original,
        surrogate,
      });
    }
  }

  private lookupSurrogate(value: string, category: string): string | undefined {
    const k = this.tableKey(value, category);
    const direct = this.forward.get(k);
    if (direct !== undefined) return direct;

    if (category === 'ip') {
      const p = parseIP(value);
      if (p && p.is4In6) {
        const inner = this.forward.get(unmapIP(p).canonical);
        if (inner !== undefined) {
          return mappedSurrogate(value, inner);
        }
      }
    }
    return undefined;
  }

  private nextCounter(): number {
    this.counter += 1;
    return this.counter;
  }

  private surrogateFor(value: string, m: Match): string {
    const key = this.tableKey(value, m.category);
    const existing = this.forward.get(key);
    if (existing !== undefined) return existing;

    if (m.category === 'ip') {
      const p = parseIP(value);
      if (p && p.is4In6) {
        const inner = this.surrogateFor(unmapIP(p).canonical, m);
        const sur = mappedSurrogate(value, inner);
        this.record(key, value, sur, m);
        return sur;
      }
    }

    if (this.tags && this.key) {
      const sur = sealTag(this.key, m.category, key);
      this.record(key, value, sur, m);
      return sur;
    }

    if (this.key && (m.category === 'ip' || m.category === 'host')) {
      try {
        const sur =
          m.category === 'ip'
            ? keyedIPSurrogate(this.key, value, this.nets, this.usedNets)
            : maskHostKeyed(this.key, key);
        const prev = this.reverse.get(sur);
        if (prev !== undefined && !sameValue(prev, value, m.category)) {
          throw new Error(`keyed surrogate collision for category ${m.category}`);
        }
        if (prev !== undefined) {
          this.forward.set(key, sur);
          return sur;
        }
        this.record(key, value, sur, m);
        return sur;
      } catch (err) {
        if (!(err instanceof UnkeyableHostError)) {
          throw err;
        }
        this.log.warn('hostname does not fit keyed surrogate, using random', {
          token: this.label,
          length: value.length,
        });
      }
    }

    for (let attempt = 0; attempt < 8; attempt++) {
      let sur: string;
      if (m.category === 'ip') {
        sur = this.randomIPSurrogate(value);
      } else if (m.category === 'host') {
        sur = `host-${this.nextCounter()}.example`;
      } else if (m.pemBegin) {
        sur = `${m.pemBegin}MASKED${String(this.nextCounter()).padStart(4, '0')}${m.pemEnd ?? ''}`;
      } else if (m.regexName) {
        sur = `${m.regexName}${String(this.nextCounter()).padStart(4, '0')}`;
      } else if (m.prefix) {
        sur = `${m.prefix}MASKED${String(this.nextCounter()).padStart(4, '0')}`;
      } else {
        sur = `SECRET${String(this.nextCounter()).padStart(4, '0')}`;
      }

      if (this.reverse.has(sur) || this.forward.has(sur)) {
        continue;
      }
      this.record(key, value, sur, m);
      return sur;
    }
    throw new Error(`failed to allocate unique surrogate for category ${m.category}`);
  }

  private randomIPSurrogate(value: string): string {
    const parsed = parseIP(value);
    if (!parsed) throw new Error(`invalid IP ${value}`);
    const ip = unmapIP(parsed);
    const b = ip.bytes;

    const realNetKey =
      ip.version === 4
        ? `${b[0]}.${b[1]}.${b[2]}.0/24`
        : `${formatIPv6Bytes(Uint8Array.from([...b.subarray(0, 8), 0, 0, 0, 0, 0, 0, 0, 0]))}/64`;

    let surNet = this.nets.get(realNetKey);
    if (!surNet) {
      surNet = this.allocSurrogateNet(ip);
      this.nets.set(realNetKey, surNet);
      this.usedNets.add(surNet);
    }

    const hostNum = (this.netHosts.get(surNet) ?? 0) + 1;
    this.netHosts.set(surNet, hostNum);

    const netAddr = parseIP(surNet.split('/')[0]!)!;
    const out = new Uint8Array(netAddr.bytes);
    if (ip.version === 4) {
      if (hostNum > 254) {
        throw new Error(`surrogate /24 subnet ${surNet} exhausted (>254 hosts)`);
      }
      out[3] = hostNum;
      return formatIPv4Bytes(out);
    }
    const buf = Buffer.from(out.buffer, out.byteOffset, 16);
    buf.writeBigUInt64BE(BigInt(hostNum), 8);
    return formatIPv6Bytes(out);
  }

  private allocSurrogateNet(ip: ReturnType<typeof unmapIP>): string {
    for (let attempt = 0; attempt < 128; attempt++) {
      const rnd = randomBytes(4);
      let cand: string;
      if (ip.version === 4) {
        const b = ip.bytes;
        if (isPrivateV4Bytes(b)) {
          if (b[0] === 10) {
            cand = `10.${rnd[0]!}.${rnd[1]!}.0/24`;
          } else if (b[0] === 172) {
            cand = `172.${16 + (rnd[0]! & 0x0f)}.${rnd[1]!}.0/24`;
          } else {
            cand = `192.168.${rnd[0]!}.0/24`;
          }
        } else {
          // RFC 6598 CGNAT 100.64.0.0/10 for public IPv4 surrogates
          cand = `100.${64 + (rnd[0]! & 0x3f)}.${rnd[1]!}.0/24`;
        }
      } else {
        const s = new Uint8Array(16);
        const r8 = randomBytes(8);
        if (isULA(ip.bytes)) {
          s[0] = 0xfd;
          s.set(r8.subarray(0, 7), 1);
        } else {
          // RFC 3849 2001:db8::/32 documentation prefix for public IPv6
          s[0] = 0x20;
          s[1] = 0x01;
          s[2] = 0x0d;
          s[3] = 0xb8;
          s.set(r8.subarray(0, 4), 4);
        }
        cand = `${formatIPv6Bytes(s)}/64`;
      }
      if (!this.usedNets.has(cand)) return cand;
    }
    throw new Error('failed to allocate unique surrogate subnet');
  }

  /**
   * Masks detected entities in a user/system/tool string.
   */
  maskText(text: string, stats: MaskStats): string {
    let cur = text;
    for (let pass = 0; pass < 4; pass++) {
      const spans = tagSpans(cur);
      const rawMatches = outsideSpans(detectAll(this.rules, cur, true), spans);
      if (rawMatches.length === 0) break;

      const { kept, dropped } = mergeMatches(rawMatches);
      let out = '';
      let cursor = 0;
      let changed = false;

      for (const m of kept) {
        const orig = cur.slice(m.start, m.end);
        const sur = this.surrogateFor(orig, m);
        out += cur.slice(cursor, m.start) + sur;
        cursor = m.end;
        addStat(stats, m.category);
        changed = true;
      }
      out += cur.slice(cursor);
      cur = out;
      if (!dropped || !changed) break;
    }
    return cur;
  }

  /**
   * Forward-mode masking for model turns: only replaces entities already in the
   * table (or matching non-regex detectors for already-known surrogates) without
   * inventing new regex detections on signed/model text.
   */
  maskKnown(text: string, stats: MaskStats): string {
    let cur = text;
    for (let pass = 0; pass < 4; pass++) {
      const spans = tagSpans(cur);
      const candidates = detectAll(this.rules, cur, false);

      // Also match already-recorded regex values literally
      for (const [val, m] of this.regexValues) {
        if (!val) continue;
        let from = 0;
        for (;;) {
          const idx = cur.indexOf(val, from);
          if (idx < 0) break;
          candidates.push({
            start: idx,
            end: idx + val.length,
            category: m.category,
            regexName: m.regexName,
          });
          from = idx + val.length;
        }
      }

      const knownOnly = outsideSpans(candidates, spans).filter((m) => {
        const val = cur.slice(m.start, m.end);
        return this.lookupSurrogate(val, m.category) !== undefined;
      });
      if (knownOnly.length === 0) break;

      const { kept, dropped } = mergeMatches(knownOnly);
      let out = '';
      let cursor = 0;
      let changed = false;
      for (const m of kept) {
        const orig = cur.slice(m.start, m.end);
        const sur = this.lookupSurrogate(orig, m.category);
        if (sur === undefined) continue;
        out += cur.slice(cursor, m.start) + sur;
        cursor = m.end;
        addStat(stats, m.category);
        changed = true;
      }
      out += cur.slice(cursor);
      cur = out;
      if (!dropped || !changed) break;
    }
    return cur;
  }

  /**
   * Restores original values from surrogates in response text.
   */
  unmaskText(text: string, stats?: MaskStats): string {
    this.scanner.lastIndex = 0;
    return text.replace(this.scanner, (match) => {
      const orig = this.reverse.get(match);
      if (orig !== undefined) {
        if (stats) stats.unmasked += 1;
        return orig;
      }
      // Also support ::ffff:xxxx:xxxx mapped surrogate lookup via unmapped IPv4
      const parsed = parseIP(match);
      if (parsed && parsed.is4In6) {
        const innerOrig = this.reverse.get(unmapIP(parsed).canonical);
        if (innerOrig !== undefined) {
          if (stats) stats.unmasked += 1;
          return mappedSurrogate(match, innerOrig);
        }
      }
      return match;
    });
  }

  /**
   * Returns the longest trailing suffix of `text` that could be an incomplete surrogate
   * (or `<<m:...` tag) split across SSE chunks.
   */
  heldTail(text: string): string {
    let best = '';
    if (this.maxLen > 1) {
      const maxCheck = Math.min(text.length, this.maxLen - 1);
      for (let len = maxCheck; len >= 1; len--) {
        const suffix = text.slice(text.length - len);
        if (this.prefixes.has(suffix)) {
          best = suffix;
          break;
        }
      }
    }
    if (this.tags) {
      const tt = tagTail(text);
      if (tt.length > best.length) {
        best = tt;
      }
    }
    return best;
  }
}

function mappedSurrogate(value: string, inner: string): string {
  const lastColon = value.lastIndexOf(':');
  const prevColon = value.lastIndexOf(':', lastColon - 1);
  const prefix = value.slice(0, prevColon + 1);
  if (inner.startsWith(TAG_OPEN)) {
    return prefix + inner;
  }
  const parsed = parseIP(inner);
  if (!parsed || parsed.version !== 4) return inner;
  const b = parsed.bytes;
  const upper = /[ABCDEF]/.test(value);
  const hex = (n: number) => n.toString(16).padStart(2, '0');
  const h1 = `${hex(b[0]!)}${hex(b[1]!)}`;
  const h2 = `${hex(b[2]!)}${hex(b[3]!)}`;
  const tail = `${h1}:${h2}`;
  return prefix + (upper ? tail.toUpperCase() : tail);
}

function sameValue(a: string, b: string, category: string): boolean {
  if (category === 'host') return a.toLowerCase() === b.toLowerCase();
  if (category === 'ip') {
    const pa = parseIP(a);
    const pb = parseIP(b);
    if (pa && pb) return pa.canonical === pb.canonical;
  }
  return a === b;
}
