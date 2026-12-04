import { isLoopbackOrUnspecified, isPrivateIP, parseIP } from './ip.js';
import { escapeRegExp, type IPMode, type MaskRules } from './rules.js';

export interface Match {
  start: number;
  end: number;
  category: string;
  prefix?: string;
  pemBegin?: string;
  pemEnd?: string;
  regexName?: string;
}

export function mergeMatches(matches: Match[]): { kept: Match[]; dropped: boolean } {
  matches.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    return b.end - a.end;
  });

  const kept: Match[] = [];
  let last = -1;
  let dropped = false;
  for (const m of matches) {
    if (m.start < last) {
      dropped = true;
      continue;
    }
    kept.push(m);
    last = m.end;
  }
  return { kept, dropped };
}

export function outsideSpans(matches: Match[], spans: Array<[number, number]>): Match[] {
  if (spans.length === 0) return matches;
  return matches.filter((m) => !spans.some(([s, e]) => m.start < e && s < m.end));
}

export function detectAll(rules: MaskRules, text: string, withRegex: boolean): Match[] {
  const out: Match[] = [];
  if (rules.ip !== 'off') {
    out.push(...detectIPs(text, rules.ip));
  }
  out.push(...detectHosts(rules, text));
  out.push(...detectBuiltinSecrets(text));
  out.push(...detectLiterals(rules, text));
  if (withRegex) {
    out.push(...detectRegexes(rules, text));
  }
  return out;
}

// --- IPs ---

const IPV4_CANDIDATE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV6_CANDIDATE = /[0-9A-Fa-f:]*:(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]*)/g;

function isDigitChar(ch: string | undefined): boolean {
  return ch !== undefined && ch >= '0' && ch <= '9';
}

function isWordChar(ch: string | undefined): boolean {
  return (
    ch !== undefined &&
    ((ch >= '0' && ch <= '9') ||
      (ch >= 'a' && ch <= 'z') ||
      (ch >= 'A' && ch <= 'Z') ||
      ch === '_')
  );
}

function maskableIP(raw: string, mode: IPMode): ReturnType<typeof parseIP> | undefined {
  const parsed = parseIP(raw);
  if (!parsed) return undefined;
  if (isLoopbackOrUnspecified(parsed)) return undefined;
  if (mode === 'private' && !isPrivateIP(parsed)) return undefined;
  return parsed;
}

function detectIPs(text: string, mode: IPMode): Match[] {
  const ms: Match[] = [];

  IPV4_CANDIDATE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IPV4_CANDIDATE.exec(text)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    if (start >= 2 && text[start - 1] === '.' && isDigitChar(text[start - 2])) {
      continue;
    }
    if (end + 1 < text.length && text[end] === '.' && isDigitChar(text[end + 1])) {
      continue;
    }
    const parsed = maskableIP(m[0], mode);
    if (!parsed || parsed.version !== 4) continue;
    ms.push({ start, end, category: 'ip' });
  }

  IPV6_CANDIDATE.lastIndex = 0;
  while ((m = IPV6_CANDIDATE.exec(text)) !== null) {
    const start = m.index;
    const end = start + m[0].length;
    const colonCount = m[0].split(':').length - 1;
    if (colonCount < 2) continue;
    if (isWordChar(text[start - 1]) || isWordChar(text[end])) {
      continue;
    }
    const parsed = maskableIP(m[0], mode);
    if (!parsed || parsed.version !== 6) continue;
    if (parsed.is4In6 && m[0].includes('.')) {
      if (end + 1 < text.length && text[end] === '.' && isDigitChar(text[end + 1])) {
        const tail = text.lastIndexOf(':', end - 1) + 1;
        ms.push({ start: tail, end, category: 'ip' });
      }
      continue;
    }
    ms.push({ start, end, category: 'ip' });
  }

  return ms;
}

// --- Hosts ---

const HOST_CANDIDATE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}\b/gi;
const BUILTIN_TLDS = new Set(['local', 'internal', 'lan', 'corp', 'home', 'intranet', 'private']);

function hostMatches(rules: MaskRules, raw: string): boolean {
  const name = raw.toLowerCase();
  if (name === 'localhost') return false;
  if (rules.hostExact.has(name)) return true;
  for (const suffix of rules.hostSuffix) {
    if (name === suffix || name.endsWith('.' + suffix)) return true;
  }
  const dot = name.lastIndexOf('.');
  if (dot >= 0) {
    const tld = name.slice(dot + 1);
    if (BUILTIN_TLDS.has(tld)) return true;
  }
  return false;
}

function detectHosts(rules: MaskRules, text: string): Match[] {
  const ms: Match[] = [];
  HOST_CANDIDATE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = HOST_CANDIDATE.exec(text)) !== null) {
    if (hostMatches(rules, m[0])) {
      ms.push({ start: m.index, end: m.index + m[0].length, category: 'host' });
    }
  }
  for (const bareRe of rules.hostBare) {
    bareRe.lastIndex = 0;
    while ((m = bareRe.exec(text)) !== null) {
      ms.push({ start: m.index, end: m.index + m[0].length, category: 'host' });
    }
  }
  return ms;
}

// --- Secrets ---

interface BuiltinSecret {
  re: RegExp;
  prefixOverride?: string;
}

const BUILTIN_SECRETS: BuiltinSecret[] = [
  { re: /\b(AIza)[0-9A-Za-z_-]{35,}/g },
  { re: /\b(sk-ant-[a-z0-9]+-)[A-Za-z0-9_-]{16,}/g },
  { re: /\b(sk-(?:proj-|svcacct-)?)[A-Za-z0-9_-]{20,}/g },
  { re: /\b(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]{20,}/g },
  { re: /\b(AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { re: /\b(xox[abpr]-)[A-Za-z0-9-]{10,}/g },
  { re: /\b(eyJ)[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, prefixOverride: 'eyJ.' },
];

const PEM_BLOCK = /(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)/g;

function detectBuiltinSecrets(text: string): Match[] {
  const ms: Match[] = [];
  PEM_BLOCK.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PEM_BLOCK.exec(text)) !== null) {
    ms.push({
      start: m.index,
      end: m.index + m[0].length,
      category: 'secret',
      pemBegin: m[1],
      pemEnd: m[2],
    });
  }

  for (const b of BUILTIN_SECRETS) {
    b.re.lastIndex = 0;
    while ((m = b.re.exec(text)) !== null) {
      const prefix = b.prefixOverride ?? m[1] ?? '';
      ms.push({
        start: m.index,
        end: m.index + m[0].length,
        category: 'secret',
        prefix,
      });
    }
  }
  return ms;
}

function detectLiterals(rules: MaskRules, text: string): Match[] {
  const ms: Match[] = [];
  for (const secret of rules.secrets) {
    if (!secret) continue;
    let from = 0;
    for (;;) {
      const idx = text.indexOf(secret, from);
      if (idx < 0) break;
      ms.push({ start: idx, end: idx + secret.length, category: 'secret' });
      from = idx + secret.length;
    }
  }
  return ms;
}

function detectRegexes(rules: MaskRules, text: string): Match[] {
  const ms: Match[] = [];
  for (const rr of rules.regexes) {
    const flags = rr.re.flags.includes('g') ? rr.re.flags : rr.re.flags + 'g';
    const re = new RegExp(rr.re.source, rr.hasGroup ? `${flags}d` : flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      let start = m.index;
      let end = m.index + m[0].length;
      if (rr.hasGroup && m.indices && m.indices[1]) {
        start = m.indices[1][0];
        end = m.indices[1][1];
      }
      if (start >= end) continue;
      ms.push({
        start,
        end,
        category: rr.name.toLowerCase(),
        regexName: rr.name,
      });
    }
  }
  return ms;
}

// --- Surrogate scanner (for forward-mode matching on model turns & reverse unmasking) ---

export function buildSurrogateScanner(
  regexNames: string[],
  hasKey: boolean,
  hasTags: boolean,
): RegExp {
  const alts: string[] = [
    '(?:\\d{1,3}\\.){3}\\d{1,3}',
    'fd[0-9a-f:]+',
    '2001:db8:[0-9a-f:]+',
    'host-\\d+\\.example',
    '(?:sk-ant-[a-z0-9]+-|sk-(?:proj-|svcacct-)?|AIza|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|AKIA|ASIA|xox[abpr]-|eyJ\\.)?MASKED\\d{4,}',
    'SECRET\\d{4,}',
    '-----BEGIN [A-Z ]*PRIVATE KEY-----MASKED\\d{4,}-----END [A-Z ]*PRIVATE KEY-----',
  ];
  if (hasKey) {
    alts.push('host-[a-z2-7.]+\\.example');
  }
  if (hasTags) {
    alts.push('<<m:[a-z0-9]+:[a-z2-7]+>>');
  }
  for (const name of regexNames) {
    alts.push(`${escapeRegExp(name)}\\d{4,}`);
  }
  return new RegExp(alts.join('|'), 'g');
}
