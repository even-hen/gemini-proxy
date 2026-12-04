import * as fs from 'node:fs';

export type IPMode = 'all' | 'private' | 'off';

export interface RegexRule {
  name: string;
  re: RegExp;
  hasGroup: boolean;
}

const REGEX_NAME_RE = /^[A-Z][A-Z0-9]*$/;

/**
 * Parsed masking rules loaded from a mask-rules file.
 */
export class MaskRules {
  ip: IPMode = 'all';
  readonly hostExact = new Set<string>();
  readonly hostBare: RegExp[] = [];
  readonly hostSuffix: string[] = [];
  readonly secrets: string[] = [];
  readonly regexes: RegexRule[] = [];

  static load(filePath: string): MaskRules {
    let content: string;
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch (err) {
      throw new Error(`mask rules file ${filePath}: ${err instanceof Error ? err.message : String(err)}`);
    }
    return MaskRules.parse(content, filePath);
  }

  static parse(content: string, name = '<rules>'): MaskRules {
    const rules = new MaskRules();
    const lines = content.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx++) {
      const lineNo = idx + 1;
      const line = lines[idx]!.trim();
      if (!line || line.startsWith('#')) continue;

      const spaceMatch = /^(\S+)\s+(.+)$/.exec(line);
      if (!spaceMatch) {
        throw new Error(`${name}:${lineNo}: rule ${JSON.stringify(line)} has no value`);
      }
      const keyword = spaceMatch[1]!;
      const rest = spaceMatch[2]!.trim();

      switch (keyword) {
        case 'host':
          addHost(rules, rest);
          break;
        case 'secret':
          rules.secrets.push(rest);
          break;
        case 'regex': {
          const m = /^(\S+)\s+(.+)$/.exec(rest);
          if (!m) {
            throw new Error(`${name}:${lineNo}: regex syntax must be "regex NAME pattern"`);
          }
          const ruleName = m[1]!;
          const pattern = m[2]!.trim();
          if (!REGEX_NAME_RE.test(ruleName)) {
            throw new Error(
              `${name}:${lineNo}: regex category ${JSON.stringify(ruleName)} must be uppercase ASCII letters/digits`,
            );
          }
          let re: RegExp;
          try {
            re = new RegExp(pattern, 'g');
          } catch (err) {
            throw new Error(
              `${name}:${lineNo}: invalid regex: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
          const hasGroup = countCaptureGroups(pattern) > 0;
          rules.regexes.push({ name: ruleName, re, hasGroup });
          break;
        }
        case 'ip': {
          const mode = rest.toLowerCase();
          if (mode === 'all' || mode === 'private' || mode === 'off') {
            rules.ip = mode;
          } else {
            throw new Error(`${name}:${lineNo}: ip expects all, private, or off; got ${JSON.stringify(rest)}`);
          }
          break;
        }
        default:
          throw new Error(
            `${name}:${lineNo}: unknown rule ${JSON.stringify(keyword)} (expected host, secret, regex, or ip)`,
          );
      }
    }

    return rules;
  }

  summary(): string {
    return `ip=${this.ip} hosts=${this.hostExact.size + this.hostSuffix.length} secrets=${this.secrets.length} regex=${this.regexes.length}`;
  }

  regexNames(): string[] {
    return this.regexes.map((r) => r.name);
  }
}

function addHost(rules: MaskRules, raw: string): void {
  const value = raw.replace(/\.$/, '').toLowerCase();
  if (value.startsWith('*.')) {
    rules.hostSuffix.push(value.slice(2));
    return;
  }
  rules.hostExact.add(value);
  if (!value.includes('.')) {
    rules.hostBare.push(new RegExp(`\\b${escapeRegExp(value)}\\b`, 'gi'));
  }
}

export function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function countCaptureGroups(pattern: string): number {
  try {
    const probe = new RegExp(`(?:${pattern})|`);
    const m = probe.exec('');
    return m ? m.length - 1 : 0;
  } catch {
    return 0;
  }
}
