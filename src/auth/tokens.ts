import { randomBytes, timingSafeEqual } from 'node:crypto';

export const DEFAULT_LABEL = 'default';

export interface Token {
  label: string;
  value: string;
}

/**
 * Set of gateway access tokens with constant-time lookup.
 * Only labels are ever written to logs; token values are never logged.
 */
export class TokenSet {
  private readonly tokens: Token[];

  constructor(tokens: Token[] = []) {
    this.tokens = [...tokens];
  }

  static parse(spec: string): TokenSet {
    const tokens: Token[] = [];
    const seenLabels = new Set<string>();
    const seenValues = new Map<string, string>();

    for (const raw of spec.split(',')) {
      const item = raw.trim();
      if (!item) continue;

      let label = DEFAULT_LABEL;
      let value = item;
      const idx = item.indexOf(':');
      if (idx >= 0) {
        label = item.slice(0, idx).trim();
        value = item.slice(idx + 1).trim();
      }

      if (!label) {
        throw new Error(`empty token label in ${JSON.stringify(item)}`);
      }
      if (!value) {
        throw new Error(`empty token value for label ${JSON.stringify(label)}`);
      }
      if (/[\s]/.test(value)) {
        throw new Error(`token ${JSON.stringify(label)} contains whitespace`);
      }
      if (seenLabels.has(label)) {
        throw new Error(`duplicate token label ${JSON.stringify(label)}`);
      }
      const existingLabel = seenValues.get(value);
      if (existingLabel !== undefined) {
        throw new Error(
          `labels ${JSON.stringify(existingLabel)} and ${JSON.stringify(label)} share the same token value`,
        );
      }

      seenLabels.add(label);
      seenValues.set(value, label);
      tokens.push({ label, value });
    }

    return new TokenSet(tokens);
  }

  empty(): boolean {
    return this.tokens.length === 0;
  }

  len(): number {
    return this.tokens.length;
  }

  labels(): string[] {
    return this.tokens.map((t) => t.label).sort();
  }

  first(): Token | undefined {
    return this.tokens[0];
  }

  /**
   * Constant-time scan across all configured tokens.
   */
  lookup(candidate: string): string | undefined {
    if (!candidate) return undefined;
    const candBuf = Buffer.from(candidate, 'utf8');
    let matchedLabel: string | undefined;

    for (const t of this.tokens) {
      const valBuf = Buffer.from(t.value, 'utf8');
      if (candBuf.length === valBuf.length && timingSafeEqual(candBuf, valBuf)) {
        matchedLabel = t.label;
      }
    }
    return matchedLabel;
  }
}

/**
 * Generates a 32-byte (64-hex-char) cryptographically random gateway token.
 */
export function generateToken(): string {
  return randomBytes(32).toString('hex');
}
