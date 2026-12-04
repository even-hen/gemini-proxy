import { createHmac, randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import { FeistelKey } from './feistel.js';

export const KEY_SIZE = 32;
const KEY_CONTEXT = 'gemini-proxy/mask/v1/';

/**
 * Master masking key used to derive deterministic subkeys for IP/host surrogates and SIV tags.
 */
export class MaskKey {
  readonly ip4Net: FeistelKey;
  readonly ip4Host: FeistelKey;
  readonly ip6Net: FeistelKey;
  readonly ip6Host: FeistelKey;
  readonly pubNet: Buffer;
  readonly nameMAC: Buffer;
  readonly nameEnc: Buffer;
  readonly tagMAC: Buffer;
  readonly tagEnc: Buffer;
  readonly fingerprint: string;

  private constructor(master: Buffer) {
    const sub = (purpose: string): Buffer =>
      createHmac('sha256', master).update(KEY_CONTEXT + purpose, 'utf8').digest();

    this.ip4Net = new FeistelKey(sub('ip4-net'));
    this.ip4Host = new FeistelKey(sub('ip4-host'));
    this.ip6Net = new FeistelKey(sub('ip6-net'));
    this.ip6Host = new FeistelKey(sub('ip6-host'));
    this.pubNet = sub('pub-net');
    this.nameMAC = sub('name-mac');
    this.nameEnc = sub('name-enc');
    this.tagMAC = sub('tag-mac');
    this.tagEnc = sub('tag-enc');
    this.fingerprint = sub('fingerprint').subarray(0, 4).toString('hex');
  }

  static fromBytes(master: Buffer): MaskKey {
    if (master.length !== KEY_SIZE) {
      throw new Error(`mask key must be ${KEY_SIZE} bytes, got ${master.length}`);
    }
    return new MaskKey(master);
  }

  static generate(): string {
    return randomBytes(KEY_SIZE).toString('base64');
  }

  static parse(raw: string): MaskKey {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error('mask key is empty');
    }
    const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) {
      throw new Error('mask key does not look like base64');
    }
    const buf = Buffer.from(padded, 'base64');
    return MaskKey.fromBytes(buf);
  }

  static loadFile(filePath: string): MaskKey {
    let st: fs.Stats;
    try {
      st = fs.statSync(filePath);
    } catch (err) {
      throw new Error(`mask key file ${filePath}: ${err instanceof Error ? err.message : String(err)}`);
    }
    // Check group/other permissions on POSIX platforms
    if (process.platform !== 'win32') {
      const perm = st.mode & 0o777;
      if ((perm & 0o077) !== 0) {
        throw new Error(
          `mask key file ${filePath} is accessible by group or others (mode ${perm.toString(8).padStart(4, '0')}); run: chmod 600 ${filePath}`,
        );
      }
    }
    const content = fs.readFileSync(filePath, 'utf8');
    try {
      return MaskKey.parse(content);
    } catch (err) {
      throw new Error(
        `mask key file ${filePath}: ${err instanceof Error ? err.message : String(err)} (create one with: gemini-proxy gen-mask-key)`,
      );
    }
  }
}
