import { createCipheriv } from 'node:crypto';

const FEISTEL_ROUNDS = 10;

function maskBits(bits: number): bigint {
  if (bits >= 64) return 0xffffffffffffffffn;
  return (1n << BigInt(bits)) - 1n;
}

/**
 * 10-round balanced/unbalanced Feistel permutation over 1..64 bits using AES-256-ECB PRF.
 */
export class FeistelKey {
  constructor(private readonly aesKey: Buffer) {}

  private round(i: number, width: number, domain: number, tweak: bigint, half: bigint, bits: number): bigint {
    const input = Buffer.alloc(16);
    input[0] = i & 0xff;
    input[1] = width & 0xff;
    input[2] = domain & 0xff;
    input.writeBigUInt64BE(tweak & 0xffffffffffffffffn, 4);
    input.writeUInt32BE(Number(half & 0xffffffffn), 12);

    const cipher = createCipheriv('aes-256-ecb', this.aesKey, null);
    cipher.setAutoPadding(false);
    const out = cipher.update(input);
    return out.readBigUInt64BE(0) & maskBits(bits);
  }

  encrypt(x: bigint, width: number, domain: number, tweak: bigint): bigint {
    const u = Math.floor(width / 2);
    const v = width - u;
    const vBig = BigInt(v);
    let a = x >> vBig;
    let b = x & maskBits(v);

    for (let i = 0; i < FEISTEL_ROUNDS; i++) {
      const m = i % 2 === 1 ? v : u;
      const c = a ^ this.round(i, width, domain, tweak, b, m);
      a = b;
      b = c;
    }
    return (a << vBig) | b;
  }

  decrypt(y: bigint, width: number, domain: number, tweak: bigint): bigint {
    const u = Math.floor(width / 2);
    const v = width - u;
    const vBig = BigInt(v);
    let a = y >> vBig;
    let b = y & maskBits(v);

    for (let i = FEISTEL_ROUNDS - 1; i >= 0; i--) {
      const m = i % 2 === 1 ? v : u;
      const nextA = b ^ this.round(i, width, domain, tweak, a, m);
      b = a;
      a = nextA;
    }
    return (a << vBig) | b;
  }

  encryptRange(x: bigint, width: number, lo: bigint, hi: bigint, domain: number, tweak: bigint): bigint {
    if (x < lo || x > hi) return x;
    let cur = x;
    for (;;) {
      cur = this.encrypt(cur, width, domain, tweak);
      if (cur >= lo && cur <= hi) return cur;
    }
  }

  decryptRange(y: bigint, width: number, lo: bigint, hi: bigint, domain: number, tweak: bigint): bigint {
    if (y < lo || y > hi) return y;
    let cur = y;
    for (;;) {
      cur = this.decrypt(cur, width, domain, tweak);
      if (cur >= lo && cur <= hi) return cur;
    }
  }
}
