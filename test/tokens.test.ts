import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { DEFAULT_LABEL, generateToken, TokenSet } from '../src/auth/tokens.js';

describe('TokenSet', () => {
  it('parses labeled and unlabeled tokens and performs constant-time lookup', () => {
    const set = TokenSet.parse('team-a:aaaa1111, bbbb2222, ci:cccc3333');
    assert.equal(set.empty(), false);
    assert.equal(set.len(), 3);
    assert.deepEqual(set.labels(), ['ci', DEFAULT_LABEL, 'team-a']);
    assert.equal(set.first()?.label, 'team-a');

    assert.equal(set.lookup('aaaa1111'), 'team-a');
    assert.equal(set.lookup('bbbb2222'), DEFAULT_LABEL);
    assert.equal(set.lookup('cccc3333'), 'ci');
    assert.equal(set.lookup('wrong'), undefined);
    assert.equal(set.lookup(''), undefined);
  });

  it('rejects duplicate labels, duplicate values, empty parts, and whitespace', () => {
    assert.throws(() => TokenSet.parse('a:111,a:222'), /duplicate token label/);
    assert.throws(() => TokenSet.parse('a:111,b:111'), /share the same token value/);
    assert.throws(() => TokenSet.parse(':111'), /empty token label/);
    assert.throws(() => TokenSet.parse('a:'), /empty token value/);
    assert.throws(() => TokenSet.parse('a:11 22'), /whitespace/);
  });

  it('generates 64-char hex tokens', () => {
    const tok = generateToken();
    assert.match(tok, /^[0-9a-f]{64}$/);
  });
});
