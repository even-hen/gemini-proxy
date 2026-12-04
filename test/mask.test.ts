import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MaskKey } from '../src/mask/key.js';
import { revealKeyedHost, revealKeyedIP } from '../src/mask/keyed.js';
import { MaskRules } from '../src/mask/rules.js';
import { createStats, MaskRegistry } from '../src/mask/session.js';
import { openTag, revealTags } from '../src/mask/tags.js';
import { maskRequestJSON, unmaskResponseJSON } from '../src/mask/walk.js';

describe('masking', () => {
  it('masks IPs, hosts, Google/GitHub/AWS secrets, and custom regexes and restores them', () => {
    const rules = MaskRules.parse(`
      ip all
      host *.corp.local
      host gitlab-prod
      secret super-secret-password
      regex DBPASS password=([^\\s]+)
    `);
    const reg = new MaskRegistry(rules);
    const sess = reg.session('dev');

    const reqPayload = {
      systemInstruction: {
        parts: [{ text: 'Connect to db.corp.local (10.20.30.40) and 10.20.30.41, repo gitlab-prod.' }],
      },
      contents: [
        {
          role: 'user',
          parts: [
            {
              text:
                'Key AIzaSyDummyKey123456789012345678901234567 and ghp_1234567890abcdefghij1234 ' +
                'password=my-db-pass and super-secret-password',
            },
          ],
        },
        {
          role: 'model',
          parts: [
            {
              text: 'Earlier I saw 10.20.30.40 and thought it worked.',
              thoughtSignature: 'sig-10.20.30.40-keep-intact',
            },
          ],
        },
      ],
    };

    const { body: maskedBuf, stats } = maskRequestJSON(sess, Buffer.from(JSON.stringify(reqPayload)));
    const maskedStr = maskedBuf.toString('utf8');
    const maskedJson = JSON.parse(maskedStr) as typeof reqPayload;
    const sysText = maskedJson.systemInstruction.parts[0]!.text;
    const userText = maskedJson.contents[0]!.parts[0]!.text;
    const modelText = maskedJson.contents[1]!.parts[0]!.text;

    assert.equal(sysText.includes('10.20.30.40'), false);
    assert.equal(sysText.includes('10.20.30.41'), false);
    assert.equal(sysText.includes('db.corp.local'), false);
    assert.equal(sysText.includes('gitlab-prod'), false);
    assert.equal(modelText.includes('10.20.30.40'), false);
    assert.equal(userText.includes('AIzaSyDummyKey123456789012345678901234567'), false);
    assert.equal(userText.includes('ghp_1234567890abcdefghij1234'), false);
    assert.equal(userText.includes('my-db-pass'), false);
    assert.equal(userText.includes('super-secret-password'), false);

    // Protocol skipKey thoughtSignature must remain untouched
    assert.equal(
      (maskedJson.contents[1]!.parts[0] as { thoughtSignature?: string }).thoughtSignature,
      'sig-10.20.30.40-keep-intact',
    );
    assert.ok((stats.masked['ip'] ?? 0) >= 3);
    assert.ok((stats.masked['host'] ?? 0) >= 2);

    // Verify 10.20.30.40 and 10.20.30.41 share the same surrogate /24
    const ips = sysText.match(/10\.\d+\.\d+\.\d+/g) ?? [];
    assert.equal(ips.length, 2);
    const prefix0 = ips[0]!.split('.').slice(0, 3).join('.');
    const prefix1 = ips[1]!.split('.').slice(0, 3).join('.');
    assert.equal(prefix0, prefix1);

    // Unmask response containing surrogates
    const respPayload = {
      candidates: [
        {
          content: {
            role: 'model',
            parts: [{ text: `Check ${sysText} and ${userText}` }],
          },
        },
      ],
    };
    const { body: unmaskedBuf, unmasked } = unmaskResponseJSON(
      sess,
      Buffer.from(JSON.stringify(respPayload)),
    );
    const unmaskedStr = unmaskedBuf.toString('utf8');
    assert.ok(unmasked >= 6);
    assert.equal(unmaskedStr.includes('10.20.30.40'), true);
    assert.equal(unmaskedStr.includes('db.corp.local'), true);
    assert.equal(unmaskedStr.includes('AIzaSyDummyKey123456789012345678901234567'), true);
    assert.equal(unmaskedStr.includes('my-db-pass'), true);
    assert.equal(unmaskedStr.includes('super-secret-password'), true);
  });

  it('produces deterministic keyed IP & host surrogates reversible by key', () => {
    const key = MaskKey.parse(MaskKey.generate());
    const rules = MaskRules.parse('ip private\nhost *.internal');
    const regA = new MaskRegistry(rules, { key });
    const regB = new MaskRegistry(rules, { key });

    const sA = regA.session('u1');
    const sB = regB.session('u2');

    const outA = sA.maskText('Ping 192.168.10.55 and api.internal', createStats());
    const outB = sB.maskText('Ping 192.168.10.55 and api.internal', createStats());
    assert.equal(outA, outB);
    assert.equal(outA.includes('192.168.10.55'), false);
    assert.equal(outA.includes('api.internal'), false);

    const surIP = /192\.168\.\d+\.\d+/.exec(outA)![0]!;
    const surHost = /host-[a-z2-7.]+\.example/.exec(outA)![0]!;
    assert.equal(revealKeyedIP(key, surIP), '192.168.10.55');
    assert.equal(revealKeyedHost(key, surHost), 'api.internal');
  });

  it('encrypts and decrypts <<m:...>> tags in --mask-tags mode and adds Gemini hint', () => {
    const key = MaskKey.parse(MaskKey.generate());
    const rules = MaskRules.parse('ip all\nhost db.corp.local');
    const reg = new MaskRegistry(rules, { key, tags: true });
    const sess = reg.session('dev');

    const req = {
      request: {
        contents: [{ role: 'user', parts: [{ text: 'Host db.corp.local at 10.0.0.5' }] }],
      },
    };
    const { body } = maskRequestJSON(sess, Buffer.from(JSON.stringify(req)));
    const parsed = JSON.parse(body.toString('utf8')) as {
      request: {
        systemInstruction: { parts: Array<{ text: string }> };
        contents: Array<{ parts: Array<{ text: string }> }>;
      };
    };

    const userText = parsed.request.contents[0]!.parts[0]!.text;
    assert.match(userText, /<<m:host:[a-z2-7]+>>/);
    assert.match(userText, /<<m:ip:[a-z2-7]+>>/);
    assert.ok(parsed.request.systemInstruction.parts[0]!.text.includes('opaque tags'));

    const { out, revealed, failed } = revealTags(key, userText);
    assert.equal(revealed, 2);
    assert.equal(failed, 0);
    assert.equal(out, 'Host db.corp.local at 10.0.0.5');

    const hostTag = /<<m:host:[a-z2-7]+>>/.exec(userText)![0]!;
    assert.deepEqual(openTag(key, hostTag), { category: 'host', value: 'db.corp.local' });
  });
});
