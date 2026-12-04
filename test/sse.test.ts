import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { Readable } from 'node:stream';
import { defaultLogger } from '../src/gateway/log.js';
import { MaskKey } from '../src/mask/key.js';
import { MaskRules } from '../src/mask/rules.js';
import { createStats, MaskRegistry } from '../src/mask/session.js';
import { GeminiSSEUnmaskStream } from '../src/mask/sse.js';

async function runSSE(stream: GeminiSSEUnmaskStream, chunks: string[]): Promise<string> {
  const src = Readable.from(chunks.map((c) => Buffer.from(c, 'utf8')));
  const outChunks: Buffer[] = [];
  for await (const chunk of src.pipe(stream)) {
    outChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(outChunks).toString('utf8');
}

describe('GeminiSSEUnmaskStream', () => {
  it('unmasks surrogates split across SSE text chunks and functionCall args', async () => {
    const rules = MaskRules.parse('ip all\nhost app.corp.local\nsecret my-token-xyz');
    const reg = new MaskRegistry(rules);
    const sess = reg.session('dev');

    const maskedPrompt = sess.maskText('Connect 10.1.2.3 on app.corp.local with my-token-xyz', createStats());
    const surIP = /10\.\d+\.\d+\.\d+/.exec(maskedPrompt)![0]!;
    const surHost = /host-\d+\.example/.exec(maskedPrompt)![0]!;
    const surSecret = /SECRET\d{4}/.exec(maskedPrompt)![0]!;

    // Split surrogate IP and secret across multiple SSE events
    const ipHalf1 = surIP.slice(0, 4);
    const ipHalf2 = surIP.slice(4);
    const secHalf1 = surSecret.slice(0, 6);
    const secHalf2 = surSecret.slice(6);

    const events = [
      `data: ${JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: `Server ${ipHalf1}` }] } }] })}\n\n`,
      `data: ${JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: `${ipHalf2} host ${surHost} key ${secHalf1}` }] } }] })}\n\n`,
      `data: ${JSON.stringify({
        candidates: [
          {
            content: {
              role: 'model',
              parts: [
                { text: `${secHalf2} done.` },
                { functionCall: { name: 'run_ssh', args: { host: surHost, ip: surIP } } },
              ],
            },
            finishReason: 'STOP',
          },
        ],
      })}\n\n`,
    ];

    const sse = new GeminiSSEUnmaskStream(sess, defaultLogger);
    const output = await runSSE(sse, events);

    const parsedTexts: string[] = [];
    const parsedCalls: Array<Record<string, unknown>> = [];
    for (const block of output.trim().split('\n\n')) {
      const dataLine = block.split('\n').find((l) => l.startsWith('data: '));
      assert.ok(dataLine);
      const obj = JSON.parse(dataLine.slice(6)) as {
        candidates: Array<{ content: { parts: Array<{ text?: string; functionCall?: { args: Record<string, unknown> } }> } }>;
      };
      for (const part of obj.candidates[0]!.content.parts) {
        if (part.text) parsedTexts.push(part.text);
        if (part.functionCall) parsedCalls.push(part.functionCall.args);
      }
    }

    assert.equal(parsedTexts.join(''), 'Server 10.1.2.3 host app.corp.local key my-token-xyz done.');
    assert.deepEqual(parsedCalls[0], { host: 'app.corp.local', ip: '10.1.2.3' });
  });

  it('flushes held surrogate tail on Code Assist stream EOF even without finishReason', async () => {
    const key = MaskKey.parse(MaskKey.generate());
    const rules = MaskRules.parse('host db.corp.local');
    const reg = new MaskRegistry(rules, { key, tags: true });
    const sess = reg.session('dev');

    const masked = sess.maskText('db.corp.local', createStats());
    const half1 = masked.slice(0, 8);
    const half2 = masked.slice(8);

    const events = [
      `data: ${JSON.stringify({ response: { candidates: [{ content: { role: 'model', parts: [{ text: `Host: ${half1}` }] } }] } })}\n\n`,
      `data: ${JSON.stringify({ response: { candidates: [{ content: { role: 'model', parts: [{ text: half2 }] } }] } })}\n\n`,
    ];

    const sse = new GeminiSSEUnmaskStream(sess, defaultLogger);
    const output = await runSSE(sse, events);
    assert.equal(output.includes('db.corp.local'), true);
  });
});
