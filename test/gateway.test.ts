import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { Writable } from 'node:stream';
import { describe, it } from 'node:test';
import { TokenSet } from '../src/auth/tokens.js';
import { StructuredLogger } from '../src/gateway/log.js';
import { Gateway } from '../src/gateway/gateway.js';
import { MaskRules } from '../src/mask/rules.js';
import { MaskRegistry } from '../src/mask/session.js';
import { Tracer } from '../src/trace/trace.js';

interface RecordedUpstreamReq {
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}

async function startMockServer(
  handler: (req: http.IncomingMessage, body: string, res: http.ServerResponse) => void,
): Promise<{ url: URL; close: () => Promise<void> }> {
  const srv = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    handler(req, Buffer.concat(chunks).toString('utf8'), res);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const addr = srv.address() as { port: number };
  return {
    url: new URL(`http://127.0.0.1:${addr.port}`),
    close: () => new Promise<void>((r) => srv.close(() => r())),
  };
}

async function startGatewayServer(gw: Gateway): Promise<{ baseURL: string; close: () => Promise<void> }> {
  const srv = http.createServer((req, res) => {
    void gw.handle(req, res);
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  const addr = srv.address() as { port: number };
  return {
    baseURL: `http://127.0.0.1:${addr.port}`,
    close: async () => {
      await new Promise<void>((r) => srv.close(() => r()));
      await gw.close();
    },
  };
}

describe('Gateway integration', () => {
  it('handles /healthz, apikey auth, header stripping, masking, SSE unmasking, and trace-dir', async () => {
    const recorded: RecordedUpstreamReq[] = [];
    const mockGoogle = await startMockServer((req, body, res) => {
      recorded.push({ url: req.url ?? '', headers: req.headers, body });
      if ((req.url ?? '').includes('streamGenerateContent')) {
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        const parsed = JSON.parse(body) as { contents: Array<{ parts: Array<{ text: string }> }> };
        const echoed = parsed.contents[0]!.parts[0]!.text;
        res.write(`data: ${JSON.stringify({ candidates: [{ content: { role: 'model', parts: [{ text: echoed }] } }] })}\n\n`);
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(body);
    });

    const traceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gemini-proxy-trace-'));
    const logLines: string[] = [];
    const logger = new StructuredLogger(
      'json',
      new Writable({
        write(chunk, _enc, cb) {
          logLines.push(chunk.toString());
          cb();
        },
      }),
    );

    const rules = MaskRules.parse('ip all\nhost db.corp.local');
    const gw = new Gateway({
      mode: 'apikey',
      tokens: TokenSet.parse('dev:gw-secret-token'),
      apiKey: 'AIzaRealGoogleApiKey999999999999999999999',
      upstream: mockGoogle.url,
      maxBodyBytes: 1024,
      logger,
      masker: new MaskRegistry(rules, { logger }),
      tracer: Tracer.create(traceDir, logger),
    });
    const srv = await startGatewayServer(gw);

    try {
      // 1. /healthz without auth
      const hz = await fetch(`${srv.baseURL}/healthz`);
      assert.equal(hz.status, 200);
      assert.equal(await hz.text(), 'ok\n');

      // 2. Rejected without valid token
      const unauth = await fetch(`${srv.baseURL}/v1beta/models/gemini-2.5-pro:generateContent`, {
        method: 'POST',
        headers: { 'x-goog-api-key': 'bad-token' },
        body: '{}',
      });
      assert.equal(unauth.status, 401);

      // 3. Streaming request with gateway token in x-goog-api-key, topology headers stripped, secret masked & unmasked
      const sseRes = await fetch(
        `${srv.baseURL}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse&key=gw-secret-token`,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-goog-api-key': 'gw-secret-token',
            'x-forwarded-for': '10.99.99.99',
          },
          body: JSON.stringify({
            contents: [{ role: 'user', parts: [{ text: 'Ping 10.5.6.7 on db.corp.local' }] }],
          }),
        },
      );
      assert.equal(sseRes.status, 200);
      const sseText = await sseRes.text();
      assert.equal(sseText.includes('10.5.6.7'), true);
      assert.equal(sseText.includes('db.corp.local'), true);

      // Upstream saw real Google key, stripped x-forwarded-for, stripped ?key=, and masked body
      const upReq = recorded.at(-1)!;
      assert.equal(upReq.headers['x-goog-api-key'], 'AIzaRealGoogleApiKey999999999999999999999');
      assert.equal(upReq.headers['x-forwarded-for'], undefined);
      assert.equal(upReq.headers['x-gateway-key'], undefined);
      assert.equal(upReq.url.includes('key='), false);
      assert.equal(upReq.body.includes('10.5.6.7'), false);
      assert.equal(upReq.body.includes('db.corp.local'), false);

      // 4. Body limit 413
      const big = await fetch(`${srv.baseURL}/v1beta/models/gemini-2.5-pro:generateContent`, {
        method: 'POST',
        headers: { 'x-goog-api-key': 'gw-secret-token', 'content-type': 'application/json' },
        body: JSON.stringify({ text: 'x'.repeat(2048) }),
      });
      assert.equal(big.status, 413);

      // Access log never exposes tokens
      const joinedLogs = logLines.join('');
      assert.equal(joinedLogs.includes('gw-secret-token'), false);
      assert.equal(joinedLogs.includes('AIzaRealGoogleApiKey'), false);
      assert.equal(joinedLogs.includes('"token":"dev"'), true);

      // Trace directory has meta.json + request/response files
      const traceFiles = fs.readdirSync(traceDir);
      assert.ok(traceFiles.some((f) => f.endsWith('.meta.json')));
      assert.ok(traceFiles.some((f) => f.endsWith('.upstream.request')));
    } finally {
      await srv.close();
      await mockGoogle.close();
      fs.rmSync(traceDir, { recursive: true, force: true });
    }
  });

  it('splits /v1internal Code Assist vs /v1beta Gemini API in oauth mode and supports chaining', async () => {
    let geminiHit = 0;
    let codeAssistHit = 0;
    let lastCAHeader: string | undefined;

    const mockGemini = await startMockServer((_req, _body, res) => {
      geminiHit++;
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: 'gemini' }));
    });
    const mockCA = await startMockServer((req, _body, res) => {
      codeAssistHit++;
      lastCAHeader = req.headers['authorization'];
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: 'codeassist' }));
    });

    const edgeGw = new Gateway({
      mode: 'oauth',
      tokens: TokenSet.parse('edge:edge-token'),
      upstream: mockGemini.url,
      codeAssistUpstream: mockCA.url,
      splitCodeAssist: true,
      maxBodyBytes: 1024 * 1024,
    });
    const edgeSrv = await startGatewayServer(edgeGw);

    const localGw = new Gateway({
      mode: 'oauth',
      tokens: TokenSet.parse('local:local-token'),
      upstream: new URL(edgeSrv.baseURL),
      upstreamKey: 'edge-token',
      splitCodeAssist: false,
      maxBodyBytes: 1024 * 1024,
    });
    const localSrv = await startGatewayServer(localGw);

    try {
      const r1 = await fetch(`${localSrv.baseURL}/v1beta/models/gemini-2.5-flash:generateContent`, {
        method: 'POST',
        headers: {
          'x-gateway-key': 'local-token',
          'x-goog-api-key': 'client-key',
          'content-type': 'application/json',
        },
        body: '{}',
      });
      assert.equal(r1.status, 200);
      assert.deepEqual(await r1.json(), { ok: 'gemini' });
      assert.equal(geminiHit, 1);

      const r2 = await fetch(`${localSrv.baseURL}/v1internal:generateContent`, {
        method: 'POST',
        headers: {
          'x-gateway-key': 'local-token',
          authorization: 'Bearer ya29.oauth-token',
          'content-type': 'application/json',
        },
        body: '{}',
      });
      assert.equal(r2.status, 200);
      assert.deepEqual(await r2.json(), { ok: 'codeassist' });
      assert.equal(codeAssistHit, 1);
      assert.equal(lastCAHeader, 'Bearer ya29.oauth-token');
    } finally {
      await localSrv.close();
      await edgeSrv.close();
      await mockGemini.close();
      await mockCA.close();
    }
  });
});
