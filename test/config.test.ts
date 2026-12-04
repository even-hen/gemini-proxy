import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  applyEnv,
  defaultRawConfig,
  parseByteSize,
  parseFlagArgs,
  resolveConfig,
} from '../src/config/config.js';

describe('config', () => {
  it('overrides explicit flags with env vars and emits warnings', () => {
    const { raw, explicit } = parseFlagArgs(['--mode', 'oauth', '--tokens', 'a:1111']);
    const warnings = applyEnv(raw, explicit, (k) =>
      k === 'GEMINI_PROXY_MODE' ? 'apikey' : k === 'GEMINI_PROXY_API_KEY' ? 'AIzaTestKey123' : undefined,
    );
    assert.equal(warnings.length, 1);
    assert.match(warnings[0]!, /--mode overridden by GEMINI_PROXY_MODE/);
    assert.equal(raw.mode, 'apikey');
  });

  it('enforces loopback for --tls none', () => {
    const raw = defaultRawConfig();
    raw.tokens = 'local:abcd';
    raw.tls = 'none';
    raw.listen = '0.0.0.0:9443';
    assert.throws(() => resolveConfig(raw), /loopback/);

    raw.listen = '127.0.0.1:0';
    const cfg = resolveConfig(raw);
    assert.equal(cfg.tls, 'none');
    assert.equal(cfg.listenHost, '127.0.0.1');
    assert.equal(cfg.listenPort, 0);
  });

  it('splits Code Assist only on default upstream unless overridden', () => {
    const rawDefault = defaultRawConfig();
    rawDefault.tokens = 'a:1234';
    rawDefault.tls = 'none';
    rawDefault.listen = '127.0.0.1:9443';
    assert.equal(resolveConfig(rawDefault).splitCodeAssist, true);

    const rawChain = defaultRawConfig();
    rawChain.tokens = 'a:1234';
    rawChain.tls = 'none';
    rawChain.listen = '127.0.0.1:9443';
    rawChain.upstream = 'https://edge.example.com:9443';
    assert.equal(resolveConfig(rawChain).splitCodeAssist, false);
  });

  it('parses byte sizes and validates routes', () => {
    assert.equal(parseByteSize('100m'), 100 * 1024 * 1024);
    assert.equal(parseByteSize('512k'), 512 * 1024);

    const raw = defaultRawConfig();
    raw.tokens = 'teamA:1111,teamB:2222';
    raw.tls = 'none';
    raw.listen = '127.0.0.1:9443';
    raw.upstreamRoutes = 'teamA=https://edge-a.example.com:9443';
    raw.upstreamRouteKeys = 'teamA=secretA';
    const cfg = resolveConfig(raw);
    assert.equal(cfg.routes.length, 1);
    assert.equal(cfg.routes[0]!.upstream.host, 'edge-a.example.com:9443');
    assert.equal(cfg.routes[0]!.key, 'secretA');
  });
});
