import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { renderClientEnv } from '../src/clientenv/clientenv.js';
import { defaultRawConfig, resolveConfig } from '../src/config/config.js';
import { buildChildEnv } from '../src/launcher/launcher.js';

describe('clientenv & launcher', () => {
  it('renders bash and powershell env blocks for apikey and oauth modes', () => {
    const raw = defaultRawConfig();
    raw.mode = 'apikey';
    raw.domain = 'proxy.example.com';
    raw.tokens = 'dev:tok123';
    raw.apiKey = 'AIzaKey';
    raw.tls = 'self';
    const cfg = resolveConfig(raw);

    const bash = renderClientEnv(cfg, 'tok123', 'bash');
    assert.ok(bash.includes('export GOOGLE_GEMINI_BASE_URL=https://proxy.example.com:9443'));
    assert.ok(bash.includes('export GEMINI_API_KEY=tok123'));
    assert.ok(bash.includes('export GEMINI_TELEMETRY_ENABLED=false'));

    const ps = renderClientEnv(cfg, 'tok123', 'powershell');
    assert.ok(ps.includes('$env:GOOGLE_GEMINI_BASE_URL = "https://proxy.example.com:9443"'));
    assert.ok(ps.includes('$env:GEMINI_API_KEY = "tok123"'));
  });

  it('builds child env for local mode without clobbering user OAuth token', () => {
    const raw = defaultRawConfig();
    raw.mode = 'oauth';
    raw.tls = 'none';
    raw.listen = '127.0.0.1:0';
    raw.tokens = 'local:loc-tok';
    raw.upstream = 'https://edge.example.com:9443';
    raw.upstreamKey = 'edge-tok';
    const cfg = resolveConfig(raw);

    const env = buildChildEnv(
      { PATH: '/usr/bin', GOOGLE_CLOUD_ACCESS_TOKEN: 'ya29.real' },
      cfg,
      'loc-tok',
      'http://127.0.0.1:54321',
    );
    assert.equal(env['GOOGLE_GEMINI_BASE_URL'], 'http://127.0.0.1:54321');
    assert.equal(env['CODE_ASSIST_ENDPOINT'], 'http://127.0.0.1:54321');
    assert.equal(env['GEMINI_CLI_CUSTOM_HEADERS'], 'X-Gateway-Key: loc-tok');
    assert.equal(env['GOOGLE_CLOUD_ACCESS_TOKEN'], 'ya29.real');
    assert.equal(env['GEMINI_TELEMETRY_ENABLED'], 'false');
  });
});
