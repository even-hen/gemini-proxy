import type { Config } from '../config/config.js';

export interface EnvVarEntry {
  name?: string;
  value?: string;
  unset?: boolean;
  comment?: string;
}

export function clientEnvBaseURL(cfg: Config, overrideListen?: string): string {
  const listen = overrideListen ?? cfg.listen;
  const colon = listen.lastIndexOf(':');
  const rawHost = colon >= 0 ? listen.slice(0, colon) : '';
  const port = colon >= 0 ? listen.slice(colon + 1) : '9443';

  if (cfg.tls === 'none') {
    const host = rawHost || '127.0.0.1';
    return `http://${host}:${port}`;
  }

  const host = cfg.domain || '<gateway-domain>';
  return `https://${host}:${port}`;
}

export function buildClientEnvVars(
  cfg: Config,
  token: string,
  opts?: { overrideBaseURL?: string },
): EnvVarEntry[] {
  const tok = token || '<GATEWAY_TOKEN>';
  const url = opts?.overrideBaseURL ?? clientEnvBaseURL(cfg);

  const vars: EnvVarEntry[] = [
    { name: 'GOOGLE_GEMINI_BASE_URL', value: url },
    { name: 'CODE_ASSIST_ENDPOINT', value: url },
  ];

  if (cfg.mode === 'apikey') {
    vars.push(
      { name: 'GEMINI_API_KEY', value: tok },
      { name: 'GEMINI_CLI_CUSTOM_HEADERS', value: `X-Gateway-Key: ${tok}` },
      { comment: 'Disable direct telemetry to Google in isolated networks:' },
      { name: 'GEMINI_TELEMETRY_ENABLED', value: 'false' },
      { name: 'GOOGLE_GENAI_USE_GCA', unset: true },
      { name: 'GOOGLE_CLOUD_ACCESS_TOKEN', unset: true },
      { name: 'GOOGLE_GENAI_USE_VERTEXAI', unset: true },
    );
    return vars;
  }

  // oauth / client-credential passthrough mode
  vars.push(
    { name: 'GEMINI_CLI_CUSTOM_HEADERS', value: `X-Gateway-Key: ${tok}` },
    { comment: 'For Google OAuth / Code Assist mode (token from internet-connected machine):' },
    { name: 'GOOGLE_GENAI_USE_GCA', value: 'true' },
    { name: 'GOOGLE_CLOUD_ACCESS_TOKEN', value: '<GOOGLE_OAUTH_ACCESS_TOKEN>' },
    { comment: 'Or for client-held Gemini API key instead of OAuth, unset GOOGLE_GENAI_USE_GCA and set:' },
    { comment: 'export GEMINI_API_KEY=AIza...' },
    { comment: 'Disable direct telemetry to Google in isolated networks:' },
    { name: 'GEMINI_TELEMETRY_ENABLED', value: 'false' },
  );
  return vars;
}

export function renderClientEnv(
  cfg: Config,
  token: string,
  shell: 'bash' | 'powershell' = 'bash',
): string {
  const entries = buildClientEnvVars(cfg, token);
  const lines: string[] = [];

  if (shell === 'powershell') {
    for (const e of entries) {
      if (e.comment && !e.name) {
        lines.push(`# ${e.comment}`);
        continue;
      }
      if (e.unset && e.name) {
        lines.push(`Remove-Item Env:${e.name} -ErrorAction SilentlyContinue`);
        continue;
      }
      if (e.name && e.value !== undefined) {
        const escaped = e.value.replace(/"/g, '`"');
        lines.push(`$env:${e.name} = "${escaped}"`);
      }
    }
    return lines.join('\n') + '\n';
  }

  let unsetBatch: string[] = [];
  const flushUnset = () => {
    if (unsetBatch.length > 0) {
      lines.push(`unset ${unsetBatch.join(' ')}`);
      unsetBatch = [];
    }
  };

  for (const e of entries) {
    if (e.unset && e.name) {
      unsetBatch.push(e.name);
      continue;
    }
    flushUnset();
    if (e.comment && !e.name) {
      lines.push(`# ${e.comment}`);
      continue;
    }
    if (e.name && e.value !== undefined) {
      const val = /[\s"']/.test(e.value) ? `"${e.value}"` : e.value;
      lines.push(`export ${e.name}=${val}${e.comment ? `   # ${e.comment}` : ''}`);
    }
  }
  flushUnset();

  return lines.join('\n') + '\n';
}
