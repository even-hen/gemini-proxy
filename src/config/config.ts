import * as fs from 'node:fs';
import { isIP } from 'node:net';
import { TokenSet } from '../auth/tokens.js';
import { MaskKey } from '../mask/key.js';
import { MaskRules } from '../mask/rules.js';
import { parseRoutes, parseUpstreamURL, type Route } from './routes.js';

export type Mode = 'oauth' | 'apikey';
export type TLSSource = 'auto' | 'files' | 'self' | 'none';
export type MaskPolicy = 'closed' | 'open';
export type LogFormat = 'text' | 'json';

export const DEFAULT_UPSTREAM_HOST = 'generativelanguage.googleapis.com';
export const DEFAULT_CODE_ASSIST_HOST = 'cloudcode-pa.googleapis.com';
export const DEFAULT_STATE_DIR = '/var/lib/gemini-proxy';
export const DEFAULT_CONFIG_DIR = '/etc/gemini-proxy';
export const DEFAULT_CONFIG_FILE = `${DEFAULT_CONFIG_DIR}/gemini-proxy.env`;
export const SERVICE_NAME = 'gemini-proxy';

export interface RawConfig {
  mode: string;
  listen: string;
  domain: string;
  tokens: string;
  apiKey: string;
  upstream: string;
  codeAssistUpstream: string;
  upstreamKey: string;
  upstreamRoutes: string;
  upstreamRouteKeys: string;
  tls: string;
  certFile: string;
  keyFile: string;
  acmeEmail: string;
  acmeHttp: string;
  acmeDirectory: string;
  stateDir: string;
  maxBody: string;
  logFormat: string;
  maskRules: string;
  maskOnError: string;
  maskDebug: string;
  maskKeyFile: string;
  maskTags: string;
  traceDir: string;
  allowHTTPUpstream?: boolean;
}

export interface Config {
  mode: Mode;
  listen: string;
  listenHost: string;
  listenPort: number;
  domain: string;
  tokens: TokenSet;
  apiKey: string;
  upstream: URL;
  codeAssistUpstream: URL;
  splitCodeAssist: boolean;
  upstreamKey: string;
  routes: Route[];
  tls: TLSSource;
  certFile: string;
  keyFile: string;
  acmeEmail: string;
  acmeHttp: string;
  acmeDirectory: string;
  stateDir: string;
  maxBodyBytes: number;
  logFormat: LogFormat;
  maskRulesPath: string;
  maskRules?: MaskRules;
  maskOnError: MaskPolicy;
  maskDebug: boolean;
  maskKeyFile: string;
  maskKey?: MaskKey;
  maskTags: boolean;
  traceDir: string;
}

export function defaultRawConfig(): RawConfig {
  return {
    mode: 'oauth',
    listen: ':9443',
    domain: '',
    tokens: '',
    apiKey: '',
    upstream: `https://${DEFAULT_UPSTREAM_HOST}`,
    codeAssistUpstream: `https://${DEFAULT_CODE_ASSIST_HOST}`,
    upstreamKey: '',
    upstreamRoutes: '',
    upstreamRouteKeys: '',
    tls: 'auto',
    certFile: '',
    keyFile: '',
    acmeEmail: '',
    acmeHttp: ':80',
    acmeDirectory: '',
    stateDir: DEFAULT_STATE_DIR,
    maxBody: '100m',
    logFormat: 'text',
    maskRules: '',
    maskOnError: '',
    maskDebug: '',
    maskKeyFile: '',
    maskTags: '',
    traceDir: '',
  };
}

export interface FlagBinding {
  key: keyof Omit<RawConfig, 'allowHTTPUpstream'>;
  flag: string;
  env: string;
  isBool?: boolean;
  description: string;
}

export const FLAG_BINDINGS: FlagBinding[] = [
  { key: 'mode', flag: 'mode', env: 'GEMINI_PROXY_MODE', description: 'Gateway mode: oauth | apikey' },
  {
    key: 'listen',
    flag: 'listen',
    env: 'GEMINI_PROXY_LISTEN',
    description: 'Listen address host:port (loopback only for --tls none)',
  },
  {
    key: 'domain',
    flag: 'domain',
    env: 'GEMINI_PROXY_DOMAIN',
    description: 'Gateway hostname (required for --tls auto and self)',
  },
  {
    key: 'tokens',
    flag: 'tokens',
    env: 'GEMINI_PROXY_TOKENS',
    description: 'Gateway tokens: "label:hex,label2:hex"',
  },
  {
    key: 'apiKey',
    flag: 'api-key',
    env: 'GEMINI_PROXY_API_KEY',
    description: 'Google Gemini API key (only for --mode apikey)',
  },
  {
    key: 'upstream',
    flag: 'upstream',
    env: 'GEMINI_PROXY_UPSTREAM',
    description: 'Upstream Gemini API base URL',
  },
  {
    key: 'codeAssistUpstream',
    flag: 'code-assist-upstream',
    env: 'GEMINI_PROXY_CODE_ASSIST_UPSTREAM',
    description: 'Upstream Google Code Assist URL for /v1internal requests',
  },
  {
    key: 'upstreamKey',
    flag: 'upstream-key',
    env: 'GEMINI_PROXY_UPSTREAM_KEY',
    description: 'Gateway key for the next proxy hop (sent as X-Gateway-Key)',
  },
  {
    key: 'upstreamRoutes',
    flag: 'upstream-routes',
    env: 'GEMINI_PROXY_UPSTREAM_ROUTES',
    description: 'Per-label upstream routes: "label=https://host,..."',
  },
  {
    key: 'upstreamRouteKeys',
    flag: 'upstream-route-keys',
    env: 'GEMINI_PROXY_UPSTREAM_ROUTE_KEYS',
    description: 'Per-label upstream keys: "label=key,..."',
  },
  {
    key: 'tls',
    flag: 'tls',
    env: 'GEMINI_PROXY_TLS',
    description: 'TLS certificate source: auto | files | self | none',
  },
  { key: 'certFile', flag: 'cert-file', env: 'GEMINI_PROXY_CERT_FILE', description: 'PEM cert chain file (--tls files)' },
  { key: 'keyFile', flag: 'key-file', env: 'GEMINI_PROXY_KEY_FILE', description: 'PEM private key file (--tls files)' },
  { key: 'acmeEmail', flag: 'acme-email', env: 'GEMINI_PROXY_ACME_EMAIL', description: 'ACME contact email' },
  { key: 'acmeHttp', flag: 'acme-http', env: 'GEMINI_PROXY_ACME_HTTP', description: 'ACME HTTP-01 listen address' },
  {
    key: 'acmeDirectory',
    flag: 'acme-directory',
    env: 'GEMINI_PROXY_ACME_DIRECTORY',
    description: 'Custom ACME directory URL (e.g. Let\'s Encrypt staging)',
  },
  { key: 'stateDir', flag: 'state-dir', env: 'GEMINI_PROXY_STATE_DIR', description: 'State dir (ACME cache, self-signed certs)' },
  { key: 'maxBody', flag: 'max-body', env: 'GEMINI_PROXY_MAX_BODY', description: 'Max request body size (e.g. 100m)' },
  { key: 'logFormat', flag: 'log-format', env: 'GEMINI_PROXY_LOG_FORMAT', description: 'Log format: text | json' },
  {
    key: 'maskRules',
    flag: 'mask-rules',
    env: 'GEMINI_PROXY_MASK_RULES',
    description: 'Path to masking rules file (enables masking)',
  },
  {
    key: 'maskOnError',
    flag: 'mask-on-error',
    env: 'GEMINI_PROXY_MASK_ON_ERROR',
    description: 'When masking fails: closed (default) | open',
  },
  {
    key: 'maskDebug',
    flag: 'mask-debug',
    env: 'GEMINI_PROXY_MASK_DEBUG',
    isBool: true,
    description: 'Log original -> surrogate mappings (exposes secrets in logs!)',
  },
  {
    key: 'maskKeyFile',
    flag: 'mask-key-file',
    env: 'GEMINI_PROXY_MASK_KEY_FILE',
    description: 'Masking key file for deterministic IP/host surrogates',
  },
  {
    key: 'maskTags',
    flag: 'mask-tags',
    env: 'GEMINI_PROXY_MASK_TAGS',
    isBool: true,
    description: 'Emit encrypted <<m:cat:token>> tags (requires --mask-key-file)',
  },
  {
    key: 'traceDir',
    flag: 'trace-dir',
    env: 'GEMINI_PROXY_TRACE_DIR',
    description: 'Directory to write per-request raw/masked traces (debug only)',
  },
];

export type GetEnv = (name: string) => string | undefined;

export function parseEnvFile(filePath: string): Record<string, string> {
  const content = fs.readFileSync(filePath, 'utf8');
  const out: Record<string, string> = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const stripped = line.startsWith('export ') ? line.slice(7).trim() : line;
    const eq = stripped.indexOf('=');
    if (eq <= 0) continue;
    const key = stripped.slice(0, eq).trim();
    let val = stripped.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"') && val.length >= 2) ||
      (val.startsWith("'") && val.endsWith("'") && val.length >= 2)
    ) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

export function envSourceWithFile(envFile: string, baseEnv: NodeJS.ProcessEnv = process.env): GetEnv {
  if (!envFile) return (k) => baseEnv[k];
  let fileVars: Record<string, string> = {};
  try {
    fileVars = parseEnvFile(envFile);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT') {
      throw new Error(`reading ${envFile}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return (k) => {
    const v = baseEnv[k];
    if (v !== undefined && v !== '') return v;
    return fileVars[k];
  };
}

export function applyEnv(
  raw: RawConfig,
  explicitFlags: Set<string>,
  getenv: GetEnv,
): string[] {
  const warnings: string[] = [];
  for (const b of FLAG_BINDINGS) {
    const val = getenv(b.env)?.trim();
    if (!val) continue;
    if (explicitFlags.has(b.flag) && val !== raw[b.key]) {
      warnings.push(`flag --${b.flag} overridden by ${b.env}`);
    }
    raw[b.key] = val;
  }
  return warnings;
}

export function parseFlagArgs(
  args: string[],
  extraFlags: Set<string> = new Set(),
): { raw: RawConfig; explicit: Set<string>; extra: Record<string, string>; positional: string[] } {
  const raw = defaultRawConfig();
  const explicit = new Set<string>();
  const extra: Record<string, string> = {};
  const positional: string[] = [];

  const bindingByFlag = new Map<string, FlagBinding>();
  for (const b of FLAG_BINDINGS) {
    bindingByFlag.set(b.flag, b);
  }

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (!arg.startsWith('-')) {
      positional.push(...args.slice(i));
      break;
    }

    const stripped = arg.startsWith('--') ? arg.slice(2) : arg.slice(1);
    const eq = stripped.indexOf('=');
    const name = eq >= 0 ? stripped.slice(0, eq) : stripped;
    const inlineVal = eq >= 0 ? stripped.slice(eq + 1) : undefined;

    const binding = bindingByFlag.get(name);
    if (binding) {
      explicit.add(name);
      if (binding.isBool) {
        raw[binding.key] = inlineVal ?? 'true';
      } else {
        const val = inlineVal ?? args[++i];
        if (val === undefined) {
          throw new Error(`flag --${name} requires a value`);
        }
        raw[binding.key] = val;
      }
      continue;
    }

    if (extraFlags.has(name)) {
      explicit.add(name);
      if (name === 'purge' || name === 'help' || name === 'h') {
        extra[name] = inlineVal ?? 'true';
      } else {
        const val = inlineVal ?? args[++i];
        if (val === undefined) {
          throw new Error(`flag --${name} requires a value`);
        }
        extra[name] = val;
      }
      continue;
    }

    throw new Error(`unknown flag --${name}`);
  }

  return { raw, explicit, extra, positional };
}

export function resolveConfig(raw: RawConfig): Config {
  const modeStr = raw.mode.trim().toLowerCase();
  if (modeStr !== 'oauth' && modeStr !== 'apikey') {
    throw new Error(`invalid mode ${JSON.stringify(raw.mode)} (expected oauth or apikey)`);
  }
  const mode: Mode = modeStr;

  const tlsStr = raw.tls.trim().toLowerCase();
  if (tlsStr !== 'auto' && tlsStr !== 'files' && tlsStr !== 'self' && tlsStr !== 'none') {
    throw new Error(`invalid tls source ${JSON.stringify(raw.tls)} (expected auto, files, self, or none)`);
  }
  const tls: TLSSource = tlsStr;

  const listen = raw.listen.trim();
  const { host: listenHost, port: listenPort } = splitHostPort(listen);

  let domain = raw.domain.trim();
  if (domain === '_') domain = '';

  if (tls === 'auto' && !domain) {
    throw new Error('--tls auto requires --domain');
  }
  if (tls === 'self' && !domain) {
    throw new Error('--tls self requires --domain');
  }
  if (tls === 'files' && (!raw.certFile.trim() || !raw.keyFile.trim())) {
    throw new Error('--tls files requires both --cert-file and --key-file');
  }
  if (tls === 'none' && !isLoopbackHost(listenHost)) {
    throw new Error(
      `--tls none is only permitted on loopback (127.0.0.1, ::1, localhost), got ${JSON.stringify(listen)}`,
    );
  }

  const tokens = TokenSet.parse(raw.tokens);
  if (tokens.empty()) {
    throw new Error('--tokens must define at least one gateway token');
  }

  const apiKey = raw.apiKey.trim();
  const hasUpstreamChain = Boolean(raw.upstreamKey.trim() || raw.upstreamRoutes.trim());
  if (mode === 'apikey' && !apiKey && !hasUpstreamChain) {
    throw new Error('--mode apikey requires --api-key (GEMINI_PROXY_API_KEY) unless chaining via --upstream-key');
  }
  if (mode === 'oauth' && apiKey) {
    throw new Error('--api-key is only valid in --mode apikey');
  }

  const upstreamStr = raw.upstream.trim();
  const upstream = parseUpstreamURL(upstreamStr, Boolean(raw.allowHTTPUpstream), '--upstream');

  const caStr = raw.codeAssistUpstream.trim() || `https://${DEFAULT_CODE_ASSIST_HOST}`;
  const codeAssistUpstream = parseUpstreamURL(caStr, Boolean(raw.allowHTTPUpstream), '--code-assist-upstream');

  // Split /v1internal requests to cloudcode-pa only when talking directly to Google's default upstream,
  // or when --code-assist-upstream was explicitly pointed somewhere else. When chaining to another
  // gemini-proxy (--upstream=https://edge...), both APIs flow through that hop.
  const isDefaultUpstream = upstream.hostname.toLowerCase() === DEFAULT_UPSTREAM_HOST;
  const splitCodeAssist = isDefaultUpstream || codeAssistUpstream.hostname.toLowerCase() !== DEFAULT_CODE_ASSIST_HOST;

  const routes = parseRoutes(
    raw.upstreamRoutes,
    raw.upstreamRouteKeys,
    tokens,
    Boolean(raw.allowHTTPUpstream),
  );

  const maxBodyBytes = parseByteSize(raw.maxBody.trim() || '100m');
  const logFormatStr = raw.logFormat.trim().toLowerCase() || 'text';
  if (logFormatStr !== 'text' && logFormatStr !== 'json') {
    throw new Error(`invalid log-format ${JSON.stringify(raw.logFormat)} (expected text or json)`);
  }
  const logFormat: LogFormat = logFormatStr;

  const maskRulesPath = raw.maskRules.trim();
  let maskOnError: MaskPolicy = 'closed';
  if (raw.maskOnError.trim()) {
    const p = raw.maskOnError.trim().toLowerCase();
    if (p !== 'closed' && p !== 'open') {
      throw new Error(`invalid mask-on-error ${JSON.stringify(raw.maskOnError)} (expected closed or open)`);
    }
    maskOnError = p;
  }

  const maskDebug = parseOptionalBool(raw.maskDebug, 'mask-debug');
  const maskTags = parseOptionalBool(raw.maskTags, 'mask-tags');
  const maskKeyFile = raw.maskKeyFile.trim();

  if (maskTags && !maskKeyFile) {
    throw new Error('--mask-tags requires --mask-key-file');
  }
  if (!maskRulesPath) {
    if (raw.maskOnError.trim()) throw new Error('--mask-on-error requires --mask-rules');
    if (maskDebug) throw new Error('--mask-debug requires --mask-rules');
    if (maskKeyFile) throw new Error('--mask-key-file requires --mask-rules');
  }

  const maskRules = maskRulesPath ? MaskRules.load(maskRulesPath) : undefined;
  const maskKey = maskKeyFile ? MaskKey.loadFile(maskKeyFile) : undefined;

  return {
    mode,
    listen,
    listenHost,
    listenPort,
    domain,
    tokens,
    apiKey,
    upstream,
    codeAssistUpstream,
    splitCodeAssist,
    upstreamKey: raw.upstreamKey.trim(),
    routes,
    tls,
    certFile: raw.certFile.trim(),
    keyFile: raw.keyFile.trim(),
    acmeEmail: raw.acmeEmail.trim(),
    acmeHttp: raw.acmeHttp.trim() || ':80',
    acmeDirectory: raw.acmeDirectory.trim(),
    stateDir: raw.stateDir.trim() || DEFAULT_STATE_DIR,
    maxBodyBytes,
    logFormat,
    maskRulesPath,
    maskRules,
    maskOnError,
    maskDebug,
    maskKeyFile,
    maskKey,
    maskTags,
    traceDir: raw.traceDir.trim(),
  };
}

export function splitHostPort(addr: string): { host: string; port: number } {
  const trimmed = addr.trim();
  if (!trimmed) {
    throw new Error('listen address cannot be empty');
  }
  let host = '';
  let portStr = '';
  if (trimmed.startsWith('[')) {
    const close = trimmed.indexOf(']');
    if (close < 0 || trimmed[close + 1] !== ':') {
      throw new Error(`invalid listen address ${JSON.stringify(addr)}`);
    }
    host = trimmed.slice(1, close);
    portStr = trimmed.slice(close + 2);
  } else {
    const colon = trimmed.lastIndexOf(':');
    if (colon < 0) {
      throw new Error(`listen address ${JSON.stringify(addr)} must include :port`);
    }
    host = trimmed.slice(0, colon);
    portStr = trimmed.slice(colon + 1);
  }

  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`invalid port in listen address ${JSON.stringify(addr)}`);
  }
  return { host, port };
}

export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  return h === '127.0.0.1' || h === '::1' || h === 'localhost';
}

export function parseByteSize(spec: string): number {
  const m = /^(\d+)([kmg]?)$/i.exec(spec.trim());
  if (!m) {
    throw new Error(`invalid size ${JSON.stringify(spec)} (expected e.g. 100m, 1024k, 1g)`);
  }
  const n = Number(m[1]);
  const unit = (m[2] ?? '').toLowerCase();
  const mult = unit === 'k' ? 1024 : unit === 'm' ? 1024 ** 2 : unit === 'g' ? 1024 ** 3 : 1;
  return n * mult;
}

function parseOptionalBool(raw: string, flagName: string): boolean {
  const v = raw.trim().toLowerCase();
  if (!v) return false;
  if (v === 'true' || v === '1' || v === 'yes') return true;
  if (v === 'false' || v === '0' || v === 'no') return false;
  throw new Error(`${flagName}: ${JSON.stringify(raw)} is not a valid boolean`);
}

export function formatHostPort(host: string, port: number): string {
  if (isIP(host) === 6) return `[${host}]:${port}`;
  return `${host}:${port}`;
}
