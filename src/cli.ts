#!/usr/bin/env node
import * as fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DEFAULT_LABEL, generateToken } from './auth/tokens.js';
import { renderClientEnv } from './clientenv/clientenv.js';
import {
  applyEnv,
  DEFAULT_CONFIG_FILE,
  envSourceWithFile,
  FLAG_BINDINGS,
  parseEnvFile,
  parseFlagArgs,
  resolveConfig,
  type Config,
  type RawConfig,
} from './config/config.js';
import { StructuredLogger, type LogFormat } from './gateway/log.js';
import {
  defaultLocalConfigFile,
  defaultLocalLogFile,
  ensureParentDir,
  runLocal,
} from './launcher/launcher.js';
import { MaskKey } from './mask/key.js';
import { revealTags } from './mask/tags.js';
import { startServer } from './server/server.js';
import {
  DEFAULT_SERVICE_USER,
  installService,
  uninstallService,
} from './service/systemd.js';
import {
  DEFAULT_SELF_SIGNED_DAYS,
  generateSelfSignedToDir,
} from './tls/selfsigned.js';

const VERSION = '1.0.0';

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let command = 'run';
  let rest = args;

  if (args.length > 0 && args[0] && !args[0].startsWith('-')) {
    command = args[0];
    rest = args.slice(1);
  }

  switch (command) {
    case 'run':
      await cmdRun(rest);
      break;
    case 'local':
      await cmdLocal(rest);
      break;
    case 'client-env':
      cmdClientEnv(rest);
      break;
    case 'gen-token':
      cmdGenToken(rest);
      break;
    case 'gen-mask-key':
      cmdGenMaskKey();
      break;
    case 'unmask':
      await cmdUnmask(rest);
      break;
    case 'gen-cert':
      cmdGenCert(rest);
      break;
    case 'install':
      cmdInstall(rest);
      break;
    case 'uninstall':
      cmdUninstall(rest);
      break;
    case 'version':
      console.log(`gemini-proxy ${VERSION}`);
      break;
    case 'help':
    case '-h':
    case '--help':
      printUsage(process.stdout);
      break;
    default:
      printUsage(process.stderr);
      throw new Error(`unknown command ${JSON.stringify(command)}`);
  }
}

function printUsage(out: NodeJS.WriteStream): void {
  out.write(`gemini-proxy ${VERSION} — TLS reverse proxy & masking gateway for Gemini CLI.

Usage:
  gemini-proxy <command> [flags]

Commands:
  run           Start the gateway server (default command)
  local         Start a loopback hop without TLS and launch gemini CLI
  client-env    Print environment variables for the client machine
  gen-token     Generate a gateway token
  gen-mask-key  Generate a masking key (for --mask-key-file)
  unmask        Decrypt <<m:...>> tags from stdin using --mask-key-file
  gen-cert      Generate a self-signed certificate with SAN
  install       Install and start Linux systemd service
  uninstall     Stop and remove Linux systemd service (--purge deletes config/state)
  version       Print version
  help          Show this help

Flags (for run / local / install / client-env):
`);
  for (const b of FLAG_BINDINGS) {
    out.write(`  --${b.flag.padEnd(22)} ${b.description} [${b.env}]\n`);
  }
  out.write(`\nEnvironment variables override CLI flags.\n`);
}

function resolveWithEnv(
  raw: RawConfig,
  explicit: Set<string>,
  envFile: string,
): { cfg: Config; warnings: string[] } {
  const getenv = envSourceWithFile(envFile);
  const warnings = applyEnv(raw, explicit, getenv);
  const cfg = resolveConfig(raw);
  return { cfg, warnings };
}

async function cmdRun(args: string[]): Promise<void> {
  if (args.includes('--help') || args.includes('-h')) {
    printUsage(process.stdout);
    return;
  }
  const { raw, explicit, extra } = parseFlagArgs(args, new Set(['env-file']));
  const { cfg, warnings } = resolveWithEnv(raw, explicit, extra['env-file'] ?? '');
  const log = new StructuredLogger(cfg.logFormat);
  for (const w of warnings) {
    log.warn(w);
  }

  const srv = await startServer(cfg, log);

  const shutdown = async () => {
    log.info('shutting down');
    await srv.close();
    process.exit(0);
  };
  process.once('SIGINT', () => void shutdown());
  process.once('SIGTERM', () => void shutdown());
}

async function cmdLocal(args: string[]): Promise<void> {
  if (args.includes('--help') || args.includes('-h')) {
    process.stdout.write(`Usage: gemini-proxy local [flags] [-- gemini-args...]

Starts a loopback HTTP gateway (--tls none) on 127.0.0.1:0, injects Gemini CLI
environment variables, runs gemini, and stops the gateway when gemini exits.

Extra flags:
  --env-file <path>   Config file (default: ${defaultLocalConfigFile()})
  --gemini <path>     Path or name of gemini executable (default: gemini)
  --log-file <path>   Gateway log file (default: ${defaultLocalLogFile()})
`);
    return;
  }

  const { raw, explicit, extra, positional } = parseFlagArgs(
    args,
    new Set(['env-file', 'gemini', 'log-file']),
  );

  if (!explicit.has('listen')) {
    raw.listen = '127.0.0.1:0';
  }
  if (!explicit.has('tls')) {
    raw.tls = 'none';
  }

  const envFile = extra['env-file'] ?? defaultLocalConfigFile();
  const getenv = envSourceWithFile(envFile);
  const warnings = applyEnv(raw, explicit, getenv);

  if (raw.tls.trim().toLowerCase() !== 'none') {
    throw new Error(`local command requires --tls none, got ${JSON.stringify(raw.tls)}`);
  }

  if (!raw.tokens.trim()) {
    raw.tokens = `local:${generateToken()}`;
  }

  const cfg = resolveConfig(raw);
  const firstToken = cfg.tokens.first();
  if (!firstToken) {
    throw new Error('local token set is empty');
  }

  const route = cfg.routes.find((r) => r.label === firstToken.label);
  const upstreamDisplay = route ? route.upstream.host : cfg.upstream.host;
  const hasChainKey = Boolean(route ? route.key : cfg.upstreamKey);
  if (!hasChainKey && !cfg.apiKey && cfg.mode === 'apikey') {
    throw new Error(
      `local gateway requires --upstream-key (or --api-key) for upstream ${upstreamDisplay}`,
    );
  }

  const logFile = extra['log-file'] ?? defaultLocalLogFile();
  ensureParentDir(logFile);
  const logStream = fs.createWriteStream(logFile, { flags: 'a', mode: 0o600 });
  const log = new StructuredLogger(cfg.logFormat as LogFormat, logStream);
  for (const w of warnings) {
    log.warn(w);
  }

  const geminiPath = extra['gemini'] ?? 'gemini';
  const code = await runLocal({
    config: cfg,
    logger: log,
    token: firstToken.value,
    geminiPath,
    geminiArgs: positional,
    onReady: (baseURL) => {
      process.stderr.write(`local gateway ${baseURL} -> ${upstreamDisplay}, log: ${logFile}\n`);
    },
  });

  await new Promise<void>((resolve) => logStream.end(() => resolve()));
  if (code !== 0) {
    process.exit(code);
  }
}

function cmdClientEnv(args: string[]): void {
  const { raw, explicit, extra } = parseFlagArgs(args, new Set(['env-file', 'shell']));
  const envFile = extra['env-file'] ?? DEFAULT_CONFIG_FILE;
  const { cfg } = resolveWithEnv(raw, explicit, envFile);
  const first = cfg.tokens.first();
  const shellRaw = (extra['shell'] ?? 'bash').toLowerCase();
  if (shellRaw !== 'bash' && shellRaw !== 'powershell') {
    throw new Error(`--shell must be bash or powershell, got ${JSON.stringify(extra['shell'])}`);
  }
  process.stdout.write(renderClientEnv(cfg, first?.value ?? '', shellRaw));
}

function cmdGenToken(args: string[]): void {
  const { extra } = parseFlagArgs(args, new Set(['label']));
  const token = generateToken();
  const label = extra['label']?.trim();
  if (label) {
    console.log(`${label}:${token}`);
  } else {
    console.log(token);
  }
}

function cmdGenMaskKey(): void {
  console.log(MaskKey.generate());
}

async function cmdUnmask(args: string[]): Promise<void> {
  const { raw, explicit } = parseFlagArgs(args);
  applyEnv(raw, explicit, (k) => process.env[k]);
  const keyPath = raw.maskKeyFile.trim();
  if (!keyPath) {
    throw new Error('specify --mask-key-file or GEMINI_PROXY_MASK_KEY_FILE');
  }
  const key = MaskKey.loadFile(keyPath);
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  const input = Buffer.concat(chunks).toString('utf8');
  const { out, failed } = revealTags(key, input);
  process.stdout.write(out);
  if (failed > 0) {
    process.stderr.write(`failed to decrypt ${failed} tag(s) (wrong key or corrupted)\n`);
  }
}

function cmdGenCert(args: string[]): void {
  const { raw, extra } = parseFlagArgs(args, new Set(['out-dir', 'days']));
  const domain = raw.domain.trim();
  if (!domain) {
    throw new Error('specify --domain (hostname or IP for subjectAltName)');
  }
  const outDir = extra['out-dir'] ?? '.';
  const days = extra['days'] ? Number(extra['days']) : DEFAULT_SELF_SIGNED_DAYS;
  const { certPath, keyPath } = generateSelfSignedToDir(domain, outDir, days);
  console.log(`Certificate for ${domain} (${days} days): ${certPath}, ${keyPath}`);
  console.log(`On clients: export NODE_EXTRA_CA_CERTS=${certPath}`);
}

function cmdInstall(args: string[]): void {
  const { raw, explicit, extra } = parseFlagArgs(args, new Set(['service-user', 'env-file']));
  const envFile = extra['env-file'] ?? DEFAULT_CONFIG_FILE;

  let hasExistingTokens = false;
  if (!raw.tokens && !process.env['GEMINI_PROXY_TOKENS']) {
    try {
      const existing = parseEnvFile(envFile);
      if (existing['GEMINI_PROXY_TOKENS']) {
        hasExistingTokens = true;
      }
    } catch {
      // ignore missing file
    }
    if (!hasExistingTokens) {
      raw.tokens = `${DEFAULT_LABEL}:${generateToken()}`;
    }
  }

  const { cfg, warnings } = resolveWithEnv(raw, explicit, envFile);
  for (const w of warnings) {
    process.stderr.write(`  ! ${w}\n`);
  }

  const entryScript = fileURLToPath(import.meta.url);
  console.log('==> Installing gemini-proxy');
  installService({
    raw,
    resolved: cfg,
    runAs: extra['service-user'] ?? DEFAULT_SERVICE_USER,
    entryScript,
  });

  const tok = cfg.tokens.first()?.value ?? '';
  console.log('\n==> Ready\n\nClient configuration:\n');
  console.log(
    renderClientEnv(cfg, tok)
      .trimEnd()
      .split('\n')
      .map((l) => (l ? `  ${l}` : ''))
      .join('\n'),
  );
}

function cmdUninstall(args: string[]): void {
  const { extra } = parseFlagArgs(args, new Set(['purge']));
  const purge = extra['purge'] === 'true';
  console.log('==> Uninstalling gemini-proxy');
  uninstallService(purge);
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  process.stderr.write(`Error: ${msg}\n`);
  process.exit(1);
});
