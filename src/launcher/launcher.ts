import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { buildClientEnvVars } from '../clientenv/clientenv.js';
import type { Config } from '../config/config.js';
import type { Logger } from '../gateway/log.js';
import { startServer } from '../server/server.js';

export interface LaunchOptions {
  config: Config;
  logger: Logger;
  token: string;
  geminiPath: string;
  geminiArgs: string[];
  env?: NodeJS.ProcessEnv;
  onReady?: (baseURL: string) => void;
}

export function buildChildEnv(
  baseEnv: NodeJS.ProcessEnv,
  cfg: Config,
  token: string,
  baseURL: string,
): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...baseEnv };
  const vars = buildClientEnvVars(cfg, token, { overrideBaseURL: baseURL });

  for (const v of vars) {
    if (!v.name) continue;
    if (v.unset) {
      delete env[v.name];
      continue;
    }
    // In oauth mode, don't clobber an already-present GOOGLE_CLOUD_ACCESS_TOKEN or GEMINI_API_KEY
    if (v.name === 'GOOGLE_CLOUD_ACCESS_TOKEN' && v.value === '<GOOGLE_OAUTH_ACCESS_TOKEN>') {
      continue;
    }
    if (v.name === 'GOOGLE_GENAI_USE_GCA' && !baseEnv['GOOGLE_CLOUD_ACCESS_TOKEN'] && baseEnv['GEMINI_API_KEY']) {
      // User already provided GEMINI_API_KEY for client-held key mode
      continue;
    }
    env[v.name] = v.value;
  }

  return env;
}

export async function runLocal(opts: LaunchOptions): Promise<number> {
  const srv = await startServer(opts.config, opts.logger);
  opts.onReady?.(srv.baseURL);

  const childEnv = buildChildEnv(opts.env ?? process.env, opts.config, opts.token, srv.baseURL);

  try {
    const code = await new Promise<number>((resolve, reject) => {
      const child = spawn(opts.geminiPath, opts.geminiArgs, {
        env: childEnv,
        stdio: 'inherit',
        shell: process.platform === 'win32',
      });

      const forwardSignal = (sig: NodeJS.Signals) => {
        if (!child.killed) {
          child.kill(sig);
        }
      };

      const onSigInt = () => forwardSignal('SIGINT');
      const onSigTerm = () => forwardSignal('SIGTERM');
      process.on('SIGINT', onSigInt);
      process.on('SIGTERM', onSigTerm);

      child.once('error', (err) => {
        process.off('SIGINT', onSigInt);
        process.off('SIGTERM', onSigTerm);
        reject(err);
      });

      child.once('exit', (exitCode, signal) => {
        process.off('SIGINT', onSigInt);
        process.off('SIGTERM', onSigTerm);
        if (exitCode !== null) {
          resolve(exitCode);
        } else {
          resolve(signal ? 128 : 1);
        }
      });
    });

    return code;
  } finally {
    await srv.close();
  }
}

export function defaultLocalConfigFile(): string {
  if (process.platform === 'win32') {
    const appData = process.env['APPDATA'] || path.join(process.env['USERPROFILE'] || '.', 'AppData', 'Roaming');
    return path.join(appData, 'gemini-proxy', 'local.env');
  }
  const xdg = process.env['XDG_CONFIG_HOME'] || path.join(process.env['HOME'] || '.', '.config');
  return path.join(xdg, 'gemini-proxy', 'local.env');
}

export function defaultLocalLogFile(): string {
  if (process.platform === 'win32') {
    const localAppData =
      process.env['LOCALAPPDATA'] || path.join(process.env['USERPROFILE'] || '.', 'AppData', 'Local');
    return path.join(localAppData, 'gemini-proxy', 'local.log');
  }
  const xdg = process.env['XDG_STATE_HOME'] || path.join(process.env['HOME'] || '.', '.local', 'state');
  return path.join(xdg, 'gemini-proxy', 'local.log');
}

export function ensureParentDir(filePath: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
}
