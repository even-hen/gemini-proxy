import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  DEFAULT_CONFIG_DIR,
  DEFAULT_CONFIG_FILE,
  DEFAULT_STATE_DIR,
  FLAG_BINDINGS,
  SERVICE_NAME,
  type Config,
  type RawConfig,
} from '../config/config.js';

export const SYSTEMD_UNIT_PATH = `/etc/systemd/system/${SERVICE_NAME}.service`;
export const DEFAULT_SERVICE_USER = 'gemini-proxy';

export function renderEnvFile(raw: RawConfig): string {
  const lines = ['# gemini-proxy configuration (chmod 600)', ''];
  for (const b of FLAG_BINDINGS) {
    const val = raw[b.key];
    if (val) {
      lines.push(`${b.env}=${quoteEnvValue(val)}`);
    }
  }
  return lines.join('\n') + '\n';
}

export function renderSystemdUnit(opts: {
  nodeBin: string;
  entryScript: string;
  runAs: string;
  envFile: string;
  stateDir: string;
}): string {
  return `[Unit]
Description=Gemini CLI TLS reverse proxy gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${opts.runAs}
Group=${opts.runAs}
EnvironmentFile=${opts.envFile}
ExecStart=${opts.nodeBin} ${opts.entryScript} run
Restart=on-failure
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
StateDirectory=${path.basename(opts.stateDir)}
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`;
}

export function installService(opts: {
  raw: RawConfig;
  resolved: Config;
  runAs?: string;
  entryScript: string;
  out?: (msg: string) => void;
}): void {
  if (process.platform !== 'linux') {
    throw new Error('systemd install is only supported on Linux');
  }
  if (typeof process.getuid === 'function' && process.getuid() !== 0) {
    throw new Error('install must be run as root (e.g. sudo gemini-proxy install ...)');
  }

  const log = opts.out ?? ((m: string) => process.stdout.write(m + '\n'));
  const runAs = opts.runAs || DEFAULT_SERVICE_USER;

  if (runAs !== 'root') {
    try {
      execFileSync('id', [runAs], { stdio: 'ignore' });
    } catch {
      log(`  Creating system user ${runAs}`);
      execFileSync('useradd', ['--system', '--no-create-home', '--shell', '/usr/sbin/nologin', runAs]);
    }
  }

  fs.mkdirSync(DEFAULT_CONFIG_DIR, { recursive: true, mode: 0o755 });
  fs.mkdirSync(opts.resolved.stateDir || DEFAULT_STATE_DIR, { recursive: true, mode: 0o750 });
  if (runAs !== 'root') {
    execFileSync('chown', ['-R', `${runAs}:${runAs}`, opts.resolved.stateDir || DEFAULT_STATE_DIR]);
  }

  const envContent = renderEnvFile(opts.raw);
  fs.writeFileSync(DEFAULT_CONFIG_FILE, envContent, { mode: 0o600 });
  log(`  Wrote ${DEFAULT_CONFIG_FILE}`);

  const unit = renderSystemdUnit({
    nodeBin: process.execPath,
    entryScript: opts.entryScript,
    runAs,
    envFile: DEFAULT_CONFIG_FILE,
    stateDir: opts.resolved.stateDir || DEFAULT_STATE_DIR,
  });
  fs.writeFileSync(SYSTEMD_UNIT_PATH, unit, { mode: 0o644 });
  log(`  Wrote ${SYSTEMD_UNIT_PATH}`);

  execFileSync('systemctl', ['daemon-reload']);
  execFileSync('systemctl', ['enable', '--now', SERVICE_NAME]);
  log(`  Enabled and started ${SERVICE_NAME}.service`);
}

export function uninstallService(purge: boolean, out?: (msg: string) => void): void {
  if (process.platform !== 'linux') {
    throw new Error('systemd uninstall is only supported on Linux');
  }
  if (typeof process.getuid === 'function' && process.getuid() !== 0) {
    throw new Error('uninstall must be run as root');
  }

  const log = optsLog(out);
  try {
    execFileSync('systemctl', ['disable', '--now', SERVICE_NAME], { stdio: 'ignore' });
    log(`  Stopped and disabled ${SERVICE_NAME}.service`);
  } catch {
    // ignore if not active
  }
  if (fs.existsSync(SYSTEMD_UNIT_PATH)) {
    fs.unlinkSync(SYSTEMD_UNIT_PATH);
    log(`  Removed ${SYSTEMD_UNIT_PATH}`);
  }
  execFileSync('systemctl', ['daemon-reload']);

  if (purge) {
    fs.rmSync(DEFAULT_CONFIG_DIR, { recursive: true, force: true });
    fs.rmSync(DEFAULT_STATE_DIR, { recursive: true, force: true });
    log(`  Purged ${DEFAULT_CONFIG_DIR} and ${DEFAULT_STATE_DIR}`);
  }
}

function optsLog(out?: (msg: string) => void): (msg: string) => void {
  return out ?? ((m: string) => process.stdout.write(m + '\n'));
}

function quoteEnvValue(val: string): string {
  if (/[\s"'#]/.test(val)) {
    return `"${val.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
  }
  return val;
}
