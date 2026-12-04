import { X509Certificate } from 'node:crypto';
import * as fs from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import * as path from 'node:path';
import * as tls from 'node:tls';
import * as acme from 'acme-client';
import type { Config } from '../config/config.js';
import type { Logger } from '../gateway/log.js';
import { generateSelfSignedToDir } from './selfsigned.js';

export type LoadedTLS =
  | { kind: 'none' }
  | {
      kind: 'https';
      options: tls.SecureContextOptions & {
        SNICallback?: (servername: string, cb: (err: Error | null, ctx?: tls.SecureContext) => void) => void;
      };
      acmeChallengeHandler?: (req: IncomingMessage, res: ServerResponse) => boolean;
      close?: () => void;
    };

const EXPIRY_WARN_MS = 14 * 24 * 60 * 60 * 1000;
const ACME_RENEW_BEFORE_MS = 30 * 24 * 60 * 60 * 1000;
const RELOAD_INTERVAL_MS = 5000;

export async function loadTLS(cfg: Config, log: Logger): Promise<LoadedTLS> {
  switch (cfg.tls) {
    case 'none':
      return { kind: 'none' };

    case 'self': {
      const dir = path.join(cfg.stateDir, 'self-signed');
      const certPath = path.join(dir, 'fullchain.pem');
      const keyPath = path.join(dir, 'privkey.pem');

      let needsGen = !fs.existsSync(certPath) || !fs.existsSync(keyPath);
      if (!needsGen) {
        try {
          const pem = fs.readFileSync(certPath, 'utf8');
          const x509 = new X509Certificate(pem);
          const validTo = Date.parse(x509.validTo);
          if (Number.isNaN(validTo) || validTo <= Date.now()) {
            needsGen = true;
          }
        } catch {
          needsGen = true;
        }
      }

      if (needsGen) {
        generateSelfSignedToDir(cfg.domain, dir);
        log.info('generated self-signed TLS certificate', { domain: cfg.domain, dir });
      }

      const cert = fs.readFileSync(certPath, 'utf8');
      const key = fs.readFileSync(keyPath, 'utf8');
      checkCertWarnings(cert, cfg.domain, log);
      return { kind: 'https', options: { cert, key } };
    }

    case 'files': {
      let currentCert = fs.readFileSync(cfg.certFile, 'utf8');
      let currentKey = fs.readFileSync(cfg.keyFile, 'utf8');
      checkCertWarnings(currentCert, cfg.domain, log);
      let currentCtx = tls.createSecureContext({ cert: currentCert, key: currentKey });
      let lastCheck = Date.now();
      let lastMtime = statMtimePair(cfg.certFile, cfg.keyFile);

      const maybeReload = () => {
        const now = Date.now();
        if (now - lastCheck < RELOAD_INTERVAL_MS) return;
        lastCheck = now;
        try {
          const mt = statMtimePair(cfg.certFile, cfg.keyFile);
          if (mt === lastMtime) return;
          const nextCert = fs.readFileSync(cfg.certFile, 'utf8');
          const nextKey = fs.readFileSync(cfg.keyFile, 'utf8');
          const nextCtx = tls.createSecureContext({ cert: nextCert, key: nextKey });
          currentCert = nextCert;
          currentKey = nextKey;
          currentCtx = nextCtx;
          lastMtime = mt;
          checkCertWarnings(nextCert, cfg.domain, log);
          log.info('reloaded TLS certificate files', { certFile: cfg.certFile });
        } catch (err) {
          log.warn('failed to reload TLS files, keeping existing cert', {
            err: err instanceof Error ? err.message : String(err),
          });
        }
      };

      return {
        kind: 'https',
        options: {
          cert: currentCert,
          key: currentKey,
          SNICallback: (_servername, cb) => {
            maybeReload();
            cb(null, currentCtx);
          },
        },
      };
    }

    case 'auto': {
      const acmeDir = path.join(cfg.stateDir, 'acme');
      fs.mkdirSync(acmeDir, { recursive: true, mode: 0o700 });
      const challenges = new Map<string, string>();

      const accountKeyPath = path.join(acmeDir, 'account.key.pem');
      const certPath = path.join(acmeDir, `${cfg.domain}.crt.pem`);
      const keyPath = path.join(acmeDir, `${cfg.domain}.key.pem`);

      const directoryUrl = cfg.acmeDirectory || acme.directory.letsencrypt.production;

      let currentCert = '';
      let currentKey = '';
      let currentCtx: tls.SecureContext | undefined;

      const tryLoadCached = (): boolean => {
        if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) return false;
        try {
          const cert = fs.readFileSync(certPath, 'utf8');
          const key = fs.readFileSync(keyPath, 'utf8');
          const x509 = new X509Certificate(cert);
          const validTo = Date.parse(x509.validTo);
          if (Number.isNaN(validTo) || validTo - Date.now() < ACME_RENEW_BEFORE_MS) {
            return false;
          }
          currentCert = cert;
          currentKey = key;
          currentCtx = tls.createSecureContext({ cert, key });
          return true;
        } catch {
          return false;
        }
      };

      const obtainOrRenew = async (): Promise<void> => {
        let accountKey: Buffer;
        if (fs.existsSync(accountKeyPath)) {
          accountKey = fs.readFileSync(accountKeyPath);
        } else {
          accountKey = await acme.crypto.createPrivateKey();
          fs.writeFileSync(accountKeyPath, accountKey, { mode: 0o600 });
        }

        const client = new acme.Client({
          directoryUrl,
          accountKey,
        });

        const [privKey, csr] = await acme.crypto.createCsr({
          commonName: cfg.domain,
          altNames: [cfg.domain],
        });

        const cert = await client.auto({
          csr,
          email: cfg.acmeEmail || undefined,
          termsOfServiceAgreed: true,
          challengePriority: ['http-01'],
          challengeCreateFn: async (_authz, challenge, keyAuthorization) => {
            if (challenge.type === 'http-01') {
              challenges.set(challenge.token, keyAuthorization);
            }
          },
          challengeRemoveFn: async (_authz, challenge) => {
            if (challenge.type === 'http-01') {
              challenges.delete(challenge.token);
            }
          },
        });

        fs.writeFileSync(certPath, cert, { mode: 0o644 });
        fs.writeFileSync(keyPath, privKey, { mode: 0o600 });
        currentCert = cert;
        currentKey = privKey.toString('utf8');
        currentCtx = tls.createSecureContext({ cert: currentCert, key: currentKey });
        log.info('ACME certificate obtained', { domain: cfg.domain });
      };

      const hasCached = tryLoadCached();
      let inflight: Promise<void> | undefined;
      const ensureCert = async (): Promise<tls.SecureContext> => {
        if (currentCtx) {
          // Check expiry for background renewal
          try {
            const x509 = new X509Certificate(currentCert);
            const validTo = Date.parse(x509.validTo);
            if (!Number.isNaN(validTo) && validTo - Date.now() > ACME_RENEW_BEFORE_MS) {
              return currentCtx;
            }
          } catch {
            // Fall through to renew
          }
        }
        if (!inflight) {
          inflight = obtainOrRenew().finally(() => {
            inflight = undefined;
          });
        }
        await inflight;
        if (!currentCtx) {
          throw new Error('ACME certificate unavailable');
        }
        return currentCtx;
      };

      // Periodic renewal check every 12h
      const timer = setInterval(() => {
        if (currentCert) {
          try {
            const x509 = new X509Certificate(currentCert);
            const validTo = Date.parse(x509.validTo);
            if (!Number.isNaN(validTo) && validTo - Date.now() < ACME_RENEW_BEFORE_MS) {
              void ensureCert().catch((err) => {
                log.error('ACME renewal failed', {
                  domain: cfg.domain,
                  err: err instanceof Error ? err.message : String(err),
                });
              });
            }
          } catch {
            // ignore
          }
        }
      }, 12 * 60 * 60 * 1000);
      timer.unref();

      const acmeChallengeHandler = (req: IncomingMessage, res: ServerResponse): boolean => {
        const urlPath = (req.url ?? '').split('?')[0] ?? '';
        const prefix = '/.well-known/acme-challenge/';
        if (!urlPath.startsWith(prefix)) return false;
        const token = urlPath.slice(prefix.length);
        const auth = challenges.get(token);
        if (!auth) {
          res.writeHead(404, { 'Content-Type': 'text/plain' });
          res.end('not found');
          return true;
        }
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(auth);
        return true;
      };

      return {
        kind: 'https',
        acmeChallengeHandler,
        close: () => clearInterval(timer),
        options: {
          ...(hasCached ? { cert: currentCert, key: currentKey } : {}),
          SNICallback: (_servername, cb) => {
            ensureCert().then(
              (ctx) => cb(null, ctx),
              (err) => cb(err instanceof Error ? err : new Error(String(err))),
            );
          },
        },
      };
    }
  }
}

function statMtimePair(a: string, b: string): string {
  const sa = fs.statSync(a);
  const sb = fs.statSync(b);
  return `${sa.mtimeMs}:${sb.mtimeMs}`;
}

export function checkCertWarnings(certPem: string, domain: string, log: Logger): void {
  try {
    const x509 = new X509Certificate(certPem);
    const validTo = Date.parse(x509.validTo);
    if (!Number.isNaN(validTo)) {
      const remaining = validTo - Date.now();
      if (remaining <= 0) {
        log.warn('TLS certificate is expired', { validTo: x509.validTo });
      } else if (remaining < EXPIRY_WARN_MS) {
        log.warn('TLS certificate expires soon', { validTo: x509.validTo });
      }
    }
    if (domain && !x509.checkHost(domain) && !x509.checkIP(domain)) {
      log.warn('TLS certificate SAN does not match configured domain', { domain, san: x509.subjectAltName ?? '' });
    }
  } catch (err) {
    log.warn('failed to inspect TLS certificate', {
      err: err instanceof Error ? err.message : String(err),
    });
  }
}
