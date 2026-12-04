import * as http from 'node:http';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import { splitHostPort, type Config } from '../config/config.js';
import { Gateway } from '../gateway/gateway.js';
import { defaultLogger, type Logger } from '../gateway/log.js';
import { MaskRegistry } from '../mask/session.js';
import { loadTLS } from '../tls/tlsconf.js';
import { Tracer } from '../trace/trace.js';

export interface RunningServer {
  baseURL: string;
  port: number;
  host: string;
  close: () => Promise<void>;
}

export async function startServer(
  cfg: Config,
  log: Logger = defaultLogger,
  options?: { ready?: (srv: RunningServer) => void },
): Promise<RunningServer> {
  const masker = cfg.maskRules
    ? new MaskRegistry(cfg.maskRules, {
        debug: cfg.maskDebug,
        logger: log,
        key: cfg.maskKey,
        tags: cfg.maskTags,
      })
    : undefined;

  const tracer = cfg.traceDir ? Tracer.create(cfg.traceDir, log) : undefined;

  const gateway = new Gateway({
    mode: cfg.mode,
    tokens: cfg.tokens,
    apiKey: cfg.apiKey,
    upstream: cfg.upstream,
    codeAssistUpstream: cfg.codeAssistUpstream,
    splitCodeAssist: cfg.splitCodeAssist,
    upstreamKey: cfg.upstreamKey,
    routes: cfg.routes,
    maxBodyBytes: cfg.maxBodyBytes,
    logger: log,
    masker,
    maskOnError: cfg.maskOnError,
    tracer,
  });

  const tlsLoaded = await loadTLS(cfg, log);

  let acmeServer: http.Server | undefined;
  if (tlsLoaded.kind === 'https' && tlsLoaded.acmeChallengeHandler) {
    const acmeHandler = tlsLoaded.acmeChallengeHandler;
    const { host: acmeHost, port: acmePort } = splitHostPort(cfg.acmeHttp);
    acmeServer = http.createServer((req, res) => {
      if (acmeHandler(req, res)) return;
      const host = req.headers.host ?? cfg.domain;
      res.writeHead(301, { Location: `https://${host}${req.url ?? '/'}` });
      res.end();
    });
    await new Promise<void>((resolve, reject) => {
      acmeServer!.once('error', reject);
      acmeServer!.listen(acmePort, acmeHost || undefined, () => {
        acmeServer!.off('error', reject);
        resolve();
      });
    });
    log.info('ACME HTTP-01 listener started', { listen: cfg.acmeHttp });
  }

  const requestHandler = (req: http.IncomingMessage, res: http.ServerResponse) => {
    void gateway.handle(req, res);
  };

  const mainServer: http.Server | https.Server =
    tlsLoaded.kind === 'none'
      ? http.createServer(requestHandler)
      : https.createServer(tlsLoaded.options, requestHandler);

  // Allow long streaming LLM generations without Node socket timeouts
  mainServer.requestTimeout = 0;
  mainServer.headersTimeout = 60_000;
  mainServer.keepAliveTimeout = 90_000;

  try {
    await new Promise<void>((resolve, reject) => {
      mainServer.once('error', reject);
      mainServer.listen(cfg.listenPort, cfg.listenHost || undefined, () => {
        mainServer.off('error', reject);
        resolve();
      });
    });
  } catch (err) {
    if (acmeServer) {
      await new Promise<void>((r) => acmeServer!.close(() => r()));
    }
    if (tlsLoaded.kind === 'https') {
      tlsLoaded.close?.();
    }
    await gateway.close();
    throw err;
  }

  const addr = mainServer.address() as AddressInfo;
  const boundHost = cfg.listenHost || (addr.family === 'IPv6' ? '::1' : '127.0.0.1');
  const scheme = tlsLoaded.kind === 'none' ? 'http' : 'https';
  const hostForURL = boundHost.includes(':') ? `[${boundHost}]` : boundHost;
  const baseURL = `${scheme}://${hostForURL}:${addr.port}`;

  log.info('gateway started', {
    listen: `${boundHost}:${addr.port}`,
    mode: cfg.mode,
    tls: cfg.tls,
    upstream: cfg.upstream.host,
    tokens: cfg.tokens.labels().join(','),
    mask: cfg.maskRules ? cfg.maskRules.summary() : 'off',
  });

  const running: RunningServer = {
    baseURL,
    port: addr.port,
    host: boundHost,
    close: async () => {
      await new Promise<void>((r) => mainServer.close(() => r()));
      if (acmeServer) {
        await new Promise<void>((r) => acmeServer!.close(() => r()));
      }
      if (tlsLoaded.kind === 'https') {
        tlsLoaded.close?.();
      }
      await gateway.close();
    },
  };

  options?.ready?.(running);
  return running;
}
