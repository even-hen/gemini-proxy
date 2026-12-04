import type { IncomingMessage, ServerResponse } from 'node:http';
import { Readable, pipeline } from 'node:stream';
import { promisify } from 'node:util';
import * as zlib from 'node:zlib';
import type { TokenSet } from '../auth/tokens.js';
import type { MaskPolicy, Mode } from '../config/config.js';
import type { Route } from '../config/routes.js';
import type { MaskRegistry, MaskSession, MaskStats } from '../mask/session.js';
import { GeminiSSEUnmaskStream } from '../mask/sse.js';
import { maskRequestJSON, unmaskResponseJSON } from '../mask/walk.js';
import { flattenHeaders, type TraceRecord, type Tracer } from '../trace/trace.js';
import { defaultLogger, type Logger } from './log.js';
import { createUpstreamTransport, type UpstreamTransport } from './upstream.js';

const pipelineAsync = promisify(pipeline);
const STATUS_CLIENT_CLOSED = 499;

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
]);

const TOPOLOGY_HEADERS = new Set([
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'forwarded',
]);

export interface GatewayOptions {
  mode: Mode;
  tokens: TokenSet;
  apiKey?: string;
  upstream: URL;
  codeAssistUpstream?: URL;
  splitCodeAssist?: boolean;
  upstreamKey?: string;
  routes?: Route[];
  maxBodyBytes: number;
  logger?: Logger;
  masker?: MaskRegistry;
  maskOnError?: MaskPolicy;
  tracer?: Tracer;
  transport?: UpstreamTransport;
}

interface ResolvedRoute {
  upstream: URL;
  key: string;
}

export class Gateway {
  private readonly mode: Mode;
  private readonly tokens: TokenSet;
  private readonly apiKey: string;
  private readonly upstream: URL;
  private readonly codeAssistUpstream: URL;
  private readonly splitCodeAssist: boolean;
  private readonly upstreamKey: string;
  private readonly routes: Map<string, ResolvedRoute> | undefined;
  private readonly maxBodyBytes: number;
  private readonly log: Logger;
  private readonly masker?: MaskRegistry;
  private readonly maskOnError: MaskPolicy;
  private readonly tracer?: Tracer;
  private readonly transport: UpstreamTransport;
  private readonly closeTransport?: () => Promise<void>;

  constructor(opts: GatewayOptions) {
    this.mode = opts.mode;
    this.tokens = opts.tokens;
    this.apiKey = opts.apiKey ?? '';
    this.upstream = opts.upstream;
    this.codeAssistUpstream = opts.codeAssistUpstream ?? opts.upstream;
    this.splitCodeAssist = opts.splitCodeAssist ?? false;
    this.upstreamKey = opts.upstreamKey ?? '';
    this.maxBodyBytes = opts.maxBodyBytes;
    this.log = opts.logger ?? defaultLogger;
    this.masker = opts.masker;
    this.maskOnError = opts.maskOnError ?? 'closed';
    this.tracer = opts.tracer;

    if (opts.routes && opts.routes.length > 0) {
      this.routes = new Map();
      for (const rt of opts.routes) {
        this.routes.set(rt.label, { upstream: rt.upstream, key: rt.key });
      }
    }

    if (opts.transport) {
      this.transport = opts.transport;
    } else {
      const created = createUpstreamTransport();
      this.transport = created.transport;
      this.closeTransport = created.close;
    }
  }

  async close(): Promise<void> {
    if (this.closeTransport) {
      await this.closeTransport();
    }
  }

  async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const start = Date.now();
    const rawUrl = req.url ?? '/';
    const parsedReqUrl = new URL(rawUrl, 'http://localhost');
    const urlPath = parsedReqUrl.pathname;

    // Health and root startup probes succeed without auth and stay out of access logs.
    if (urlPath === '/healthz' || urlPath === '/') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('ok\n');
      return;
    }

    let status = 200;
    let bytesWritten = 0;
    let tokenLabel = '';
    let upstreamHost = '';
    let maskStats: MaskStats | undefined;
    let sseStream: GeminiSSEUnmaskStream | undefined;
    let traceRec: TraceRecord | undefined;
    let traceReqHeaders: Record<string, string> | undefined;
    let traceUpstreamHeaders: Record<string, string> | undefined;

    const sendError = (code: number, grpcStatus: string, message: string): void => {
      status = code;
      const body = JSON.stringify({
        error: { code, message, status: grpcStatus },
      }) + '\n';
      bytesWritten = Buffer.byteLength(body);
      res.writeHead(code, { 'Content-Type': 'application/json' });
      res.end(body);
      traceRec?.writeResponseChunk('client', Buffer.from(body));
    };

    const finalize = (): void => {
      const durMs = Date.now() - start;
      const finalStats = mergeSSEStats(maskStats, sseStream?.stats);

      const attrs: Record<string, string | number | boolean | undefined> = {
        remote: remoteIP(req),
        method: req.method ?? 'GET',
        path: urlPath,
        status,
        bytes: bytesWritten,
        dur_ms: durMs,
      };
      if (tokenLabel) attrs['token'] = tokenLabel;
      if (upstreamHost) attrs['upstream'] = upstreamHost;

      if (finalStats) {
        for (const cat of Object.keys(finalStats.masked).sort()) {
          attrs[`mask_${cat}`] = finalStats.masked[cat];
        }
        if (finalStats.unmasked > 0) attrs['unmasked'] = finalStats.unmasked;
        if (finalStats.errors > 0) attrs['unmask_errors'] = finalStats.errors;
      }

      const level = status >= 500 ? 'error' : 'info';
      this.log.log(level, 'request', attrs);

      if (traceRec) {
        traceRec.finish({
          duration_ms: durMs,
          method: req.method ?? 'GET',
          path: urlPath,
          status,
          token: tokenLabel || undefined,
          upstream: upstreamHost || undefined,
          request_headers: traceReqHeaders,
          upstream_headers: traceUpstreamHeaders,
          mask: finalStats
            ? {
                masked: finalStats.masked,
                unmasked: finalStats.unmasked,
                errors: finalStats.errors,
              }
            : undefined,
        });
      }
    };

    try {
      const authResult = this.authorize(req);
      if (!authResult.ok) {
        tokenLabel = authResult.label;
        sendError(401, 'UNAUTHENTICATED', authResult.message);
        return;
      }
      tokenLabel = authResult.label;

      const target = this.resolveTarget(tokenLabel, urlPath);
      if (this.routes) {
        upstreamHost = target.upstream.host;
      }

      if (this.tracer) {
        traceRec = this.tracer.begin();
      }

      // Read request body with maxBodyBytes enforcement
      let body: Buffer;
      try {
        body = await readRequestBody(req, this.maxBodyBytes);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendError(
            413,
            'RESOURCE_EXHAUSTED',
            `request body exceeds gateway limit of ${this.maxBodyBytes} bytes`,
          );
          return;
        }
        sendError(400, 'INVALID_ARGUMENT', 'gateway could not read request body');
        return;
      }

      traceRec?.writeRequest('client', body);

      let maskSession: MaskSession | undefined;
      if (this.masker && body.length > 0) {
        maskSession = this.masker.session(tokenLabel);
        try {
          const masked = maskRequestJSON(maskSession, body);
          body = masked.body;
          maskStats = masked.stats;
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err);
          if (this.maskOnError === 'open') {
            this.log.warn('request could not be masked, forwarding raw body', {
              token: tokenLabel,
              err: errMsg,
            });
          } else {
            this.log.warn('request could not be masked, rejecting', {
              token: tokenLabel,
              err: errMsg,
            });
            sendError(400, 'INVALID_ARGUMENT', `gateway could not mask request: ${errMsg}`);
            return;
          }
        }
      } else if (this.masker) {
        maskSession = this.masker.session(tokenLabel);
      }

      // Build upstream URL (preserving base path prefix if upstream has one, plus request path & search)
      const targetUrl = buildTargetURL(target.upstream, parsedReqUrl, this.mode === 'apikey' && !target.key);

      // Build sanitized upstream headers
      const outHeaders = this.buildUpstreamHeaders(
        req,
        targetUrl.host,
        target.key,
        Boolean(maskSession),
        body.length,
      );
      if (traceRec) {
        traceReqHeaders = flattenHeaders(outHeaders);
        traceRec.writeRequest('upstream', body);
      }

      const ac = new AbortController();
      const onClientClose = () => ac.abort(new Error('client closed'));
      req.on('close', onClientClose);
      res.on('close', onClientClose);

      let upRes;
      try {
        upRes = await this.transport({
          url: targetUrl,
          method: req.method ?? 'GET',
          headers: outHeaders,
          body,
          signal: ac.signal,
        });
      } catch (err) {
        req.off('close', onClientClose);
        res.off('close', onClientClose);
        if (ac.signal.aborted || res.destroyed) {
          status = STATUS_CLIENT_CLOSED;
          return;
        }
        this.log.error('upstream unreachable', {
          upstream: target.upstream.host,
          err: err instanceof Error ? err.message : String(err),
        });
        sendError(502, 'UNAVAILABLE', `gateway could not reach ${target.upstream.host}`);
        return;
      }

      status = upRes.statusCode;
      if (traceRec) {
        traceUpstreamHeaders = flattenHeaders(upRes.headers);
      }

      // Convert upstream AsyncIterable into a Node Readable
      let upStream: Readable = Readable.from(upRes.body);
      const rawContentEncoding = singleHeader(upRes.headers['content-encoding'])?.toLowerCase() ?? '';
      const rawContentType = singleHeader(upRes.headers['content-type']) ?? '';
      const mediaType = rawContentType.split(';')[0]!.trim().toLowerCase();

      // Trace raw upstream bytes if tracing enabled
      if (traceRec) {
        const tr = traceRec;
        const rawUpstream = upStream;
        const teed = Readable.from(
          (async function* () {
            for await (const chunk of rawUpstream) {
              const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
              tr.writeResponseChunk('upstream', buf);
              yield buf;
            }
          })(),
        );
        upStream = teed;
      }

      const respHeaders = copyResponseHeaders(upRes.headers);

      if (maskSession && (mediaType === 'text/event-stream' || mediaType === 'application/json')) {
        // Decompress if upstream compressed despite accept-encoding: identity
        if (rawContentEncoding === 'gzip') {
          upStream = upStream.pipe(zlib.createGunzip());
          delete respHeaders['content-encoding'];
        } else if (rawContentEncoding === 'deflate') {
          upStream = upStream.pipe(zlib.createInflate());
          delete respHeaders['content-encoding'];
        } else if (rawContentEncoding === 'br') {
          upStream = upStream.pipe(zlib.createBrotliDecompress());
          delete respHeaders['content-encoding'];
        }

        if (mediaType === 'text/event-stream') {
          delete respHeaders['content-length'];
          respHeaders['cache-control'] = respHeaders['cache-control'] ?? 'no-cache';
          res.writeHead(status, respHeaders);

          sseStream = new GeminiSSEUnmaskStream(maskSession, this.log);
          await streamToClient(
            upStream.pipe(sseStream),
            res,
            (n) => {
              bytesWritten += n;
            },
            traceRec,
          );
          return;
        }

        // application/json
        const jsonBuf = await collectStream(upStream);
        let outBuf = jsonBuf;
        try {
          const unmasked = unmaskResponseJSON(maskSession, jsonBuf);
          outBuf = unmasked.body;
          if (!maskStats) {
            maskStats = { masked: {}, unmasked: unmasked.unmasked, errors: 0 };
          } else {
            maskStats.unmasked += unmasked.unmasked;
          }
        } catch (err) {
          this.log.warn('response JSON could not be unmasked, passing as-is', {
            token: tokenLabel,
            err: err instanceof Error ? err.message : String(err),
          });
          if (!maskStats) {
            maskStats = { masked: {}, unmasked: 0, errors: 1 };
          } else {
            maskStats.errors += 1;
          }
        }

        respHeaders['content-length'] = String(outBuf.length);
        res.writeHead(status, respHeaders);
        res.end(outBuf);
        bytesWritten = outBuf.length;
        traceRec?.writeResponseChunk('client', outBuf);
        return;
      }

      // Pass-through streaming (no masking or non-JSON/non-SSE content)
      res.writeHead(status, respHeaders);
      await streamToClient(
        upStream,
        res,
        (n) => {
          bytesWritten += n;
        },
        traceRec,
      );
    } catch (err) {
      if (!res.headersSent) {
        sendError(502, 'INTERNAL', 'gateway internal error');
      } else {
        this.log.warn('stream error after headers sent', {
          token: tokenLabel,
          err: err instanceof Error ? err.message : String(err),
        });
        res.destroy();
      }
    } finally {
      finalize();
    }
  }

  private authorize(req: IncomingMessage): { ok: true; label: string } | { ok: false; label: string; message: string } {
    const gatewayHeader = singleHeader(req.headers['x-gateway-key']) ?? '';

    if (this.mode === 'apikey') {
      // Accept X-Gateway-Key (local hop / custom headers), x-goog-api-key (Gemini SDK), or Bearer token.
      const candidate =
        gatewayHeader ||
        singleHeader(req.headers['x-goog-api-key']) ||
        bearerToken(singleHeader(req.headers['authorization']) ?? '');
      const label = this.tokens.lookup(candidate);
      if (!label) {
        return { ok: false, label: '', message: 'invalid gateway token' };
      }
      return { ok: true, label };
    }

    // oauth / client-credential passthrough mode
    const label = this.tokens.lookup(gatewayHeader);
    if (!label) {
      return { ok: false, label: '', message: 'invalid gateway key' };
    }
    const hasAuth =
      Boolean(singleHeader(req.headers['authorization'])) ||
      Boolean(singleHeader(req.headers['x-goog-api-key']));
    if (!hasAuth) {
      return { ok: false, label, message: 'missing auth credential' };
    }
    return { ok: true, label };
  }

  private resolveTarget(label: string, urlPath: string): ResolvedRoute {
    const rt = this.routes?.get(label);
    if (rt) return rt;
    if (this.splitCodeAssist && urlPath.startsWith('/v1internal')) {
      return { upstream: this.codeAssistUpstream, key: this.upstreamKey };
    }
    return { upstream: this.upstream, key: this.upstreamKey };
  }

  private buildUpstreamHeaders(
    req: IncomingMessage,
    targetHost: string,
    nextHopKey: string,
    maskingEnabled: boolean,
    bodyLength: number,
  ): Record<string, string | string[]> {
    const out: Record<string, string | string[]> = {};
    for (const [rawKey, val] of Object.entries(req.headers)) {
      if (val === undefined) continue;
      const k = rawKey.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(k) || TOPOLOGY_HEADERS.has(k)) continue;
      if (k === 'host' || k === 'x-gateway-key' || k === 'content-length') continue;
      if (maskingEnabled && k === 'accept-encoding') continue;
      out[k] = val;
    }

    out['host'] = targetHost;

    if (this.mode === 'apikey') {
      delete out['authorization'];
      if (nextHopKey) {
        delete out['x-goog-api-key'];
        out['x-gateway-key'] = nextHopKey;
      } else {
        out['x-goog-api-key'] = this.apiKey;
      }
    } else if (nextHopKey) {
      out['x-gateway-key'] = nextHopKey;
    }

    if (maskingEnabled) {
      out['accept-encoding'] = 'identity';
    }
    if (bodyLength > 0) {
      out['content-length'] = String(bodyLength);
    }

    return out;
  }
}

function buildTargetURL(upstream: URL, reqUrl: URL, stripQueryKey: boolean): URL {
  const basePath = upstream.pathname.replace(/\/+$/, '');
  const combinedPath = basePath + reqUrl.pathname;
  const out = new URL(upstream.origin);
  out.pathname = combinedPath;
  out.search = reqUrl.search;
  if (stripQueryKey && out.searchParams.has('key')) {
    out.searchParams.delete('key');
  }
  return out;
}

function copyResponseHeaders(
  headers: Record<string, string | string[] | undefined>,
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) continue;
    out[lower] = v;
  }
  return out;
}

async function streamToClient(
  source: Readable,
  res: ServerResponse,
  onBytes: (n: number) => void,
  traceRec?: TraceRecord,
): Promise<void> {
  source.on('data', (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    onBytes(buf.length);
    traceRec?.writeResponseChunk('client', buf);
  });
  await pipelineAsync(source, res);
}

async function collectStream(source: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of source) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

class PayloadTooLargeError extends Error {}

async function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const clHeader = singleHeader(req.headers['content-length']);
  if (clHeader !== undefined) {
    const cl = Number(clHeader);
    if (maxBytes > 0 && Number.isFinite(cl) && cl > maxBytes) {
      throw new PayloadTooLargeError();
    }
  }

  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (maxBytes > 0 && total > maxBytes) {
      throw new PayloadTooLargeError();
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

function singleHeader(v: string | string[] | undefined): string | undefined {
  if (Array.isArray(v)) return v[0];
  return v;
}

function bearerToken(header: string): string {
  const m = /^bearer\s+(.+)$/i.exec(header.trim());
  return m ? m[1]!.trim() : '';
}

function remoteIP(req: IncomingMessage): string {
  return req.socket?.remoteAddress ?? '';
}

function mergeSSEStats(base: MaskStats | undefined, sse: MaskStats | undefined): MaskStats | undefined {
  if (!base && !sse) return undefined;
  const out: MaskStats = {
    masked: { ...(base?.masked ?? {}) },
    unmasked: (base?.unmasked ?? 0) + (sse?.unmasked ?? 0),
    errors: (base?.errors ?? 0) + (sse?.errors ?? 0),
  };
  if (sse) {
    for (const [k, v] of Object.entries(sse.masked)) {
      out.masked[k] = (out.masked[k] ?? 0) + v;
    }
  }
  return out;
}
