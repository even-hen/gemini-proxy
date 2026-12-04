import { Agent, EnvHttpProxyAgent, type Dispatcher } from 'undici';

export const UPSTREAM_CONNECT_TIMEOUT_MS = 30_000;
export const UPSTREAM_RESPONSE_TIMEOUT_MS = 600_000;
export const UPSTREAM_STALL_TIMEOUT_MS = 600_000;

export interface UpstreamRequest {
  url: URL;
  method: string;
  headers: Record<string, string | string[]>;
  body?: Buffer;
  signal: AbortSignal;
}

export interface UpstreamResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  body: AsyncIterable<Uint8Array>;
}

export type UpstreamTransport = (req: UpstreamRequest) => Promise<UpstreamResponse>;

export function createUpstreamTransport(): {
  transport: UpstreamTransport;
  close: () => Promise<void>;
} {
  const hasEnvProxy = Boolean(
    process.env['HTTPS_PROXY'] ||
      process.env['https_proxy'] ||
      process.env['HTTP_PROXY'] ||
      process.env['http_proxy'],
  );

  const connect = { timeout: UPSTREAM_CONNECT_TIMEOUT_MS };
  const dispatcher: Dispatcher = hasEnvProxy
    ? new EnvHttpProxyAgent({
        connect,
        headersTimeout: UPSTREAM_RESPONSE_TIMEOUT_MS,
        bodyTimeout: UPSTREAM_STALL_TIMEOUT_MS,
      })
    : new Agent({
        connect,
        headersTimeout: UPSTREAM_RESPONSE_TIMEOUT_MS,
        bodyTimeout: UPSTREAM_STALL_TIMEOUT_MS,
      });

  const transport: UpstreamTransport = async (req) => {
    const res = await dispatcher.request({
      origin: req.url.origin,
      path: `${req.url.pathname}${req.url.search}`,
      method: req.method,
      headers: req.headers,
      body: req.body && req.body.length > 0 ? req.body : undefined,
      signal: req.signal,
    });

    return {
      statusCode: res.statusCode,
      headers: res.headers as Record<string, string | string[] | undefined>,
      body: res.body,
    };
  };

  return {
    transport,
    close: () => dispatcher.close(),
  };
}
