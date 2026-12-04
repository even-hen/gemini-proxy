import * as fs from 'node:fs';
import * as path from 'node:path';
import type { IncomingHttpHeaders } from 'node:http';
import { defaultLogger, type Logger } from '../gateway/log.js';

export type TraceSide = 'client' | 'upstream';

export interface MaskMeta {
  masked: Record<string, number>;
  unmasked: number;
  errors: number;
}

export interface TraceMeta {
  started: string;
  duration_ms: number;
  method: string;
  path: string;
  status: number;
  token?: string;
  upstream?: string;
  request_headers?: Record<string, string>;
  upstream_headers?: Record<string, string>;
  mask?: MaskMeta;
}

export function flattenHeaders(headers: IncomingHttpHeaders | Record<string, string | string[] | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (v === undefined) continue;
    out[k] = Array.isArray(v) ? v.join(', ') : v;
  }
  return out;
}

export class TraceRecord {
  private readonly streams = new Map<TraceSide, fs.WriteStream>();
  private readonly failed = new Set<TraceSide>();

  constructor(
    private readonly dir: string,
    readonly prefix: string,
    readonly started: Date,
    private readonly log: Logger,
  ) {}

  private filePath(name: string): string {
    return path.join(this.dir, `${this.prefix}.${name}`);
  }

  private warn(side: TraceSide, kind: string, err: unknown): void {
    if (this.failed.has(side)) return;
    this.failed.add(side);
    this.log.warn('trace write error', {
      trace: this.prefix,
      side,
      kind,
      err: err instanceof Error ? err.message : String(err),
    });
  }

  writeRequest(side: TraceSide, body: Buffer): void {
    try {
      fs.writeFileSync(this.filePath(`${side}.request`), body, { mode: 0o600 });
    } catch (err) {
      this.warn(side, 'request', err);
    }
  }

  openResponse(side: TraceSide): fs.WriteStream | undefined {
    const existing = this.streams.get(side);
    if (existing) return existing;
    try {
      const ws = fs.createWriteStream(this.filePath(`${side}.response`), { mode: 0o600 });
      ws.on('error', (err) => this.warn(side, 'response', err));
      this.streams.set(side, ws);
      return ws;
    } catch (err) {
      this.warn(side, 'response', err);
      return undefined;
    }
  }

  writeResponseChunk(side: TraceSide, chunk: Buffer): void {
    const ws = this.openResponse(side);
    if (ws && !ws.destroyed) {
      ws.write(chunk);
    }
  }

  finish(meta: Omit<TraceMeta, 'started'>): void {
    for (const ws of this.streams.values()) {
      if (!ws.destroyed) {
        ws.end();
      }
    }
    this.streams.clear();

    const fullMeta: TraceMeta = {
      started: this.started.toISOString(),
      ...meta,
    };
    try {
      fs.writeFileSync(this.filePath('meta.json'), JSON.stringify(fullMeta, null, 2) + '\n', {
        mode: 0o600,
      });
    } catch (err) {
      this.log.warn('trace meta write error', {
        trace: this.prefix,
        err: err instanceof Error ? err.message : String(err),
      });
    }
  }
}

export class Tracer {
  private seq = 0;

  private constructor(
    readonly dir: string,
    private readonly log: Logger,
  ) {}

  static create(dir: string, log: Logger = defaultLogger): Tracer {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const probePath = path.join(dir, `.probe-${process.pid}-${Date.now()}`);
    fs.writeFileSync(probePath, '', { mode: 0o600 });
    fs.unlinkSync(probePath);
    return new Tracer(dir, log);
  }

  begin(): TraceRecord {
    const now = new Date();
    this.seq += 1;
    const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, (m) => m.slice(0, 4) + 'Z');
    const prefix = `${stamp}-${String(this.seq).padStart(6, '0')}`;
    return new TraceRecord(this.dir, prefix, now, this.log);
  }
}
