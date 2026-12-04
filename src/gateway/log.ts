import type { Writable } from 'node:stream';

export type LogLevel = 'info' | 'warn' | 'error';
export type LogFormat = 'text' | 'json';
export type LogAttrs = Record<string, string | number | boolean | undefined>;

export interface Logger {
  info(msg: string, attrs?: LogAttrs): void;
  warn(msg: string, attrs?: LogAttrs): void;
  error(msg: string, attrs?: LogAttrs): void;
  log(level: LogLevel, msg: string, attrs?: LogAttrs): void;
}

/**
 * Structured logger supporting plain key=value text and JSON lines.
 */
export class StructuredLogger implements Logger {
  constructor(
    private readonly format: LogFormat = 'text',
    private readonly out: Writable = process.stderr,
  ) {}

  info(msg: string, attrs?: LogAttrs): void {
    this.log('info', msg, attrs);
  }

  warn(msg: string, attrs?: LogAttrs): void {
    this.log('warn', msg, attrs);
  }

  error(msg: string, attrs?: LogAttrs): void {
    this.log('error', msg, attrs);
  }

  log(level: LogLevel, msg: string, attrs?: LogAttrs): void {
    const time = new Date().toISOString();
    if (this.format === 'json') {
      const record: Record<string, unknown> = { time, level, msg };
      if (attrs) {
        for (const [k, v] of Object.entries(attrs)) {
          if (v !== undefined) record[k] = v;
        }
      }
      this.out.write(JSON.stringify(record) + '\n');
      return;
    }

    const parts = [`time=${time}`, `level=${level.toUpperCase()}`, `msg=${formatTextValue(msg)}`];
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined) {
          parts.push(`${k}=${formatTextValue(v)}`);
        }
      }
    }
    this.out.write(parts.join(' ') + '\n');
  }
}

function formatTextValue(v: string | number | boolean): string {
  if (typeof v !== 'string') return String(v);
  if (v === '' || /[\s"=]/.test(v)) {
    return JSON.stringify(v);
  }
  return v;
}

export const defaultLogger: Logger = new StructuredLogger('text');
