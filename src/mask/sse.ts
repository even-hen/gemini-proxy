import { Transform, type TransformCallback } from 'node:stream';
import type { Logger } from '../gateway/log.js';
import { createStats, type MaskSession, type MaskStats } from './session.js';
import { walkValue } from './walk.js';

interface HeldKeyState {
  tail: string;
}

/**
 * Streaming SSE unmasker for Gemini API (`streamGenerateContent?alt=sse`) and
 * Code Assist (`v1internal:streamGenerateContent?alt=sse`).
 *
 * Buffers trailing surrogate prefixes across SSE text chunks per candidate/part
 * key so split surrogates like `"100.64."` + `"12.5"` or `"SECRET"` + `"0001"`
 * are always restored seamlessly, and flushes any held tail on finish/EOF.
 */
export class GeminiSSEUnmaskStream extends Transform {
  readonly stats: MaskStats = createStats();
  private buffer = '';
  private readonly held = new Map<string, HeldKeyState>();
  private lastEventWrapper: 'raw' | 'codeassist' = 'raw';

  constructor(
    private readonly session: MaskSession,
    private readonly log: Logger,
  ) {
    super();
  }

  override _transform(chunk: Buffer, _encoding: BufferEncoding, callback: TransformCallback): void {
    this.buffer += chunk.toString('utf8');
    this.drainEvents(false);
    callback();
  }

  override _flush(callback: TransformCallback): void {
    this.drainEvents(true);
    const trailing = this.flushAllHeld();
    if (trailing) {
      this.push(trailing);
    }
    callback();
  }

  private drainEvents(atEOF: boolean): void {
    const lines = this.buffer.split('\n');
    if (!atEOF) {
      this.buffer = lines.pop() ?? '';
    } else {
      this.buffer = '';
    }

    let currentEventLines: string[] = [];
    for (const rawLine of lines) {
      const line = rawLine.replace(/\r$/, '');
      if (line === '') {
        if (currentEventLines.length > 0) {
          this.processEvent(currentEventLines);
          currentEventLines = [];
        }
        continue;
      }
      currentEventLines.push(line);
    }

    if (currentEventLines.length > 0) {
      if (atEOF) {
        this.processEvent(currentEventLines);
      } else {
        // Put incomplete event lines back into buffer
        this.buffer = currentEventLines.join('\n') + (this.buffer ? '\n' + this.buffer : '');
      }
    }
  }

  private processEvent(lines: string[]): void {
    const dataLines: string[] = [];
    const otherLines: string[] = [];

    for (const line of lines) {
      if (line.startsWith('data:')) {
        const payload = line.slice(5).replace(/^ /, '');
        dataLines.push(payload);
      } else {
        otherLines.push(line);
      }
    }

    if (dataLines.length === 0) {
      this.push(lines.join('\n') + '\n\n');
      return;
    }

    const rawData = dataLines.join('\n');
    if (rawData.trim() === '[DONE]') {
      const flushEv = this.flushAllHeld();
      if (flushEv) this.push(flushEv);
      this.push(lines.join('\n') + '\n\n');
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(rawData);
    } catch {
      this.stats.errors += 1;
      this.log.warn('SSE JSON parse failed, passing event as-is', {
        token: this.session.label,
      });
      this.push(lines.join('\n') + '\n\n');
      return;
    }

    const rewritten = this.rewriteEventObject(parsed);
    const outPrefix = otherLines.length > 0 ? otherLines.join('\n') + '\n' : '';
    this.push(`${outPrefix}data: ${JSON.stringify(rewritten)}\n\n`);
  }

  private rewriteEventObject(obj: unknown): unknown {
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return walkValue(this.session, obj, 'reverse', this.stats);
    }
    const rec = obj as Record<string, unknown>;

    // Handle Code Assist wrapper {"response": {"candidates": [...]}} vs raw {"candidates": [...]}
    let payload = rec;
    if (
      rec['response'] &&
      typeof rec['response'] === 'object' &&
      !Array.isArray(rec['response']) &&
      Array.isArray((rec['response'] as Record<string, unknown>)['candidates'])
    ) {
      this.lastEventWrapper = 'codeassist';
      payload = rec['response'] as Record<string, unknown>;
    } else if (Array.isArray(rec['candidates'])) {
      this.lastEventWrapper = 'raw';
    }

    const candidates = payload['candidates'];
    if (!Array.isArray(candidates)) {
      return walkValue(this.session, obj, 'reverse', this.stats);
    }

    let sawFinish = false;
    for (let cIdx = 0; cIdx < candidates.length; cIdx++) {
      const cand = candidates[cIdx];
      if (!cand || typeof cand !== 'object' || Array.isArray(cand)) continue;
      const candRec = cand as Record<string, unknown>;
      const content = candRec['content'];
      if (content && typeof content === 'object' && !Array.isArray(content)) {
        const parts = (content as Record<string, unknown>)['parts'];
        if (Array.isArray(parts)) {
          for (let pIdx = 0; pIdx < parts.length; pIdx++) {
            const part = parts[pIdx];
            if (!part || typeof part !== 'object' || Array.isArray(part)) continue;
            const partRec = part as Record<string, unknown>;

            if (typeof partRec['text'] === 'string') {
              const isThought = Boolean(partRec['thought']);
              const holdKey = `${cIdx}:${isThought ? 'thought' : 'text'}`;
              const prev = this.held.get(holdKey)?.tail ?? '';
              const combined = prev + partRec['text'];
              const tail = this.session.heldTail(combined);
              const emitRaw = combined.slice(0, combined.length - tail.length);

              if (tail) {
                this.held.set(holdKey, { tail });
              } else {
                this.held.delete(holdKey);
              }

              partRec['text'] = this.session.unmaskText(emitRaw, this.stats);
            }

            // Unmask non-text fields on the part (e.g. functionCall.args)
            for (const k of Object.keys(partRec)) {
              if (k === 'text' || k === 'thought' || k === 'thoughtSignature') continue;
              partRec[k] = walkValue(this.session, partRec[k], 'reverse', this.stats);
            }
          }
        }
      }

      if (candRec['finishReason']) {
        sawFinish = true;
        // Flush any held tail for this candidate inline into a synthetic part or existing part
        this.flushCandidateHeldInto(candRec, cIdx);
      }
    }

    if (sawFinish) {
      this.flushRemainingIntoCandidates(candidates);
    }

    return obj;
  }

  private flushCandidateHeldInto(candRec: Record<string, unknown>, cIdx: number): void {
    for (const kind of ['thought', 'text'] as const) {
      const holdKey = `${cIdx}:${kind}`;
      const state = this.held.get(holdKey);
      if (!state || !state.tail) continue;
      this.held.delete(holdKey);
      const restored = this.session.unmaskText(state.tail, this.stats);
      const content =
        (candRec['content'] as Record<string, unknown> | undefined) ??
        (candRec['content'] = { role: 'model', parts: [] });
      const parts = Array.isArray(content['parts'])
        ? (content['parts'] as Array<Record<string, unknown>>)
        : ((content['parts'] = []) as Array<Record<string, unknown>>);

      const part: Record<string, unknown> = kind === 'thought' ? { thought: true, text: restored } : { text: restored };
      parts.push(part);
    }
  }

  private flushRemainingIntoCandidates(candidates: unknown[]): void {
    if (this.held.size === 0) return;
    for (const [holdKey, state] of [...this.held.entries()]) {
      if (!state.tail) continue;
      const [cIdxStr, kind] = holdKey.split(':');
      const cIdx = Number(cIdxStr);
      const cand = candidates[cIdx];
      if (!cand || typeof cand !== 'object' || Array.isArray(cand)) continue;
      this.held.delete(holdKey);
      const candRec = cand as Record<string, unknown>;
      const content =
        (candRec['content'] as Record<string, unknown> | undefined) ??
        (candRec['content'] = { role: 'model', parts: [] });
      const parts = Array.isArray(content['parts'])
        ? (content['parts'] as Array<Record<string, unknown>>)
        : ((content['parts'] = []) as Array<Record<string, unknown>>);
      const restored = this.session.unmaskText(state.tail, this.stats);
      parts.push(kind === 'thought' ? { thought: true, text: restored } : { text: restored });
    }
  }

  private flushAllHeld(): string {
    if (this.held.size === 0) return '';
    let out = '';
    for (const [holdKey, state] of this.held.entries()) {
      if (!state.tail) continue;
      const [, kind] = holdKey.split(':');
      const restored = this.session.unmaskText(state.tail, this.stats);
      const part = kind === 'thought' ? { thought: true, text: restored } : { text: restored };
      const inner = {
        candidates: [
          {
            content: {
              role: 'model',
              parts: [part],
            },
          },
        ],
      };
      const ev = this.lastEventWrapper === 'codeassist' ? { response: inner } : inner;
      out += `data: ${JSON.stringify(ev)}\n\n`;
    }
    this.held.clear();
    return out;
  }
}
