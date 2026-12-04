import { addTagsHint } from './hint.js';
import { createStats, type MaskSession, type MaskStats } from './session.js';

type WalkMode = 'detect' | 'forward' | 'reverse';

/**
 * Gemini & Code Assist protocol fields that must never be masked/altered.
 */
const SKIP_KEYS = new Set([
  'model',
  'modelVersion',
  'role',
  'name',
  'thoughtSignature',
  'signature',
  'mimeType',
  'finishReason',
  'id',
  'type',
  'responseId',
  'traceId',
  'project',
  'session_id',
  'user_prompt_id',
  'media_type',
  'tool_use_id',
  'call_id',
  'item_id',
  'encrypted_content',
]);

export function maskRequestJSON(
  session: MaskSession,
  body: Buffer,
): { body: Buffer; stats: MaskStats } {
  const stats = createStats();
  const root: unknown = JSON.parse(body.toString('utf8'));
  walkValue(session, root, 'detect', stats);
  if (session.tags) {
    addTagsHint(root);
  }
  return {
    body: Buffer.from(JSON.stringify(root), 'utf8'),
    stats,
  };
}

export function unmaskResponseJSON(
  session: MaskSession,
  body: Buffer,
): { body: Buffer; unmasked: number } {
  const stats = createStats();
  const root: unknown = JSON.parse(body.toString('utf8'));
  walkValue(session, root, 'reverse', stats);
  return {
    body: Buffer.from(JSON.stringify(root), 'utf8'),
    unmasked: stats.unmasked,
  };
}

export function walkValue(
  session: MaskSession,
  node: unknown,
  mode: WalkMode,
  stats: MaskStats,
): unknown {
  if (typeof node === 'string') {
    if (mode === 'detect') return session.maskText(node, stats);
    if (mode === 'forward') return session.maskKnown(node, stats);
    return session.unmaskText(node, stats);
  }

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i++) {
      node[i] = walkValue(session, node[i], mode, stats);
    }
    return node;
  }

  if (node && typeof node === 'object') {
    const obj = node as Record<string, unknown>;
    let childMode = mode;

    // Gemini turns: model turns in history use forward-only replacement so
    // model thoughts/signatures aren't unexpectedly altered by new regexes.
    if (mode === 'detect' && (obj['role'] === 'model' || obj['role'] === 'assistant')) {
      childMode = 'forward';
    }

    for (const key of Object.keys(obj)) {
      if (SKIP_KEYS.has(key)) continue;
      // Preserve functionResponse.response / functionCall.args / text / etc.
      obj[key] = walkValue(session, obj[key], childMode, stats);
    }
    return obj;
  }

  return node;
}
