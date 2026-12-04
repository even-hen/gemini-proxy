const TAGS_HINT =
  'Some values in this conversation — IP addresses, hostnames, secrets — ' +
  'are replaced by a privacy proxy with opaque tags like <<m:ip:…>>, <<m:host:…>>, <<m:secret:…>>. ' +
  'Treat each tag as the real value it stands for: use it verbatim in commands, files and tool calls — ' +
  'it is substituted back before execution, so `ssh <<m:host:…>>` works as is. ' +
  'Copy tags exactly; never shorten, alter, quote-escape, decode or invent them. ' +
  'The same tag is always the same value, different tags are different values. ' +
  'Tags carry no structure: you cannot tell whether two IP tags share a subnet.';

/**
 * Appends the opaque-tag instruction to Gemini systemInstruction (both standard
 * GenerateContent and Code Assist v1internal request wrappers) without duplicating it.
 */
export function addTagsHint(root: unknown): void {
  if (!root || typeof root !== 'object' || Array.isArray(root)) return;
  const body = root as Record<string, unknown>;

  // Code Assist v1internal wraps the request inside body.request
  const target =
    body['request'] && typeof body['request'] === 'object' && !Array.isArray(body['request'])
      ? (body['request'] as Record<string, unknown>)
      : body;

  const sys = target['systemInstruction'];
  if (!sys) {
    target['systemInstruction'] = { parts: [{ text: TAGS_HINT }] };
    return;
  }

  if (typeof sys === 'string') {
    if (!sys.endsWith(TAGS_HINT)) {
      target['systemInstruction'] = { parts: [{ text: `${sys}\n\n${TAGS_HINT}` }] };
    }
    return;
  }

  if (typeof sys === 'object' && !Array.isArray(sys)) {
    const sysObj = sys as Record<string, unknown>;
    const parts = sysObj['parts'];
    if (Array.isArray(parts)) {
      const last = parts[parts.length - 1];
      if (last && typeof last === 'object' && (last as Record<string, unknown>)['text'] === TAGS_HINT) {
        return;
      }
      parts.push({ text: TAGS_HINT });
    } else {
      sysObj['parts'] = [{ text: TAGS_HINT }];
    }
  }
}
