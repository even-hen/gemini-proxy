import type { TokenSet } from '../auth/tokens.js';

export interface Route {
  label: string;
  upstream: URL;
  key: string;
}

export function parseRoutes(
  routesSpec: string,
  keysSpec: string,
  tokens: TokenSet,
  allowHTTP = false,
): Route[] {
  const routesTrimmed = routesSpec.trim();
  const keysTrimmed = keysSpec.trim();

  if (!routesTrimmed && !keysTrimmed) {
    return [];
  }

  const keys = parseKeyMap(keysTrimmed, tokens);
  if (!routesTrimmed) {
    throw new Error('--upstream-route-keys requires --upstream-routes');
  }

  const knownLabels = new Set(tokens.labels());
  const seen = new Set<string>();
  const routes: Route[] = [];

  for (const rawItem of routesTrimmed.split(',')) {
    const item = rawItem.trim();
    if (!item) continue;
    const eq = item.indexOf('=');
    if (eq <= 0) {
      throw new Error(`invalid route entry ${JSON.stringify(item)}; expected label=https://host`);
    }
    const label = item.slice(0, eq).trim();
    const rawUrl = item.slice(eq + 1).trim();
    if (!knownLabels.has(label)) {
      throw new Error(`route references unknown token label ${JSON.stringify(label)}`);
    }
    if (seen.has(label)) {
      throw new Error(`duplicate route for token label ${JSON.stringify(label)}`);
    }
    seen.add(label);

    const parsed = parseUpstreamURL(rawUrl, allowHTTP, `route ${label}`);
    routes.push({
      label,
      upstream: parsed,
      key: keys.get(label) ?? '',
    });
  }

  for (const label of keys.keys()) {
    if (!seen.has(label)) {
      throw new Error(`--upstream-route-keys references label ${JSON.stringify(label)} with no matching route`);
    }
  }

  return routes;
}

function parseKeyMap(spec: string, tokens: TokenSet): Map<string, string> {
  const out = new Map<string, string>();
  if (!spec) return out;
  const knownLabels = new Set(tokens.labels());

  for (const rawItem of spec.split(',')) {
    const item = rawItem.trim();
    if (!item) continue;
    const eq = item.indexOf('=');
    if (eq <= 0) {
      throw new Error(`invalid route key entry ${JSON.stringify(item)}; expected label=key`);
    }
    const label = item.slice(0, eq).trim();
    const val = item.slice(eq + 1).trim();
    if (!knownLabels.has(label)) {
      throw new Error(`route key references unknown token label ${JSON.stringify(label)}`);
    }
    if (!val) {
      throw new Error(`empty route key for label ${JSON.stringify(label)}`);
    }
    if (out.has(label)) {
      throw new Error(`duplicate route key for label ${JSON.stringify(label)}`);
    }
    out.set(label, val);
  }
  return out;
}

export function parseUpstreamURL(raw: string, allowHTTP: boolean, context: string): URL {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`${context}: invalid URL ${JSON.stringify(raw)}`);
  }
  const scheme = u.protocol.toLowerCase();
  if (scheme !== 'https:' && !(allowHTTP && scheme === 'http:')) {
    throw new Error(`${context}: upstream must use https:// (got ${JSON.stringify(raw)})`);
  }
  if (!u.hostname) {
    throw new Error(`${context}: missing host in ${JSON.stringify(raw)}`);
  }
  return u;
}
