const PRIVATE_HOSTNAME_PATTERNS = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /^127\./,
  /^10\./,
  /^0\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[0-1])\./,
  /^\[?::1\]?$/,
  /^\[?fe80:/i,
  /^\[?fc00:/i,
  /^\[?fd/i,
];

export type UrlValidationResult =
  | { ok: true; url: URL }
  | { ok: false; error: string };

/**
 * Validates public HTTP(S) URLs and blocks loopback, link-local, RFC1918, and embedded credentials.
 * Note: For multi-tenant production probes, pair with DNS resolution / Cloudflare outbound fetch controls
 * to mitigate DNS rebinding attacks.
 */
export function validatePublicHttpUrl(rawUrl: string): UrlValidationResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) return { ok: false, error: 'URL is required.' };

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Invalid URL format.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// URLs are supported.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Embedded URL credentials are not permitted.' };
  }

  const host = parsed.hostname.toLowerCase();
  if (!host || PRIVATE_HOSTNAME_PATTERNS.some((pattern) => pattern.test(host))) {
    return { ok: false, error: 'Private, loopback, or internal hostnames are blocked.' };
  }

  return { ok: true, url: parsed };
}
