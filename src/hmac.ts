function bytesToHex(bytes: ArrayBuffer): string {
  const view = new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < view.length; i += 1) {
    out += view[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Computes lowercase hex HMAC-SHA256 signature using standard Web Crypto (`crypto.subtle`).
 */
export async function signHmacSha256Hex(secret: string, rawPayload: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(rawPayload));
  return bytesToHex(sig);
}

/**
 * Constant-time HMAC-SHA256 verification against raw request body bytes.
 */
export async function verifyHmacSha256Hex(
  secret: string,
  rawPayload: string,
  providedHeader: string,
): Promise<boolean> {
  if (!secret || !providedHeader) return false;
  const cleanProvided = providedHeader.trim().toLowerCase().replace(/^sha256=/, '');
  const expected = await signHmacSha256Hex(secret, rawPayload);
  if (cleanProvided.length !== expected.length) return false;

  let diff = 0;
  for (let i = 0; i < expected.length; i += 1) {
    diff |= expected.charCodeAt(i) ^ cleanProvided.charCodeAt(i);
  }
  return diff === 0;
}
