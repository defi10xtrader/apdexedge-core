import assert from 'node:assert/strict';
import test from 'node:test';
import { signHmacSha256Hex, verifyHmacSha256Hex } from '../src/hmac.ts';
import { apdex, percentile } from '../src/percentiles.ts';
import { validatePublicHttpUrl } from '../src/ssrf-guard.ts';

test('percentile and apdex calculate expected values', () => {
  const sorted = [40, 80, 100, 120, 980];
  assert.equal(percentile(sorted, 50), 100);
  assert.ok(percentile(sorted, 95) > 800);
  assert.equal(apdex([100, 120, 400, 980], [200, 200, 200, 504], 300), 0.63);
});

test('HMAC-SHA256 signs and verifies raw payloads in constant time', async () => {
  const secret = 'whsec_test_9f8e7d6c5b4a3210';
  const raw = '{"id":"evt_1","ok":true}';
  const sig = await signHmacSha256Hex(secret, raw);
  assert.equal(await verifyHmacSha256Hex(secret, raw, `sha256=${sig}`), true);
  assert.equal(await verifyHmacSha256Hex(secret, '{\n  "id": "evt_1",\n  "ok": true\n}', `sha256=${sig}`), false);
});

test('SSRF guard blocks private hosts and allows public HTTPS', () => {
  assert.equal(validatePublicHttpUrl('https://api.github.com/zen').ok, true);
  assert.equal(validatePublicHttpUrl('http://127.0.0.1/admin').ok, false);
  assert.equal(validatePublicHttpUrl('http://169.254.169.254/latest/meta-data/').ok, false);
});
