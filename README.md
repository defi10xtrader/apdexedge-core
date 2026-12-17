# apdexedge-core (MIT)

Zero-dependency TypeScript primitives for **p50/p95/p99 percentiles**, **Apdex SLA scoring**, **constant-time Web Crypto HMAC-SHA256 verification**, and **SSRF URL validation**.

Try the live browser workbench at [ApdexEdge](https://apdexedge.0x10defi-trades.workers.dev).

## Usage

### 1. Percentiles & Apdex
```ts
import { percentile, apdex } from './src/percentiles.ts';

const samples = [95, 110, 125, 140, 980, 1320];
const statuses = [200, 200, 200, 200, 504, 504];

const p95 = percentile([...samples].sort((a, b) => a - b), 95);
const score = apdex(samples, statuses, 300);
```

### 2. Constant-Time HMAC-SHA256 Verification
```ts
import { verifyHmacSha256Hex } from './src/hmac.ts';

const rawBody = await request.text();
const valid = await verifyHmacSha256Hex(env.WEBHOOK_SECRET, rawBody, request.headers.get('x-signature') ?? '');
```

### 3. SSRF URL Guard
```ts
import { validatePublicHttpUrl } from './src/ssrf-guard.ts';

const check = validatePublicHttpUrl(userSuppliedUrl);
if (!check.ok) return Response.json({ error: check.error }, { status: 400 });
```

*Note: Hostname regex checks block literal loopback/RFC1918/link-local targets; multi-tenant production probes should also pair this with DNS resolution checks or Cloudflare outbound fetch controls to prevent DNS rebinding.*

## Run Tests
```bash
npm test
```

## Want the Full Self-Hosted Worker + D1 + Alerts?
Upgrade to the [**ApdexEdge Pro Edge Kit ($39)**](https://buy.stripe.com/28EaEQ6dM1dA7pL0mXawo04) for the scheduled multi-region cron monitor, rolling p95 anomaly detector, signed Slack/Discord/PagerDuty webhook notifier, Cloudflare D1 `schema.sql`, `wrangler.toml`, and GitHub Actions `sla-gate.yml` workflow.
