# Webhook Delivery Lab

Review webhook event batches for repeated IDs, conflicting ID reuse, sequence issues and ordering assumptions. Build bounded retry schedules, produce key-redacted sample fixtures, and export portable evidence.

## Use

Open https://webhook-delivery-lab.pages.dev/ for a local browser preview. The input remains in the browser. The MCP endpoint is https://webhook-delivery-lab.pages.dev/mcp .

Paid POST /v1/pack accepts up to 500 events in a 6 MiB request. It returns JSON, event inventory CSV, retry schedule CSV and, when `includeFixtures` is true, key-redacted fixture JSON. The redactor removes fields with credential-like names and common bearer/key strings. It does not identify all personal or confidential data. Review fixture output before sharing.

Ordering checks use explicit sequence numbers when available. They do not assume timestamps establish publisher order. The deterministic retry schedule is a simulation, not a provider-specific retry contract. The tool never sends events to destination endpoints, verifies signatures, or handles signing keys.

## Payments

The paid batch costs 30 USDC on Base through x402. GET /payments returns manual payment details. Manual fulfillment requires arrangement. Stripe checkout requires the Worker secret STUDIO_STRIPE_SECRET_KEY. It returns 503 until configured. Payment network and Cloudflare usage may incur fees.

## Development

Run `npm ci`, `npm test` and `npm run build:pages`. Deploy with `npx wrangler pages deploy pages --project-name webhook-delivery-lab --branch main`. MIT licensed. See THIRD_PARTY_NOTICES.md.
