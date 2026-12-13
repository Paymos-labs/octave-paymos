# `paymos` for GNU Octave

Pure GNU Octave SDK and offline webhook verifier for the [Paymos](https://paymos.io) custodial crypto payment gateway API.

- **Zero C++ compilation & zero Octave Forge dependencies** — installs cleanly with `pkg install` on GNU Octave >= 7.1.0.
- **Pure GNU Octave cryptography** — RFC 6234 SHA-256 (with explicit modulo-2^32 arithmetic to avoid Octave `uint32` saturation), RFC 2104 HMAC-SHA256, RFC 4648 single-line Base64, and constant-time byte comparison.
- **Canonical request signing** — `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp` with empty-body `body_hash = ""` and sorted RFC 3986 query encoding.
- **Offline `X-Webhook-Signature` verification** — multi-`v1=` secret rotation support, strict `t=` parsing, replay-window enforcement (default 300 s), constant-time comparison, and fail-closed handling.
- **Single shared API host** — `https://api.paymos.io` for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
- **Built-in BIST conformance suite** — pins all 20 Paymos SDK conformance vectors directly inside `inst/*.m` for `pkg test paymos`.

## Paymos Platform Overview

- **Custodial model:** Unified double-entry merchant balances per asset kept separately in the Paymos ledger (no reserves, no rolling reserves, no forced conversion).
- **Pricing:** Standard **1.0%** incoming processing fee per settled incoming transfer (configurable 0-100% payer pass-through; reduced down to **0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **Supported assets (5):** 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals).
- **Supported networks (13 deposit / 11 withdrawal):** `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON` (Polygon), `ARBITRUM` (Arbitrum), `OPTIMISM` (Optimism), `BASE` (Base), `TON` (TON), `AVAX` (Avalanche), `SOL` (Solana), `NEAR` (NEAR, deposit-only), `SUI` (Sui, deposit-only), and `PLASMA` (Plasma). See [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Supported fiat pricing currencies (45):** Exact ISO 4217 minor units (`0` decimals for `JPY`, `KRW`, `VND`, `CLP`; `3` decimals for `BHD`, `KWD`; `2` decimals for the remaining 39 currencies).

## Installation

Install directly from a release tarball in GNU Octave:

```octave
pkg install https://github.com/Paymos-labs/octave-paymos/releases/download/v1.0.0/paymos-1.0.0.tar.gz
pkg load paymos
```

Or install from a locally built archive:

```bash
python3 scripts/build_tarball.py
octave-cli --eval "pkg install paymos-1.0.0.tar.gz; pkg load paymos; pkg test paymos;"
```

## Quick Start

### 1. Sign a Merchant API request

```octave
pkg load paymos

sig = paymos_sign_request ( ...
  "pk_test_your_key", "sk_test_your_secret", ...
  "POST", "/v1/invoices", "", '{"amount":"10.00"}');

disp (sig.authorization);   % HMAC-SHA256 pk_test_your_key:<base64>
disp (sig.timestamp);       % Unix seconds for X-Request-Timestamp
```

### 2. Call the Paymos Merchant API (`https://api.paymos.io`)

```octave
pkg load paymos

% Payment key (pk_test_* for Sandbox, pk_live_* for Production)
client = paymos_client (getenv ("PAYMOS_API_KEY"), getenv ("PAYMOS_API_SECRET"));

% Check server Unix time (GET /v1/time)
srv_time = paymos_system_time (client);

% Create an invoice (POST /v1/invoices)
payload = struct ( ...
  "project_id", "prj_1", ...
  "amount", "47.00", ...
  "currency", "USD", ...
  "external_order_id", "order-2026-001");
inv = paymos_create_invoice (client, payload);

% Build canonical Hosted Checkout URL
checkout_url = paymos_checkout_url (inv.invoice_id);
% => https://checkout.paymos.io/invoice/<invoice_id>

% Fetch, list, or cancel invoices
fetched = paymos_get_invoice (client, inv.invoice_id);

filters = struct ("project_id", "prj_1", "limit", 50);
filters.status = {"paid", "paid_over"};
page = paymos_list_invoices (client, filters);

cancelled = paymos_cancel_invoice (client, inv.invoice_id);

% Retrieve unified merchant balances (GET /v1/balances — requires Payout key rk_*)
payout_client = paymos_client (getenv ("PAYMOS_PAYOUT_KEY"), getenv ("PAYMOS_PAYOUT_SECRET"));
balances = paymos_get_balances (payout_client);
```

### 3. Verify `X-Webhook-Signature` offline

```octave
pkg load paymos

raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
sig_header = "t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
secret = getenv ("PAYMOS_WEBHOOK_SECRET");

[ok, details] = paymos_verify_webhook (raw_body, sig_header, secret, 300);
if (~ ok)
  error ("Webhook verification failed: %s", details.reason);
endif
```

### 4. Inspect supported assets, networks, and fiat currencies

```octave
pkg load paymos

assets = paymos_assets ();             % 4 stablecoins + gold-backed XAUT
networks = paymos_networks ();         % 13 deposit / 11 withdrawal networks
fiats = paymos_fiat_currencies ();     % 45 ISO 4217 currencies & minor units
```

## Public API Reference

| Group | Function | Description |
|---|---|---|
| Client & Signing | `paymos_client` | Create a validated HTTPS client struct (`https://api.paymos.io`, timeout 30 s) |
| Client & Signing | `paymos_sign_request` | Build canonical `Authorization: HMAC-SHA256 ...` and `X-Request-Timestamp` |
| Client & Signing | `paymos_request` | Send signed HTTPS JSON request with TLS verification |
| Webhook Verification | `paymos_verify_webhook` | Offline constant-time `X-Webhook-Signature` verifier with replay check |
| Invoices & Balances | `paymos_system_time` | `GET /v1/time` — fetch server Unix timestamp |
| Invoices & Balances | `paymos_create_invoice` | `POST /v1/invoices` — create a new invoice (`pk_*`) |
| Invoices & Balances | `paymos_get_invoice` | `GET /v1/invoices/{id}` — retrieve an invoice (`pk_*`) |
| Invoices & Balances | `paymos_list_invoices` | `GET /v1/invoices` — list invoices with RFC 3986 sorted filters (`pk_*`) |
| Invoices & Balances | `paymos_cancel_invoice` | `POST /v1/invoices/{id}/cancel` — cancel an unpaid invoice (`pk_*`) |
| Invoices & Balances | `paymos_get_balances` | `GET /v1/balances` — retrieve unified asset balances (`rk_*`) |
| Metadata & URLs | `paymos_checkout_url` | Build validated `https://checkout.paymos.io/invoice/{id}` URL |
| Metadata & URLs | `paymos_assets` | Return 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT` |
| Metadata & URLs | `paymos_networks` | Return 13 deposit networks (11 withdrawal; `NEAR`, `SUI` deposit-only) |
| Metadata & URLs | `paymos_fiat_currencies` | Return 45 supported ISO 4217 fiat currencies and minor units |

## Testing

Run the built-in GNU Octave BIST suite after installation:

```octave
pkg test paymos
```

Run the Python package structure, tarball determinism, and conformance vector tests:

```bash
python3 tests/test_octave_package.py
```

## Documentation Links

- [Paymos Home](https://paymos.io)
- [Server SDKs & Merchant API](https://paymos.io/docs/server-sdks)
- [Webhook Signature Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing Guide](https://paymos.io/docs/testing)
- [Pricing](https://paymos.io/pricing)

## Security & License

- Security reports: see [SECURITY.md](SECURITY.md) (`security@paymos.io`).
- License: GNU General Public License v3.0 or later ([COPYING](COPYING)).
