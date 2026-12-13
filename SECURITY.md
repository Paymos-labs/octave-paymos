# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `octave-paymos` (GNU Octave package `paymos`), please report it privately to **security@paymos.io** instead of opening a public GitHub issue.

Please include:

- A clear description of the vulnerability and affected file(s)
- Minimal reproduction steps or sample GNU Octave code
- GNU Octave version and operating system details

We will acknowledge your report promptly and coordinate a fix and disclosure timeline.

## Security Safeguards

1. **Strict HTTPS Transport, TLS Verification & Zero Redirects:**
   - `paymos_client` enforces the `https://` scheme (defaulting to the single shared host `https://api.paymos.io`) and rejects embedded credentials (`@`), query strings, fragments, backslashes, whitespace-only `certificate_filename`, and control characters.
   - Under GNU Octave, `paymos_request` executes all live HTTP methods through a hardened synchronous `curl` subprocess (`-q` first to ignore `.curlrc`, `--proto =https`, `--proto-redir =https`, `--max-redirs 0`, `--tlsv1.2`, stdin `--config -`, atomic `0600` `mkstemp` body files, and full `unwind_protect_cleanup` FD/child reaping) and never disables TLS certificate verification.

2. **Canonical HMAC-SHA256 Signing & Key Separation:**
   - All authenticated requests are signed with `Authorization: HMAC-SHA256 {api_key}:{base64}` and `X-Request-Timestamp` over `{timestamp}\n{METHOD}\n{path}\n{query}\n{body_hash}` where an empty body hashes to `""`.
   - Keep Payment keys (`pk_live_*` / `pk_test_*`) and Payout keys (`rk_live_*` / `rk_test_*`) plus their API secrets out of source control and workspace dumps (`octave-workspace`).

3. **Fail-Closed Offline Webhook Verification:**
   - `paymos_verify_webhook` enforces strict `X-Webhook-Signature` syntax (`t={unix},v1={64-lower-hex}`), rejects unknown keys, duplicate `t=`, uppercase hex, whitespace, control characters, and oversized payloads (> 1 MiB), checks replay tolerance (`abs(now - t) <= tolerance_seconds`, default `300` s), and compares every `v1` signature in constant time across raw payload bytes.
   - See [Paymos Webhook Verification](https://paymos.io/docs/webhooks/verify) for server-side verification guidance.

4. **Strict Path & Identifier Validation:**
   - Invoice IDs in `paymos_checkout_url`, `paymos_get_invoice`, and `paymos_cancel_invoice` are strictly validated against `^[A-Za-z0-9_-]{1,128}$` to prevent path traversal and URL injection.
