---
name: sec-webhook-inbound-verification
description: >-
  Use when: Building or auditing webhook receiver endpoints for payment providers, GitHub/GitLab, Slack, or partner APIs. Implements cryptographic HMAC/asymmetric signature verification, raw-body parsing, constant-time comparison, and timestamp replay-window protection for inbound webhooks (Stripe, GitHub, Slack, Twilio). Produces: Raw-body webhook verification middleware with constant-time comparison. | Kích hoạt khi cần: Xác thực chữ ký Webhook đầu vào và chống phát lại - Triển khai xác minh chữ ký HMAC/bất đối xứng, đọc raw body, so sánh hằng thời gian và kiểm tra cửa sổ dấu thời gian chống replay cho webhook từ Stripe, GitHub, Slack, Twilio..
---

# Verifying Inbound Webhook Signatures and Replay Windows (Xác thực chữ ký Webhook đầu vào và chống phát lại)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-webhook-inbound-verification`
> **VI Summary:** Triển khai xác minh chữ ký HMAC/bất đối xứng, đọc raw body, so sánh hằng thời gian và kiểm tra cửa sổ dấu thời gian chống replay cho webhook từ Stripe, GitHub, Slack, Twilio.

## 1. When to Use / Khi nào kích hoạt
- Building or auditing webhook receiver endpoints for payment providers, GitHub/GitLab, Slack, or partner APIs.
- Fixing signature-verification bugs caused by JSON body re-serialization or missing timestamp checks.
- Designing a secure webhook signature specification for your own outbound webhook platform.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Always compute the HMAC signature over the exact raw request bytes before JSON parsing or middleware normalization.
- Use constant-time comparison (`crypto.timingSafeEqual` / `hmac.compare_digest`) to prevent timing side-channel attacks.
- Enforce a strict timestamp tolerance window (e.g., <= 5 minutes) and idempotency-key deduplication to block replay attacks.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Webhook Provider Spec** | Signature header format (e.g., `Stripe-Signature`, `X-Hub-Signature-256`, `X-Slack-Signature`). |
| **Web Framework & Middleware** | Express, Fastify, Next.js, Django, or FastAPI raw-body handling setup. |
| **Replay & Idempotency Store** | Redis or DB table for tracking processed event IDs. |
| **Secret Rotation Support** | Whether multiple active signing secrets must be supported during rotation. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
### Step 1: Capture Exact Raw Request Body
  - Configure the webhook route to receive the unparsed `Buffer` / `bytes` payload before any JSON body parser runs.
  - Reject requests exceeding a strict payload size limit (e.g., 1 MB) before buffering.

### Step 2: Verify Timestamp Freshness
  - Parse the timestamp component from the signature header and reject requests older or newer than +/- 300 seconds (5 minutes).
  - Bind the timestamp into the signed message string (e.g., `${timestamp}.${rawBody}`) when the provider spec uses timestamped signatures.

### Step 3: Compute and Compare Signature in Constant Time
  - Compute HMAC-SHA256 (or verify Ed25519/RSA signature) over the exact signed payload using the webhook secret from a secrets manager.
  - Compare digests using `timingSafeEqual` after checking equal buffer lengths; support an array of active secrets for zero-downtime rotation.

### Step 4: Enforce Idempotency and Async Processing
  - Check `event.id` / delivery ID against an idempotency store before processing side effects so replayed or retried deliveries are safely ignored.
  - Acknowledge valid webhooks quickly (HTTP 200/202) and enqueue heavy work asynchronously.

### Step 5: Test Failure Modes and Spoofing Vectors
  - Add unit tests for missing header, tampered body, expired timestamp, wrong secret, and rotated secondary secret.
  - Verify invalid signatures return 401/403 immediately without executing any business logic.

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- Replay Window: `|now_unix - webhook_timestamp| <= 300` seconds.
- Constant-Time Guard: Never use `===` or `==` to compare HMAC hex/base64 strings; use `crypto.timingSafeEqual` or `hmac.compare_digest`.
- Raw Body Rule: Never verify signatures against `JSON.stringify(req.body)`.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Verifying the signature against `JSON.stringify(req.body)`, which fails or breaks whenever whitespace or key order differs.
- [!] Checking `X-Hub-Signature` (SHA-1) instead of `X-Hub-Signature-256` (SHA-256).
- [!] Processing webhook side effects (e.g., granting paid credits) without checking `event.id` idempotency, allowing replay within the 5-minute window.

### Verification Checklist
- [ ] Raw-body webhook verification middleware with constant-time comparison.
- [ ] Timestamp tolerance check (<= 5 min) and multi-secret rotation support.
- [ ] Idempotency-key deduplication guard for processed webhook events.
- [ ] Unit/integration tests covering tampered payload, expired timestamp, and replay.
