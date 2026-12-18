# Verifying Inbound Webhook Signatures and Replay Windows (Xác thực chữ ký Webhook đầu vào và chống phát lại)

> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-webhook-inbound-verification` | **License:** MIT

- **EN:** Implements cryptographic HMAC/asymmetric signature verification, raw-body parsing, constant-time comparison, and timestamp replay-window protection for inbound webhooks (Stripe, GitHub, Slack, Twilio).
- **VI:** **Xác thực chữ ký Webhook đầu vào và chống phát lại** - Triển khai xác minh chữ ký HMAC/bất đối xứng, đọc raw body, so sánh hằng thời gian và kiểm tra cửa sổ dấu thời gian chống replay cho webhook từ Stripe, GitHub, Slack, Twilio.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Verifying Inbound Webhook Signatures and Replay Windows** (**Xác thực chữ ký Webhook đầu vào và chống phát lại**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Building or auditing webhook receiver endpoints for payment providers, GitHub/GitLab, Slack, or partner APIs.
- Fixing signature-verification bugs caused by JSON body re-serialization or missing timestamp checks.
- Designing a secure webhook signature specification for your own outbound webhook platform.

**Sample Prompts (EN / VI):**
- *"Use `sec-webhook-inbound-verification` to execute Verifying Inbound Webhook Signatures and Replay Windows for my current project."*
- *"Áp dụng skill `sec-webhook-inbound-verification` (Xác thực chữ ký Webhook đầu vào và chống phát lại) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Verifying Inbound Webhook Signatures and Replay Windows."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Always compute the HMAC signature over the exact raw request bytes before JSON parsing or middleware normalization.
- Use constant-time comparison (`crypto.timingSafeEqual` / `hmac.compare_digest`) to prevent timing side-channel attacks.
- Enforce a strict timestamp tolerance window (e.g., <= 5 minutes) and idempotency-key deduplication to block replay attacks.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Webhook Provider Spec** | Signature header format (e.g., `Stripe-Signature`, `X-Hub-Signature-256`, `X-Slack-Signature`). |
| **Web Framework & Middleware** | Express, Fastify, Next.js, Django, or FastAPI raw-body handling setup. |
| **Replay & Idempotency Store** | Redis or DB table for tracking processed event IDs. |
| **Secret Rotation Support** | Whether multiple active signing secrets must be supported during rotation. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Webhook Provider Spec": "<Signature header format (e.g., `Stripe-Signature>",
  "Web Framework & Middleware": "<Express, Fastify, Next.js, Django, or FastAPI ra>",
  "Replay & Idempotency Store": "<Redis or DB table for tracking processed event I>",
  "Secret Rotation Support": "<Whether multiple active signing secrets must be >"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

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

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Replay Window: `|now_unix - webhook_timestamp| <= 300` seconds.
- Constant-Time Guard: Never use `===` or `==` to compare HMAC hex/base64 strings; use `crypto.timingSafeEqual` or `hmac.compare_digest`.
- Raw Body Rule: Never verify signatures against `JSON.stringify(req.body)`.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Verifying the signature against `JSON.stringify(req.body)`, which fails or breaks whenever whitespace or key order differs.
- [!] Checking `X-Hub-Signature` (SHA-1) instead of `X-Hub-Signature-256` (SHA-256).
- [!] Processing webhook side effects (e.g., granting paid credits) without checking `event.id` idempotency, allowing replay within the 5-minute window.

### Verification Checklist
- [ ] Raw-body webhook verification middleware with constant-time comparison.
- [ ] Timestamp tolerance check (<= 5 min) and multi-secret rotation support.
- [ ] Idempotency-key deduplication guard for processed webhook events.
- [ ] Unit/integration tests covering tampered payload, expired timestamp, and replay.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/sec-webhook-inbound-verification.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\sec-webhook-inbound-verification` (Windows) or `~/.gemini/config/plugins/sec-webhook-inbound-verification` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/sec-webhook-inbound-verification/` into `.agents/skills/sec-webhook-inbound-verification` or `.claude/skills/sec-webhook-inbound-verification`.

### Repository Layout / Cấu trúc tệp
```text
sec-webhook-inbound-verification/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/sec-webhook-inbound-verification/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
