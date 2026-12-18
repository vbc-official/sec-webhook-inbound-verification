import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
  "id": "173",
  "slug": "sec-webhook-inbound-verification",
  "title": "Verifying Inbound Webhook Signatures and Replay Windows",
  "description": "Implements cryptographic HMAC/asymmetric signature verification, raw-body parsing, constant-time comparison, and timestamp replay-window protection for inbound webhooks (Stripe, GitHub, Slack, Twilio).",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Webhook Provider Spec",
      "detail": "Signature header format (e.g., `Stripe-Signature`, `X-Hub-Signature-256`, `X-Slack-Signature`)."
    },
    {
      "field": "Web Framework & Middleware",
      "detail": "Express, Fastify, Next.js, Django, or FastAPI raw-body handling setup."
    },
    {
      "field": "Replay & Idempotency Store",
      "detail": "Redis or DB table for tracking processed event IDs."
    },
    {
      "field": "Secret Rotation Support",
      "detail": "Whether multiple active signing secrets must be supported during rotation."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Capture Exact Raw Request Body",
      "actions": [
        "Configure the webhook route to receive the unparsed `Buffer` / `bytes` payload before any JSON body parser runs.",
        "Reject requests exceeding a strict payload size limit (e.g., 1 MB) before buffering."
      ]
    },
    {
      "stepTitle": "Verify Timestamp Freshness",
      "actions": [
        "Parse the timestamp component from the signature header and reject requests older or newer than +/- 300 seconds (5 minutes).",
        "Bind the timestamp into the signed message string (e.g., `${timestamp}.${rawBody}`) when the provider spec uses timestamped signatures."
      ]
    },
    {
      "stepTitle": "Compute and Compare Signature in Constant Time",
      "actions": [
        "Compute HMAC-SHA256 (or verify Ed25519/RSA signature) over the exact signed payload using the webhook secret from a secrets manager.",
        "Compare digests using `timingSafeEqual` after checking equal buffer lengths; support an array of active secrets for zero-downtime rotation."
      ]
    },
    {
      "stepTitle": "Enforce Idempotency and Async Processing",
      "actions": [
        "Check `event.id` / delivery ID against an idempotency store before processing side effects so replayed or retried deliveries are safely ignored.",
        "Acknowledge valid webhooks quickly (HTTP 200/202) and enqueue heavy work asynchronously."
      ]
    },
    {
      "stepTitle": "Test Failure Modes and Spoofing Vectors",
      "actions": [
        "Add unit tests for missing header, tampered body, expired timestamp, wrong secret, and rotated secondary secret.",
        "Verify invalid signatures return 401/403 immediately without executing any business logic."
      ]
    }
  ],
  "rules": [
    "Replay Window: `|now_unix - webhook_timestamp| <= 300` seconds.",
    "Constant-Time Guard: Never use `===` or `==` to compare HMAC hex/base64 strings; use `crypto.timingSafeEqual` or `hmac.compare_digest`.",
    "Raw Body Rule: Never verify signatures against `JSON.stringify(req.body)`."
  ],
  "pitfalls": [
    "Verifying the signature against `JSON.stringify(req.body)`, which fails or breaks whenever whitespace or key order differs.",
    "Checking `X-Hub-Signature` (SHA-1) instead of `X-Hub-Signature-256` (SHA-256).",
    "Processing webhook side effects (e.g., granting paid credits) without checking `event.id` idempotency, allowing replay within the 5-minute window."
  ],
  "checklist": [
    "Raw-body webhook verification middleware with constant-time comparison.",
    "Timestamp tolerance check (<= 5 min) and multi-secret rotation support.",
    "Idempotency-key deduplication guard for processed webhook events.",
    "Unit/integration tests covering tampered payload, expired timestamp, and replay."
  ]
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
