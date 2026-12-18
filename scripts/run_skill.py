#!/usr/bin/env python3
"""Python runner and input validator for sec-webhook-inbound-verification."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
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
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
