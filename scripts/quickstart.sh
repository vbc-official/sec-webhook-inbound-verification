#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="173"
SKILL_SLUG="sec-webhook-inbound-verification"
REPO_URL="https://github.com/vbc-official/sec-webhook-inbound-verification.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Webhook Provider Spec" "Signature header format (e.g., `Stripe-Signature`, `X-Hub-Signature-256`, `X-Slack-Signature`)."
  printf '  - %s: %s\n' "Web Framework & Middleware" "Express, Fastify, Next.js, Django, or FastAPI raw-body handling setup."
  printf '  - %s: %s\n' "Replay & Idempotency Store" "Redis or DB table for tracking processed event IDs."
  printf '  - %s: %s\n' "Secret Rotation Support" "Whether multiple active signing secrets must be supported during rotation."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Raw-body webhook verification middleware with constant-time comparison."
  printf '%s\n' "2. [ ] Timestamp tolerance check (<= 5 min) and multi-secret rotation support."
  printf '%s\n' "3. [ ] Idempotency-key deduplication guard for processed webhook events."
  printf '%s\n' "4. [ ] Unit/integration tests covering tampered payload, expired timestamp, and replay."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
