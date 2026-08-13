#!/usr/bin/env bash
# Export a compliance evidence bundle from a live Google Cloud organization.
#
#   ./scripts/export-evidence.sh --org 123456789012 --project example-project
#   ./scripts/export-evidence.sh --org 123456789012 --project example-project \
#       --out ./evidence-2026-Q3 --folder folders/987654321
#
# What this produces, and why each piece is in the bundle:
#
#   org-policies.json        what is actually enforced, versus what
#                            controls/controls.yaml claims (CM-2, CM-6)
#   org-policy-drift.csv     the diff between those two. The point of the
#                            whole script.
#   scc-findings.json/.csv   open findings at a moment in time (RA-5, CA-7)
#   scc-findings-summary.csv counts by severity and category, which is what
#                            actually goes in a POA&M review
#   framework-deployments.json  which Compliance Manager frameworks are
#                            deployed (CA-2). Terraform does not create these,
#                            so reading them back is the only verification.
#   asset-inventory.json     complete resource inventory (CM-8)
#   iam-policy.json          organization IAM at export time (AC-2, AC-6)
#   audit-config.json        which Data Access log types are on (AU-2)
#   log-sinks.json           where audit records go (AU-3(2), AU-9)
#   kms-keys.json            key rotation periods and protection levels (SC-12)
#   manifest.json            who ran this, when, with what tool versions
#
# Requires: gcloud (authenticated), jq. Read-only throughout -- every call is a
# list or describe. Nothing here mutates the organization.
#
# Honest limitation: an evidence bundle is a snapshot. It shows the state at
# export time and says nothing about the fortnight before it. Continuous
# assessment is SCC's job; this is what you attach to an assessment package.

set -euo pipefail

ORG_ID=""
PROJECT_ID=""
FOLDER=""
OUT_DIR="./evidence-$(date -u +%Y%m%dT%H%M%SZ)"
DAYS_BACK=90

usage() {
  sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --org) ORG_ID="$2"; shift 2 ;;
    --project) PROJECT_ID="$2"; shift 2 ;;
    --folder) FOLDER="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --days) DAYS_BACK="$2"; shift 2 ;;
    -h|--help) usage 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; usage 1 ;;
  esac
done

[ -n "$ORG_ID" ] || { printf '--org is required\n' >&2; usage 1; }
[ -n "$PROJECT_ID" ] || { printf '--project is required\n' >&2; usage 1; }

command -v gcloud >/dev/null || { printf 'gcloud is required\n' >&2; exit 1; }
command -v jq >/dev/null || { printf 'jq is required\n' >&2; exit 1; }

mkdir -p "$OUT_DIR"

step()  { printf '\n\033[1m==> %s\033[0m\n' "$1"; }
note()  { printf '    \033[2m%s\033[0m\n' "$1"; }
warn()  { printf '    \033[33mPARTIAL: %s\033[0m\n' "$1"; }

# Every collector is allowed to fail without aborting the run. A bundle that is
# 90% complete and says which 10% is missing is far more useful than no bundle,
# and permission gaps are the normal case when a reviewer runs this with
# read-only credentials.
PARTIAL=()
collect() {
  local label="$1" dest="$2"; shift 2
  if "$@" >"$dest" 2>"$dest.err"; then
    note "$label -> $(basename "$dest")"
    rm -f "$dest.err"
  else
    warn "$label failed; see $(basename "$dest").err"
    PARTIAL+=("$label")
    echo '[]' >"$dest"
  fi
}

# ---------------------------------------------------------------------------
step "Organization policy constraints (CM-2, CM-6)"
# ---------------------------------------------------------------------------
collect "effective org policies" "$OUT_DIR/org-policies.json" \
  gcloud org-policies list \
    --organization="$ORG_ID" \
    --format=json

# Custom constraints are listed separately -- they do not appear in the policy
# list until a policy binds them, and an unbound custom constraint is a control
# that exists on paper only.
collect "custom constraints" "$OUT_DIR/custom-constraints.json" \
  gcloud org-policies list-custom-constraints \
    --organization="$ORG_ID" \
    --format=json

# The diff that makes this script worth running. `terraform output -json
# enforced_org_policy_constraints` is the claim; the API is the reality.
step "Org policy drift: claimed versus enforced"
CLAIMED="$OUT_DIR/claimed-constraints.json"
if terraform -chdir=terraform output -json enforced_org_policy_constraints >"$CLAIMED" 2>/dev/null; then
  note "read claimed constraint set from terraform output"
else
  warn "no terraform state available; falling back to controls/controls.yaml is not implemented, drift report will list enforced-only"
  echo '[]' >"$CLAIMED"
fi

{
  echo "constraint,claimed_by_terraform,enforced_in_org"
  jq -r --slurpfile claimed "$CLAIMED" '
    ([ .[] | .name | sub("^.*/policies/"; "") ]) as $enforced
    | ($claimed[0] // []) as $c
    | ($enforced + $c | unique)[]
    | [ ., (if (. as $x | $c | index($x)) then "yes" else "no" end),
           (if (. as $x | $enforced | index($x)) then "yes" else "no" end) ]
    | @csv
  ' "$OUT_DIR/org-policies.json"
} >"$OUT_DIR/org-policy-drift.csv" 2>/dev/null || warn "drift report could not be generated"
note "org-policy-drift.csv written"

# ---------------------------------------------------------------------------
step "Security Command Center findings (RA-5, CA-7)"
# ---------------------------------------------------------------------------
# SCC's own filter language, not jq: filtering server-side keeps the response
# small enough to page through on a large organization.
collect "active findings" "$OUT_DIR/scc-findings.json" \
  gcloud scc findings list "organizations/$ORG_ID" \
    --filter='state="ACTIVE" AND NOT mute="MUTED"' \
    --page-size=1000 \
    --format=json

jq -r '
  ["category","severity","resource_name","first_observed","finding_name"],
  ( .[]
    | [ (.finding.category // ""),
        (.finding.severity // ""),
        (.finding.resourceName // ""),
        (.finding.eventTime // ""),
        (.finding.name // "") ]
  ) | @csv
' "$OUT_DIR/scc-findings.json" >"$OUT_DIR/scc-findings.csv" 2>/dev/null \
  || warn "findings CSV could not be generated"

# The summary is what a POA&M review actually reads. The full findings file is
# the supporting evidence nobody opens unless a number looks wrong.
jq -r '
  ["severity","category","count"],
  ( group_by(.finding.severity, .finding.category)
    | .[]
    | [ (.[0].finding.severity // "UNSPECIFIED"),
        (.[0].finding.category // "UNSPECIFIED"),
        length ]
  ) | @csv
' "$OUT_DIR/scc-findings.json" >"$OUT_DIR/scc-findings-summary.csv" 2>/dev/null \
  || warn "findings summary could not be generated"
note "scc-findings.csv and scc-findings-summary.csv written"

# ---------------------------------------------------------------------------
step "Compliance Manager framework deployments (CA-2)"
# ---------------------------------------------------------------------------
# Terraform does not create these -- there is no stable provider resource, so
# they are applied with gcloud (see docs/CROSSWALK.md). Reading them back is
# therefore the only verification that the CIS frameworks this repo claims are
# actually deployed.
collect "framework deployments" "$OUT_DIR/framework-deployments.json" \
  gcloud scc compliance-manager frameworks deployments list \
    --organization="$ORG_ID" \
    --location=global \
    --format=json

# ---------------------------------------------------------------------------
step "Cloud Asset Inventory (CM-8)"
# ---------------------------------------------------------------------------
SCOPE="organizations/$ORG_ID"
[ -n "$FOLDER" ] && SCOPE="$FOLDER"

collect "resource inventory" "$OUT_DIR/asset-inventory.json" \
  gcloud asset search-all-resources \
    --scope="$SCOPE" \
    --format=json

jq -r '
  ["asset_type","name","location","project","labels"],
  ( .[]
    | [ (.assetType // ""), (.name // ""), (.location // ""),
        (.project // ""), ((.labels // {}) | tostring) ]
  ) | @csv
' "$OUT_DIR/asset-inventory.json" >"$OUT_DIR/asset-inventory.csv" 2>/dev/null \
  || warn "asset inventory CSV could not be generated"

collect "organization IAM policy" "$OUT_DIR/iam-policy.json" \
  gcloud organizations get-iam-policy "$ORG_ID" \
    --format=json

# ---------------------------------------------------------------------------
step "Audit logging configuration (AU-2, AU-3(2), AU-9)"
# ---------------------------------------------------------------------------
# The audit config lives inside the IAM policy, which is why it is extracted
# rather than fetched: there is no `gcloud logging audit-config describe`.
jq '{ auditConfigs: (.auditConfigs // []) }' \
  "$OUT_DIR/iam-policy.json" >"$OUT_DIR/audit-config.json" 2>/dev/null \
  || { warn "audit config extraction failed"; echo '{}' >"$OUT_DIR/audit-config.json"; }

# CIS GCP v3.0 2.1 wants DATA_READ and DATA_WRITE on allServices with no
# exempted members. This flattens it into something a reviewer can scan.
jq -r '
  ["service","log_type","exempted_members"],
  ( (.auditConfigs // [])[]
    | . as $cfg
    | ($cfg.auditLogConfigs // [])[]
    | [ ($cfg.service // ""), (.logType // ""),
        ((.exemptedMembers // []) | join(";")) ]
  ) | @csv
' "$OUT_DIR/audit-config.json" >"$OUT_DIR/audit-config.csv" 2>/dev/null \
  || warn "audit config CSV could not be generated"

collect "organization log sinks" "$OUT_DIR/log-sinks.json" \
  gcloud logging sinks list \
    --organization="$ORG_ID" \
    --format=json

collect "log buckets" "$OUT_DIR/log-buckets.json" \
  gcloud logging buckets list \
    --organization="$ORG_ID" \
    --location=global \
    --format=json

# ---------------------------------------------------------------------------
step "Key management posture (SC-12, SC-13)"
# ---------------------------------------------------------------------------
# Rotation period and protection level are the two fields an assessor checks,
# and both are per-key, so the rings have to be walked.
KEYS_JSON="$OUT_DIR/kms-keys.json"
ACC=$(mktemp)
echo '[]' >"$ACC"

# Cloud KMS has no organization-wide key list, and `--location=-` is not
# accepted for keyrings, so the rings have to be walked per location. The list
# below covers the locations this baseline can place keys in; widen it if you
# have changed var.region or the allowed_locations baseline entry.
for LOCATION in global us us-central1 us-east4; do
  while read -r RING; do
    [ -n "$RING" ] || continue
    gcloud kms keys list --project="$PROJECT_ID" --keyring="$RING" \
      --location="$LOCATION" --format=json 2>/dev/null >"$ACC.page" || continue
    jq -s '(.[0] // []) + (.[1] // [])' "$ACC" "$ACC.page" >"$ACC.new" \
      && mv "$ACC.new" "$ACC"
  done < <(gcloud kms keyrings list --project="$PROJECT_ID" --location="$LOCATION" \
             --format='value(name)' 2>/dev/null || true)
done

mv "$ACC" "$KEYS_JSON"
rm -f "$ACC.page" "$ACC.new"

jq -r '
  ["key","purpose","rotation_period","protection_level","next_rotation"],
  ( .[]
    | [ (.name // ""), (.purpose // ""), (.rotationPeriod // "NONE"),
        (.versionTemplate.protectionLevel // ""), (.nextRotationTime // "") ]
  ) | @csv
' "$KEYS_JSON" >"$OUT_DIR/kms-keys.csv" 2>/dev/null || warn "KMS CSV could not be generated"
note "kms-keys.csv written"

# ---------------------------------------------------------------------------
step "Manifest"
# ---------------------------------------------------------------------------
# Provenance. An evidence bundle with no record of who produced it, when, and
# with which tool versions is not evidence -- it is a folder of JSON.
jq -n \
  --arg generated_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg org_id "$ORG_ID" \
  --arg project_id "$PROJECT_ID" \
  --arg scope "$SCOPE" \
  --arg days_back "$DAYS_BACK" \
  --arg operator "$(gcloud config get-value account 2>/dev/null || echo unknown)" \
  --arg gcloud_version "$(gcloud version --format='value(\"Google Cloud SDK\")' 2>/dev/null || echo unknown)" \
  --argjson partial "$(printf '%s\n' "${PARTIAL[@]:-}" | jq -R . | jq -s 'map(select(. != ""))')" \
  '{
     generated_at: $generated_at,
     organization_id: $org_id,
     ops_project_id: $project_id,
     inventory_scope: $scope,
     findings_window_days: ($days_back | tonumber),
     operator: $operator,
     gcloud_version: $gcloud_version,
     partial_collectors: $partial,
     caveats: [
       "This bundle is a point-in-time snapshot. It says nothing about the period before export.",
       "Compliance Manager framework deployments are created outside Terraform; framework-deployments.json is the only verification that they exist.",
       "FedRAMP and NIST 800-53 Rev 5 mappings in this repository are authored, not vendor-certified. See docs/CROSSWALK.md.",
       "Absence of a finding is not evidence of compliance -- it may mean the detector is not enabled or SCC is not on a paid tier."
     ]
   }' >"$OUT_DIR/manifest.json"

printf '\n'
if [ "${#PARTIAL[@]}" -gt 0 ]; then
  printf '\033[33mevidence bundle written to %s with %d partial collector(s)\033[0m\n' "$OUT_DIR" "${#PARTIAL[@]}"
  printf '\033[33mpartial: %s\033[0m\n' "${PARTIAL[*]}"
else
  printf '\033[32mevidence bundle written to %s\033[0m\n' "$OUT_DIR"
fi
printf 'files: %s\n' "$(find "$OUT_DIR" -type f | wc -l | tr -d ' ')"
