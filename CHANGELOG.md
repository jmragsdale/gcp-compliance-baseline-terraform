# Changelog - gcp-compliance-baseline-terraform

All notable changes to this project are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-08-13

### Added

- Initial control baseline: preventive guardrails, detective/CSPM configuration,
  centralized audit logging, encryption, and network posture modules.
- `controls/controls.yaml` as the single machine-readable source of truth, with
  `controls/render.py` generating `CONTROLS.md` and verifying every claimed
  control resolves to a real Terraform address.
- CI: `terraform fmt`/`validate`, tflint, Checkov, Trivy, Conftest, gitleaks and
  control-matrix integrity checks.
- `examples/org-wide/` and `examples/single-account/` deployment shapes.
- FedRAMP baseline selectable between Moderate and High via variable.

### Added (GCP-specific)

- `terraform/modules/org-policy/` - prod / nonprod / sandbox folder hierarchy,
  17 `google_org_policy_policy` constraints and 2
  `google_org_policy_custom_constraint` definitions, plus a folder-scoped
  override that widens the CMEK requirement in production.
- `terraform/modules/scc/` - Security Command Center notification config into
  Pub/Sub, continuous BigQuery findings export, three Security Health Analytics
  custom modules, one Event Threat Detection custom module, an SCC mute config
  recording accepted risk, and Cloud Asset Inventory organization feeds.
- `terraform/modules/logging/` - aggregated organization sinks into a WORM
  evidence bucket and a BigQuery dataset, `google_organization_iam_audit_config`
  enabling ADMIN_READ / DATA_READ / DATA_WRITE on `allServices` with no
  exemptions, and all nine CIS GCP v3.0 section 2 log metrics with alert
  policies.
- `terraform/modules/encryption/` - one Cloud KMS key ring and key per data
  domain, rotation period and protection level driven by the FedRAMP baseline,
  key administration separated from key use.
- `terraform/modules/network/` - VPC with no auto subnets, default-deny ingress
  *and* egress with logging, IAP-brokered administrative access, Cloud NAT,
  Cloud DNS query logging, and a VPC Service Controls perimeter that is dry-run
  at Moderate and enforced at High.
- `terraform/modules/assured-workloads/` - the FedRAMP compliance regime, which
  is the only first-party FedRAMP construct on GCP.
- `docs/CROSSWALK.md` - authored CIS GCP v3.0 to NIST 800-53 Rev 5 to FedRAMP
  Rev 5 crosswalk, with each family mapping graded by inference level.
- `scripts/export-evidence.sh` - read-only `gcloud` evidence bundle including a
  claimed-versus-enforced org policy drift report.
- 4 Rego policy suites with 43 unit tests.

### Known gaps

- `google_scc_v2_organization_scc_big_query_export` and the Security Posture
  resources are flagged for verification against your provider version.
- Compliance Manager framework deployments have no stable Terraform resource
  and are applied with `gcloud`; the evidence exporter reads them back.
- SCC Premium / Enterprise tier activation is a billing action with no API.
