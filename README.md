<a id="gcp-compliance-baseline-terraform"></a>

<a href="examples/single-project/README.md">
<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/readme/header-mobile.png">
  <img src="docs/assets/readme/header.png" width="1440" alt="GCP Compliance Baseline. A GCP governance reference with Terraform implementations, framework mappings, deployment examples and documented validation limits.">
</picture>
</a>

<p>
  <a href="examples/single-project/README.md"><strong>Start here ↗</strong></a> &nbsp; / &nbsp;
  <a href="terraform/main.tf">Source</a> &nbsp; / &nbsp;
  <a href="#project-guide">Project guide</a> &nbsp; / &nbsp;
  <a href="https://github.com/jmragsdale">Profile</a>
</p>

A GCP governance reference with Terraform implementations, framework mappings, deployment examples and documented validation limits.

## Explore the project

Open a card for source, examples or supporting documentation.

<p>
<a href="CONTROLS.md">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/controls-dark.png">
  <img src="docs/assets/readme/controls-light.png" width="360" alt="Inspect the control matrix. Trace framework mappings to the implementing resources.">
</picture>
</a>
<a href="examples/single-project/README.md">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/examples-dark.png">
  <img src="docs/assets/readme/examples-light.png" width="360" alt="Explore deployment examples. Review limited-scope setup before organization-wide configuration.">
</picture>
</a>
<a href="terraform/main.tf">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/source-dark.png">
  <img src="docs/assets/readme/source-light.png" width="360" alt="Read the Terraform source. Inspect infrastructure declarations and their configuration inputs.">
</picture>
</a>
<a href="#validation-scope">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/limits-dark.png">
  <img src="docs/assets/readme/limits-light.png" width="360" alt="Read what is verified. Review recorded checks and the unverified deployment limits.">
</picture>
</a>
</p>

## Project guide

Terraform that brings a Google Cloud organization into alignment with FedRAMP Rev 5, NIST SP 800-53 Rev 5 and CIS GCP Foundations v3.0 — with a control matrix CI refuses to let you lie in.

<details>
<summary>Architecture diagram</summary>

![Architecture](gcp-compliance-baseline.svg)

</details>

## 🎯 Overview

Most cloud compliance repos claim framework coverage in a README table that
nothing verifies. The table drifts from the code within a release or two, and
there is no signal when it does.

This repo inverts that. `controls/controls.yaml` is the source of truth: every
control names the Terraform address that implements it, `controls/render.py`
generates `CONTROLS.md` from it, and CI fails the build if any claimed address
stops existing. **86 controls, all of them resolvable to real code.**

GCP also gets a second, harder problem that AWS and Azure do not have. Security
Command Center natively assesses CIS. It has **no FedRAMP framework at all**,
and its NIST 800-53 coverage is partial and not Rev 5 aligned. So the FedRAMP
story here is assembled deliberately: Assured Workloads for what only Google
can provide, native CIS frameworks for continuous assessment, and an **authored
crosswalk** ([`docs/CROSSWALK.md`](docs/CROSSWALK.md)) arguing from CIS to the
NIST families FedRAMP baselines are built from. That crosswalk is labelled as
authored on every page, because it is.

<details>
<summary>Architecture flow (text)</summary>

```
                     ORGANIZATION  organizations/123456789012
                            │
        ┌───────────────────┼────────────────────┐
        │                   │                    │
   ORG POLICY            SCC / CM              CLOUD KMS
   preventive            detective            foundational
   17 constraints        CIS v3.0 native      ring per domain
   2 custom              SHA custom modules   90d/SOFTWARE  → moderate
   folder overrides      ETD custom module    30d/HSM       → high
        │                   │                    │
        └───────────────────┼────────────────────┘
                            │
             ┌──────────────┴───────────────┐
             │                              │
      folders: prod                  aggregated org sink
               nonprod                       │
               sandbox            ┌──────────┴──────────┐
             │                    │                     │
      VPC baseline          GCS evidence bucket   BigQuery dataset
      deny-all both ways    locked retention      partitioned
      IAP-only admin        CMEK + UBLA + PAP     audit logs only
      VPC-SC perimeter      1y mod / 7y high      queryable (AU-6)
      dry-run → enforced
             │
             └──────────► ASSURED WORKLOADS
                          FEDRAMP_MODERATE | FEDRAMP_HIGH
                          the only first-party FedRAMP construct on GCP
```

</details>

## ✨ Features

- 🛡️ **17 organization policy constraints + 2 custom constraints** — domain-restricted sharing, service account key creation *and* upload disabled, OS Login, Shielded VM, no external IPs, no serial port, no default network, no public Cloud SQL, uniform bucket-level access, public access prevention, CMEK enforcement, data residency, restricted Cloud Run ingress.
- 🎚️ **`fedramp_baseline` actually changes behaviour** — not a label. It selects the Assured Workloads compliance regime, log retention (1y vs 7y), KMS rotation (90d vs 30d), key protection level (SOFTWARE vs HSM), allowed resource locations, and whether the VPC-SC perimeter observes or enforces. One `local.baseline` lookup map, no forked code paths.
- 🏢 **Two deployment scopes that both plan cleanly** — `organization` for the real thing, `single_project` for anyone evaluating this without owning an org. Every org-scoped resource is `count`-gated with a project-level fallback where one exists.
- 📜 **Aggregated org audit sink into WORM storage** — locked retention policy, CMEK, uniform bucket-level access, public access prevention, `force_destroy = false`, plus a BigQuery copy for the queries an assessor actually asks.
- 🚨 **All nine CIS v3.0 section 2 log metrics with alert policies** — org policy changes, ownership grants, audit config changes, custom roles, firewall rules, routes, networks, storage IAM, Cloud SQL config.
- 🔍 **Three Security Health Analytics custom modules + an ETD module** — closing gaps no built-in detector and no org policy constraint covers.
- 🔐 **Cloud KMS key ring per data domain** — with key admins deliberately holding no encrypt/decrypt grant, because an admin who can also decrypt is not a separation of duties.
- 🌐 **Default-deny in *both* directions** — GCP's implied egress rule is allow-all, and exfiltration is an egress problem. Administrative access is IAP-brokered only.
- 🧪 **4 Rego policy suites, 43 passing unit tests** — including tests that prove the policy can tell a default-deny rule sourced from `0.0.0.0/0` from an allow-all rule sourced from the same range.
- 📤 **A real evidence exporter** — `scripts/export-evidence.sh` reads SCC findings, deployed org policies, Compliance Manager framework deployments, asset inventory and KMS rotation state back out of the live org and diffs them against what this repo claims.

## 🚀 Quick Start

```bash
git clone https://github.com/YOUR_USER/gcp-compliance-baseline-terraform
cd gcp-compliance-baseline-terraform

# Verify the repo before trusting it
./scripts/validate.sh          # fmt, validate, tflint, checkov, trivy, conftest, matrix integrity
python3 controls/render.py --check   # every claimed control resolves to real code

# Evaluate without an organization
cd examples/single-project
terraform init && terraform plan

# The real thing
cd ../org-wide
terraform init && terraform plan
```

Nothing metered is created by default. Every `enable_*` variable except
`enable_org_policies` (free, preventive, highest value) defaults to `false`, so
a bare `terraform plan` at the repo root produces almost nothing. The examples
turn on the subsets that make each posture coherent.

Apply in stages, not all at once — [`examples/org-wide/README.md`](examples/org-wide/README.md)
has the ordering that avoids a bad afternoon.

## 🔐 Controls

Full matrix: **[CONTROLS.md](CONTROLS.md)** — generated, never hand-edited.

| Framework | Version | Controls implemented | Distinct framework IDs mapped |
|---|---|---:|---:|
| FedRAMP Rev 5 (Moderate / High) | Rev 5 | 86 / 86 | 40 |
| NIST SP 800-53 Rev 5 | Rev 5 | 86 / 86 | 73 |
| CIS GCP Foundations Benchmark | v3.0 | 36 / 86 | 31 |

By enforcement type: **46 preventive**, **28 detective**, **12 foundational**.

Control ID prefixes: `ORG-` hierarchy and org policy · `IAM-` identity and
privilege · `LOG-` audit records · `DET-` detection and alerting · `ENC-` key
management · `NET-` network boundary · `AW-` Assured Workloads · `DAT-`
inventory and evidence.

**The CIS number is lower than the others on purpose.** 36 of 86 controls map
to a numbered CIS GCP v3.0 control because CIS does not cover egress firewall
rules, VPC Service Controls, CMEK enforcement, asset inventory, or anything
Assured Workloads does. Those 50 controls are mapped to NIST and FedRAMP by
hand, and every one of them says so in its `notes` field.

<a id="validation-scope"></a>

## ⚠️ What is and is not verified

Read this before quoting any number above.

**Not verified — say so out loud:**

- **Nothing here has ever been applied against a real Google Cloud
  organization.** Not once. There is no state file behind this repo, no
  screenshot of a working org, no `terraform apply` output. It is plan-verified
  and static-analysis-verified. That is the honest ceiling for infrastructure
  code that requires owning an organization to exercise.
- **`terraform init` and `validate` are run in CI only** — against a
  `-backend=false` init with no credentials. Provider schema errors would be
  caught; API behaviour, IAM propagation, quota limits and ordering
  dependencies would not.
- **Two resources need name verification against your provider version.**
  `google_scc_v2_organization_scc_big_query_export` (DET-003) and the Security
  Posture resources (DET-020). Both are flagged in-line in the Terraform and in
  `controls.yaml`. Where I was not confident a resource existed, I said so and
  documented the `gcloud` fallback rather than inventing a resource name.
- **Custom org policy constraint CEL expressions are written from
  documentation, not validated against the live API.** Field paths are
  API-version specific and Google has renamed them before (`requireSsl` →
  `sslMode`). Validate with a deliberately non-compliant `CREATE` before
  relying on ORG-007 or ORG-008.

**Things Terraform structurally cannot do here:**

- **SCC Premium or Enterprise tier activation is a billing action.** There is
  no API and no Terraform resource. Half the detective controls in this repo do
  nothing until someone buys the tier in the console. Any repo claiming to
  "enable SCC" via Terraform is claiming something that does not exist.
- **Compliance Manager framework deployments have no stable provider
  resource.** The three CIS frameworks (GCP Foundations v3.0, CSC v8, GKE 1.7)
  are deployed with `gcloud` — commands in [`docs/CROSSWALK.md`](docs/CROSSWALK.md).
  The Security Posture API is used as the closest Terraform-native equivalent
  for the org-policy-backed portion. The evidence exporter reads the real
  deployments back so the gap is *detectable*, which is the best available
  answer.

**About the frameworks themselves:**

- **FedRAMP is a process, not a Terraform module.** It is an authorization
  granted to a system by an agency, on the strength of a documented boundary, a
  3PAO assessment, a POA&M, continuous monitoring, and a large amount of
  paperwork about people. This repo implements *technical* controls that
  support that process. It does not produce an ATO and cannot.
- **The FedRAMP and NIST mappings are authored by one practitioner and reviewed
  by nobody with authority.** The one exception is AW-001: `FEDRAMP_MODERATE`
  and `FEDRAMP_HIGH` are Google's own constructs and Google's own claim.
  Everything else is mine. `docs/CROSSWALK.md` grades each family mapping by
  how much of it is inference, and names the two weakest rows so you can attack
  those first.
- **Entire control families are untouched** — AT, PE, PS, MA, MP, PL, PM, SR,
  and most of CP and IR. They are procedural or inherited. `CONTROLS.md` says
  this at the top and `docs/CROSSWALK.md` lists them explicitly.

## 💰 Cost

Everything metered is off by default. Rough monthly figures, US regions, at the
time of writing — verify against current pricing before budgeting.

| Feature | Gate | Cost driver | Rough scale |
|---|---|---|---|
| Org policy constraints | `enable_org_policies` | — | **free** |
| Data Access audit logs | `enable_audit_logging` | log ingestion, ~$0.50/GiB | **the largest line item, by a distance.** `DATA_READ` on `allServices` in a busy org can run to thousands/month |
| Evidence bucket | `enable_audit_logging` | storage + retention | tens of dollars, growing linearly; lifecycle rules age to NEARLINE at 90d and ARCHIVE at 365d |
| BigQuery log export | `enable_bigquery_log_export` | storage + streaming inserts | scales with audit volume; filtered to audit logs only for this reason |
| Cloud KMS | `enable_cmek` | ~$0.06/key/month + $0.03/active version (SOFTWARE) | **HSM is roughly 10× that** — the real reason protection level is baseline-driven |
| SCC Premium / Enterprise | `enable_scc` | per-tier subscription | **negotiated with Google, not a line item you can look up.** Terraform cannot enable it |
| SCC BigQuery export | `enable_scc_bigquery_export` | BigQuery storage | small unless finding volume is large |
| Asset inventory feed | `enable_asset_feed` | feed + Pub/Sub | modest; scales with change rate |
| VPC flow logs | `enable_network_baseline` | log ingestion | sampled at 0.5 to keep this survivable |
| Cloud NAT | `enable_cloud_nat` | gateway hours + data processed | ~$45/month/gateway plus egress |
| VPC Service Controls | `enable_vpc_service_controls` | free | but violations block traffic, which has a different kind of cost |
| Assured Workloads | `enable_assured_workloads` | per-project premium | non-trivial, and the folder is awkward to delete once created |

The two decisions that dominate the bill are `DATA_READ` scope and SCC tier.
Both are also the two decisions an assessor will ask you to justify. Make them
deliberately.

## 💼 Talking Points

Things worth being able to say out loud about this repo:

- **"The control matrix is a build artifact, not documentation."** `render.py`
  parses every `.tf` file, extracts declared addresses, and fails CI if a
  control names one that does not exist. A control cannot be claimed without
  code behind it, and the code cannot be deleted without the claim breaking.
- **"GCP is the cloud where the frameworks do not line up, and I said so."**
  SCC assesses CIS natively and has no FedRAMP framework. Rather than paper
  over that, the repo ships a crosswalk that grades its own mappings by
  inference level and names its two weakest arguments.
- **"`fedramp_baseline` is a lookup map, not a label."** Seven parameters change
  between Moderate and High across five modules, from one map. Adding a third
  baseline is a map entry, not a hunt through conditionals.
- **"The perimeter defaults to dry-run and that is a security decision."** A
  VPC-SC perimeter enforced before its rules have been modelled against real
  traffic breaks CI and support tooling and gets disabled within a week —
  leaving a control that exists in Terraform and not in reality.
- **"Every Checkov skip has a written reason."** Two of them. One because a
  variable cannot be statically resolved (and is enforced by a validation block
  and a Rego rule instead), one because self-logging an access-log bucket is the
  deliberate terminal case. An unexplained skip is how a compliance repo quietly
  stops being one.
- **"The Rego tests prove the policy can tell deny-all from allow-all."** Both
  rules are sourced from `0.0.0.0/0`. A policy that cannot distinguish them is
  worse than no policy, and there is a named test for exactly that case.
- **"Where I was not sure a provider resource existed, I wrote down the gcloud
  command instead of inventing one."** Two resources are flagged for
  verification and the Compliance Manager gap is documented rather than faked.

## 🏷️ Topics

`terraform` `google-cloud-platform` `gcp` `fedramp` `nist-800-53`
`cis-benchmark` `compliance-as-code` `security-command-center`
`organization-policy` `assured-workloads` `vpc-service-controls` `cmek`
`cloud-kms` `audit-logging` `opa` `rego` `conftest` `checkov`
`infrastructure-as-code` `cloud-security` `policy-as-code` `guardrails`

---

If this saved you a week of reading Google documentation, ⭐ the repo. If it
saved you an argument with an assessor, open an issue and tell me which mapping
you had to defend — that feedback is worth more than the star.

<details>
<summary>README visual assets</summary>

[Artwork sources and regeneration notes](docs/assets/readme/README.md).

</details>
