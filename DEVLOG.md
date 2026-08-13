# Development Log - gcp-compliance-baseline-terraform

Working notes: decisions, dead ends, and the reasoning behind the shape of this repo.

## 2026-08-13 - Initial build

**Why a `controls.yaml` instead of prose in the README.**
Compliance repos usually claim framework coverage in a README table that nothing
verifies. The table drifts from the code within a release or two and there is no
signal when it does. Here the matrix is generated from `controls/controls.yaml`,
each control names the Terraform address implementing it, and CI fails the build
if that address stops existing. The claim and the code cannot separate silently.

**Why plan-only verification.**
Org-scoped resources cannot be applied without owning an organization. Rather
than pretend otherwise, CI runs `terraform init -backend=false` + `validate` and
static analysis only. The README states plainly which controls are plan-verified
versus apply-verified. Overclaiming here is the fastest way to lose credibility
with anyone who has actually sat through an assessment.

**Why FedRAMP baseline is a variable, not a fork.**
Moderate and High differ mostly in parameter values (retention windows, MFA
scope, encryption strength, availability requirements) rather than in which
controls exist. `var.fedramp_baseline` drives those parameters so the two
baselines share one code path and stay in sync.

**Scope honesty.**
This repo implements *technical* controls. FedRAMP and NIST 800-53 include large
administrative and procedural families - awareness and training, personnel
security, physical protection, most of planning and program management - that no
amount of Terraform will satisfy. The generated coverage percentages count
technical controls only and `CONTROLS.md` says so at the top.

## 2026-08-13 - GCP-specific notes

**GCP is the cloud where the three frameworks do not line up.**
On AWS you enable the FedRAMP-relevant Security Hub standards. On Azure you
assign the FedRAMP Moderate built-in initiative. On GCP there is nothing to
enable: Security Command Center's Compliance Manager ships CIS GCP Foundations,
CIS Critical Security Controls, CIS GKE, PCI DSS, ISO 27001 and HIPAA, and no
FedRAMP framework at all. Its NIST 800-53 coverage is partial and not Rev 5
aligned. That asymmetry is the single most important thing to be honest about
in this repo, and it is why `docs/CROSSWALK.md` exists as a first-class
document rather than a paragraph in the README.

**Assured Workloads is the honest answer to "where is FedRAMP on GCP".**
It is the only place where FEDRAMP_MODERATE and FEDRAMP_HIGH are Google's own
constructs that change platform behaviour - service catalogue restriction, data
residency, and US-person support personnel. PS-3 and PS-7 are personnel
controls that no Terraform in any cloud can implement; Assured Workloads is the
only reason they can be claimed here at all, and only for the Google side.
Everything else in the repo is a technical control mapped by hand.

**Why the CIS column in CONTROLS.md is deliberately the smallest.**
36 of 86 controls map to a numbered CIS GCP v3.0 control. CIS says nothing
about egress firewall rules, VPC Service Controls, CMEK enforcement, asset
inventory, or Assured Workloads. Rounding those up into the CIS column would
have inflated the most credible number in the matrix using the least credible
reasoning. They are mapped to NIST and FedRAMP instead, with a `notes` field on
every one saying the mapping is inferred.

**Two resources I would not swear to, and what I did about it.**
`google_scc_v2_organization_scc_big_query_export` and the Security Posture
resources (`google_securityposture_posture`, `_posture_deployment`) are recent
provider additions, and the Security Posture nested constraint schema has
already changed shape once. Rather than quietly hope, both carry a
VERIFY-BEFORE-USE comment in the Terraform, a flag in `controls.yaml`, and a
documented `gcloud` fallback. Inventing a plausible-looking resource name is
the fastest way to turn a compliance repo into fiction, and it is also the
easiest thing in the world to do accidentally when the provider docs are a tab
away and the deadline is not.

**The Compliance Manager framework deployment gap.**
There is no stable provider resource for it in google v6. The options were:
invent one, pretend the control does not exist, or document the `gcloud`
command and make the gap detectable. The third is what `scripts/export-evidence.sh`
does - it reads deployed frameworks back from the API, so drift between what
this repo claims and what the organization has is visible even though Terraform
did not create it.

**Dry-run VPC Service Controls is a security decision, not caution.**
A perimeter enforced before its ingress and egress rules have been modelled
against real traffic will break CI, break support tooling, and be switched off
within a week. What remains is a control that exists in Terraform and not in
reality, which is strictly worse than not having claimed it. So Moderate
observes and High enforces, and the README says to run Moderate first purely to
collect violation logs.

**The bill is a control, not an afterthought.**
`DATA_READ` on `allServices` is the highest-value control in the repo and the
one most often quietly reverted, because in a busy organization it can dominate
the Cloud Logging spend. Pretending otherwise produces a repo that gets applied
once and rolled back. The cost table in the README names it as the largest line
item and states the two honest mitigations - sink-side exclusions, or narrowing
`service` from `allServices` - both of which are decisions an assessor will ask
you to defend.

**Two Checkov skips, both with written reasons.**
CKV_GCP_43 fires because `rotation_period` is a variable Checkov cannot
resolve; the ceiling is enforced instead by a `validation` block and by
`policies/encryption.rego` against the resolved plan, which additionally
enforces the tighter 30-day High requirement Checkov has no concept of.
CKV_GCP_63 fires because the access-log bucket logs to itself; a third bucket
only moves the question, since it would then need its own access logs.

## 2026-08-13 - First real `terraform validate`

Root module and both examples validated clean against the real google provider
on the first attempt - no schema errors, no deprecation warnings.

That is a better result than the Azure repo got and it is worth being honest
about why, because it is not because this code is better. The google provider's
resource surface for org policies, log sinks and KMS is small and stable, while
azurerm carries years of renamed arguments and superseded block types. The
genuinely uncertain parts of this repo were never going to be caught by
`validate` anyway: the SCC v2 resources and the Compliance Manager framework
deployments are flagged `VERIFY BEFORE USE` precisely because schema validity
says nothing about whether the API accepts them at apply time.

Validate passing is a floor, not a ceiling. See "What is and is not verified"
in the README for what this does and does not establish.
