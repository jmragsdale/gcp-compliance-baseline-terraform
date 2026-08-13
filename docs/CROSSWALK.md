# Crosswalk: CIS GCP v3.0 → NIST SP 800-53 Rev 5 → FedRAMP Rev 5

**This crosswalk is authored, not vendor-certified.** It was written by a
practitioner reading three documents side by side. No Google product team, no
3PAO, and no authorizing official has reviewed it. Treat it as a defensible
starting point for a control implementation summary and as an argument you will
have to defend, not as evidence.

---

## Why this document has to exist on GCP and not on AWS or Azure

The three major clouds do not present compliance symmetrically, and GCP is the
outlier.

| | AWS | Azure | **GCP** |
|---|---|---|---|
| CIS benchmark, natively assessed | Security Hub standard | Microsoft Defender for Cloud initiative | **SCC Compliance Manager framework** |
| NIST 800-53 Rev 5, natively assessed | Security Hub standard (Rev 5) | Built-in policy initiative (Rev 5) | **partial, not Rev 5 aligned** |
| FedRAMP Moderate/High, natively assessed | Security Hub standard | Built-in policy initiatives | **does not exist** |
| First-party FedRAMP construct | GovCloud partition | Azure Government | **Assured Workloads compliance regime** |

On AWS you enable the FedRAMP-relevant Security Hub standards and argue about
the gaps. On Azure you assign the FedRAMP Moderate initiative and argue about
the gaps. On GCP there is no artefact to enable — Security Command Center's
Compliance Manager ships CIS GCP Foundations, CIS Critical Security Controls,
CIS GKE, PCI DSS, ISO 27001, HIPAA and others, and **no FedRAMP framework at
all**.

So the honest structure of a GCP FedRAMP story is:

1. **Assured Workloads** provides the things only Google can provide —
   service-catalogue restriction, data residency, US-person support personnel.
   These map to SA-9, PS-3 and PS-7, and no amount of Terraform substitutes for
   them.
2. **CIS GCP v3.0**, deployed natively, provides continuous technical
   assessment.
3. **This document** argues from (2) to the NIST 800-53 Rev 5 families that
   FedRAMP Rev 5 baselines are built from.
4. Everything (2) does not cover is implemented directly by the Terraform in
   this repo and mapped by hand in `controls/controls.yaml`.

Step 3 is the weak link and it is labelled as such throughout.

---

## Deploying the native CIS frameworks

Terraform cannot do this. As of `hashicorp/google` v6.x there is no stable
resource for a Compliance Manager framework deployment. The closest
Terraform-native surface is the Security Posture API
(`google_securityposture_posture` / `_posture_deployment`), which this repo uses
in `terraform/modules/scc/frameworks.tf` for the org-policy-backed portion of
the baseline.

The three CIS framework deployments are applied out of band:

```bash
ORG_ID="123456789012"
TARGET="folders/FOLDER_ID"   # or organizations/$ORG_ID

for FRAMEWORK in cis-gcp-foundation-3-0 cis-controls-8-0 cis-gke-1-7; do
  gcloud scc compliance-manager frameworks deployments create \
    --organization="$ORG_ID" \
    --location=global \
    --framework="organizations/$ORG_ID/locations/global/frameworks/$FRAMEWORK" \
    --target-resource="$TARGET"
done
```

Read them back — this is what `scripts/export-evidence.sh` does, so drift
between what this repo claims and what the organization actually has is
detectable even though Terraform did not create it:

```bash
gcloud scc compliance-manager frameworks deployments list \
  --organization="$ORG_ID" --location=global --format=json
```

> If the `compliance-manager` command group is not present in your `gcloud`
> version, the equivalent REST surface is under
> `securitycenter.googleapis.com/v1/organizations/{org}/locations/global/frameworkDeployments`.
> Command surfaces for this API have moved more than once; verify against
> `gcloud scc --help` before scripting it into a pipeline.

---

## Family-by-family crosswalk

Each row states the GCP mechanism, the CIS GCP v3.0 controls that assess it
natively, the NIST 800-53 Rev 5 controls it supports, and — the important
column — **how much of the mapping is inference**.

### AC — Access Control

| GCP mechanism | CIS GCP v3.0 | NIST 800-53 Rev 5 | Inference level |
|---|---|---|---|
| `iam.allowedPolicyMemberDomains` | 1.1 | AC-2, AC-3, AC-6 | **Low.** CIS and NIST are describing the same thing: who may hold a grant. |
| `iam.automaticIamGrantsForDefaultServiceAccounts` | 1.3 | AC-6, AC-6(1) | **Low.** |
| `storage.uniformBucketLevelAccess` | 5.2 | AC-3, AC-6 | **Low.** |
| `storage.publicAccessPrevention` | 5.1 | AC-3, AC-22 | **Low.** AC-22 is "publicly accessible content"; the fit is exact. |
| `compute.requireOsLogin` | 4.4 | AC-2, AC-6, IA-2, **AU-2** | **Medium.** The AC and IA mappings are direct. The AU-2 mapping is the one that matters and is inferred: metadata SSH keys generate no audit record, so host access on those instances is not an auditable event at all. |
| VPC-SC access level (device + IP conditions) | none | AC-2(11), AC-17, AC-19 | **High.** CIS has no equivalent. AC-2(11) "conditions for role membership" is the closest Rev 5 language for a context-aware access condition, but it was written with a different mechanism in mind. |
| Org-level `roles/iam.securityReviewer` etc. | none | AC-6, AC-6(1) | **Medium.** |

**Known weakness:** AC-2's account lifecycle requirements (creation, review,
disabling on separation) are Cloud Identity / Workspace concerns, not GCP
resource concerns. Nothing in this repo touches them, and no CIS GCP control
does either. That is a genuine gap, not a mapping problem.

### AU — Audit and Accountability

| GCP mechanism | CIS GCP v3.0 | NIST 800-53 Rev 5 | Inference level |
|---|---|---|---|
| `google_organization_iam_audit_config` DATA_READ/WRITE | 2.1 | AU-2, AU-12, AC-3 | **Low.** The single strongest mapping in the document. |
| Aggregated org sink → locked bucket | 2.2, 2.3 | AU-3(2), AU-9, AU-9(2), AU-11 | **Low.** |
| Section 2 log metrics + alert policies | 2.4 – 2.11 | AU-6(1), CM-3, and the control specific to each event | **Low.** CIS is unusually explicit here: it names the exact filters. |
| Cloud DNS query logging | 2.12 | AU-2, SI-4, SI-4(4) | **Medium.** CIS treats it as logging; the operational value is detection. |
| VPC flow logs | 3.8 | AU-2, AU-12, SI-4(4) | **Low.** |
| Cloud KMS DATA_READ logging | none | AU-2, AU-12 | **Medium.** |

**Known weakness:** AU-6 (audit review and analysis) is a *process* control.
The BigQuery dataset and the alert policies make review possible; they do not
make it happen. AU-6 is satisfied by a person with a rota, and this repo cannot
supply one.

### CM — Configuration Management

| GCP mechanism | CIS GCP v3.0 | NIST 800-53 Rev 5 | Inference level |
|---|---|---|---|
| Org policy constraint set as a whole | many | CM-2, CM-6 | **Low.** An enforced constraint set is a baseline configuration in the CM-2 sense. |
| Security Posture revision + deployment record | none | CM-2, CM-3, CA-2 | **Medium.** The revision ID is what makes CM-3's change-record requirement satisfiable. |
| `compute.skipDefaultNetworkCreation` | 3.1 | CM-6, CM-7, SC-7 | **Low.** |
| `google_project_service` minimal API set | none | CM-7, CM-7(1) | **Medium.** CM-7(1) expects periodic review of enabled functions; enabling a minimal set is necessary but not sufficient. |
| Cloud Asset Inventory feeds | none | CM-8, CM-8(1) | **Low.** Asset inventory is exactly what CM-8 describes. |
| Org policy change alert | none | CM-3, CM-6 | **Low.** |

### SC — System and Communications Protection

| GCP mechanism | CIS GCP v3.0 | NIST 800-53 Rev 5 | Inference level |
|---|---|---|---|
| Default-deny ingress firewall | 3.6, 3.7 | SC-7, SC-7(5) | **Low.** |
| Default-deny egress firewall | none | AC-4, SC-7(5) | **Medium.** CIS does not cover egress. The mapping is sound but you are arguing it yourself. |
| `compute.vmExternalIpAccess` | 4.9 | SC-7, SC-7(3) | **Low.** |
| VPC Service Controls perimeter | none | SC-7(11), AC-4, AC-4(21) | **High.** No CIS control and no clean Rev 5 analogue. SC-7(11) "restrict incoming communications" is the closest, but VPC-SC restricts *API access by identity and origin*, which is a category Rev 5 does not really have. This is the most-stretched mapping in the document and the one most worth pushing back on. |
| Cloud KMS rotation period | 1.10 | SC-12, SC-12(1) | **Low.** |
| HSM protection level | none | SC-13 | **Medium.** SC-13 requires FIPS-validated cryptography; Cloud HSM is FIPS 140-2 Level 3. The inference is that "Level 3 HSM" is what the High baseline intends, which is convention rather than text. |
| `gcp.restrictNonCmekServices` | none | SC-28, SC-28(1) | **Medium.** CIS is satisfied by Google-managed encryption. The SC-28(1) argument rests on reading "organizational key management" as "the organization can revoke the key". |
| Cloud SQL `sslMode` custom constraint | 6.4 | SC-8, SC-8(1) | **Low.** |

### SI / RA — System Integrity and Risk Assessment

| GCP mechanism | CIS GCP v3.0 | NIST 800-53 Rev 5 | Inference level |
|---|---|---|---|
| Security Health Analytics (built-in + custom) | the assessment engine for most of CIS | RA-5, CA-7, SI-4 | **Low.** |
| Event Threat Detection custom module | none | SI-3, SI-4, SI-4(4) | **Medium.** |
| `compute.requireShieldedVm` | 4.8 | SI-7, SI-7(1) | **Low.** Measured boot and vTPM are the only GCP mechanism producing SI-7 evidence on a running instance. |
| SCC notification config → Pub/Sub | none | SI-4(5), IR-4(1) | **Low.** |
| SCC mute config with written justification | none | CA-5, RA-7 | **Medium.** A mute config is a POA&M entry only if someone reviews it. |

### SA / PS — Services Acquisition and Personnel

This is where Assured Workloads carries the entire weight, and where **the
mapping stops being inferred**.

| GCP mechanism | CIS GCP v3.0 | NIST 800-53 Rev 5 | Inference level |
|---|---|---|---|
| Assured Workloads FEDRAMP_MODERATE / FEDRAMP_HIGH | none | SA-9, SA-9(5), PS-3, PS-7, CM-7 | **None — this is Google's own assertion.** The regime restricts the service catalogue to FedRAMP-authorized services, pins data location to US regions, and constrains which Google personnel may access the workload (US persons, US soil, background-checked). |
| `gcp.resourceLocations` | none | SA-9(5), AC-4 | **Low.** |
| Pub/Sub `message_storage_policy` | none | SA-9(5) | **Low.** |

PS-3 and PS-7 are personnel security controls. No Terraform in any cloud
implements them. Assured Workloads is the only reason they can be claimed at
all here, and only for the Google-side personnel — your own staff are still
your problem.

---

## Control families this repo does not touch

Stated so nobody has to discover it during an assessment.

| Family | Why not |
|---|---|
| AT — Awareness and Training | Entirely procedural. |
| PE — Physical and Environmental Protection | Inherited from Google's data centre authorization; nothing to configure. |
| PS — Personnel Security | Procedural, except the Google-side portion inherited via Assured Workloads. |
| CP — Contingency Planning | Partially touched (CP-9 via key destruction holds and bucket retention). Backup, restore testing and continuity planning are out of scope. |
| MA — Maintenance | Procedural. |
| MP — Media Protection | Largely inherited; the cloud-relevant portion overlaps SC-28. |
| PL / PM — Planning, Program Management | Procedural. |
| IR — Incident Response | Only IR-4 and IR-6 are touched, and only the notification plumbing. The response plan is a document, not a resource. |
| SR — Supply Chain Risk Management | Not addressed. Binary Authorization and Artifact Analysis would be the GCP mechanisms; neither is in this repo. |

---

## How to use this crosswalk in a real assessment

1. **Do not paste it into an SSP.** Use it to build your own, with your own
   system boundary and your own inheritance model.
2. **Attack the High-inference rows first.** VPC Service Controls → SC-7(11)
   and the access-level → AC-2(11) mappings are where an assessor will start,
   and rightly.
3. **Separate what Google asserts from what you assert.** Only the Assured
   Workloads row is Google's claim. Everything else is yours.
4. **Run `scripts/export-evidence.sh` before every control assessment** so the
   framework deployments, org policies and findings in the bundle describe the
   organization as it is, not as this repo says it should be.
