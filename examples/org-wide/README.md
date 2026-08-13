# Example: organization-wide, FedRAMP High

The full posture. An organization, a folder hierarchy, aggregated audit evidence
under a locked retention policy, HSM-backed keys, an **enforced** VPC Service
Controls perimeter, and an Assured Workloads boundary running the
`FEDRAMP_HIGH` compliance regime.

## What `fedramp_baseline = "high"` actually changes here

| Parameter | Moderate | High (this example) |
|---|---|---|
| Assured Workloads regime | `FEDRAMP_MODERATE` | `FEDRAMP_HIGH` |
| Evidence retention | 365 days, locked | 2555 days, locked |
| KMS rotation | 90 days | 30 days |
| KMS protection level | `SOFTWARE` | `HSM` |
| Allowed locations | `in:us-locations` | `us-central1`, `us-east4` only |
| VPC Service Controls | dry-run | **enforced** |
| Sink log exclusions | permitted | disallowed |

## Prerequisites this Terraform cannot create for you

1. **An organization** and a Cloud Identity customer ID.
2. **SCC Premium or Enterprise tier**, activated in the console against a
   billing account. There is no Terraform resource and no API for tier
   activation — it is a purchase.
3. **Compliance Manager framework deployments** for CIS GCP Foundations v3.0,
   CIS Critical Security Controls v8 and CIS GKE 1.7. Applied with `gcloud`;
   the exact commands are in [`docs/CROSSWALK.md`](../../docs/CROSSWALK.md).
4. **Org Policy Administrator** and **Assured Workloads Admin** at the
   organization, plus billing account admin.

## Run

```bash
terraform init
terraform plan   # read every line of this before applying
terraform apply
```

## Order of operations that will save you a bad afternoon

Apply this in stages rather than all at once.

1. `enable_org_policies` only. Watch for broken deploys for a week — the
   external-IP and OS Login constraints break more existing workloads than
   anything else here.
2. Add `enable_audit_logging` and `enable_cmek`. Leave `retention_locked`
   alone only once you are certain of the retention window; **the lock is
   irreversible** and Google support cannot undo it.
3. Add `enable_scc` and `enable_log_alerts`. Tune the mute config before the
   alert volume trains everyone to ignore it.
4. Add `enable_vpc_service_controls` — it starts in dry-run at Moderate, and
   this example is High, so it enforces immediately. Consider running
   `fedramp_baseline = "moderate"` first purely to get the dry-run perimeter,
   read the violation logs for a fortnight, then switch.
5. `enable_assured_workloads` last. The workload folder cannot change billing
   account afterwards and is awkward to delete.

## Teardown

It will not fully destroy, by design. KMS key rings, crypto keys and the
Assured Workloads workload carry `prevent_destroy`, and the evidence bucket has
a locked retention policy that outlives Terraform. That is what AU-9 and CP-9
look like when they are implemented rather than described.
