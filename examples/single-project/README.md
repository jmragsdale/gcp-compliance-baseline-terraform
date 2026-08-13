# Example: single project, FedRAMP Moderate

For evaluating this repo when you do not have a Google Cloud organization —
which is most people reading it.

`deployment_scope = "single_project"` gates off every organization-scoped
resource so the configuration plans and applies with project-level permissions
alone.

## What you get, and what you lose

| | Single project | Organization |
|---|---|---|
| Org policy constraints | bound to one project | inherited by every current and future project |
| Custom constraints | not available | available |
| Folder hierarchy | none | prod / nonprod / sandbox |
| Audit sink | `google_logging_project_sink` | `google_logging_organization_sink`, `include_children = true` |
| IAM audit config | project-level | `allServices` at the org |
| SCC sources, custom detectors, notification config | none | full |
| VPC Service Controls | none | dry-run or enforced |
| Assured Workloads | none | the FedRAMP boundary itself |

The honest summary: this posture **demonstrates** the controls. Only the
organization posture **enforces** them, because inheritance is the entire
mechanism by which a guardrail applies to a project nobody has created yet.

## Cost

Deliberately kept small: one KMS key ring instead of three, no BigQuery
exports, no Cloud NAT, no asset feed, no SCC. The remaining line items are

- Cloud Storage for the evidence bucket (pennies at demo volume)
- one Cloud KMS key, `SOFTWARE` protection level — about $0.06/month plus
  $0.03 per active key version
- Cloud Logging ingestion, which is where the bill actually lives if you leave
  `DATA_READ` on `allServices` enabled in a busy project

## Run

```bash
terraform init
terraform plan
terraform apply
```

## Then read the diff

The most useful thing to do with this example is run it, then run
`examples/org-wide` with `terraform plan` against the same code and compare.
The delta is exactly the set of controls that only exist when you own an
organization — which is the honest answer to "can I do FedRAMP in one GCP
project".
