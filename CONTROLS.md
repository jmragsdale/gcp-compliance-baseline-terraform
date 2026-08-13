<!-- GENERATED FILE - do not edit by hand.
     Source: controls/controls.yaml   Regenerate: python3 controls/render.py -->

# Control Matrix - Google Cloud Platform

86 implemented controls, each backed by a Terraform address that CI verifies exists.

## Framework coverage

| Framework | Version | Controls implemented | Distinct framework IDs mapped |
|---|---|---:|---:|
| FedRAMP Rev 5 (Moderate / High) | Rev 5 | 86 / 86 | 40 |
| NIST SP 800-53 Rev 5 | Rev 5 | 86 / 86 | 73 |
| CIS Google Cloud Platform Foundation Benchmark | v3.0 | 36 / 86 | 31 |

> **Read this honestly:** these numbers count *technical* controls implemented in Terraform. They are not an assessment, an ATO, or a claim of full baseline coverage. Administrative and procedural control families (AT, PS, PE, and much of PL/PM) cannot be implemented in infrastructure code at all.

## Enforcement split

| Type | Count | Meaning |
|---|---:|---|
| preventive | 46 | blocks the non-compliant configuration from being created |
| detective | 28 | detects and reports the non-compliant configuration |
| foundational | 12 | provides the substrate other controls depend on (logging, keys, scope) |

## Matrix

| ID | Control | Type | Module | FedRAMP | NIST | CIS GCP | Demo-safe | Billable |
|---|---|---|---|---|---|---|---|---|
| `AW-001` | Assured Workloads workload with the FedRAMP compliance regime | foundational | `assured-workloads` | SA-9, PS-3, PS-7, CM-7 | SA-9, SA-9(5), PS-3, PS-7, CM-7 | - | no | yes |
| `AW-002` | Assured Workloads violation notifications enabled | detective | `assured-workloads` | CA-7, SI-4 | CA-7, SI-4, CM-6 | - | no | yes |
| `AW-003` | Workload nested inside the governed folder hierarchy | foundational | `root` | CM-2, AC-4 | CM-2, AC-4, SC-7 | - | no | yes |
| `DAT-001` | Organization asset inventory feed for resource lifecycle | detective | `scc` | CM-8 | CM-8, CM-8(1), CM-3, AU-2 | - | no | yes |
| `DAT-002` | Organization asset inventory feed for IAM policy changes | detective | `scc` | AC-2, AU-2 | AC-2, AC-2(4), AU-2, CM-8 | - | no | yes |
| `DAT-003` | Asset feed transport encrypted and residency-pinned | preventive | `scc` | SC-28, SA-9 | SC-28(1), SA-9(5) | - | yes | yes |
| `DAT-004` | Evidence bundle exported for assessment | detective | `root` | CA-2, CA-7, AU-6 | CA-2, CA-7, AU-6, PM-31 | - | yes | no |
| `DET-001` | SCC findings streamed to Pub/Sub in near real time | detective | `scc` | SI-4, IR-4, CA-7 | SI-4, SI-4(5), IR-4, IR-4(1), CA-7 | - | no | yes |
| `DET-002` | Durable findings subscription with retry and no auto-expiry | detective | `scc` | IR-4, SI-4 | IR-4, SI-4, AU-4 | - | yes | yes |
| `DET-003` | Continuous export of SCC findings to BigQuery | detective | `scc` | AU-11, CA-7 | AU-11, CA-7, CA-7(3), RA-5 | - | no | yes |
| `DET-004` | First-party SCC source for pipeline and assessor findings | detective | `scc` | CA-7, RA-5 | CA-7, RA-5, SI-4 | - | no | yes |
| `DET-005` | Risk acceptance recorded as an SCC mute configuration | detective | `scc` | CA-5, RA-5 | CA-5, RA-5, RA-7 | - | no | yes |
| `DET-006` | Custom detector - CMEK keys without a rotation period | detective | `scc` | SC-12 | SC-12, SC-12(1), CA-7 | 1.10 | no | yes |
| `DET-007` | Custom detector - instances granted full API access scope | detective | `scc` | AC-6 | AC-6, AC-6(1), CM-7 | 4.1, 4.2 | no | yes |
| `DET-008` | Custom detector - audit buckets without a retention policy | detective | `scc` | AU-9, AU-11 | AU-9, AU-9(2), AU-11 | - | no | yes |
| `DET-009` | Event Threat Detection module for blocklisted egress | detective | `scc` | SI-4, SI-3 | SI-4, SI-4(4), SI-3, RA-5 | - | no | yes |
| `DET-010` | Alert on organization policy changes | detective | `logging` | CM-3, CM-6 | CM-3, CM-6, AU-6(1) | - | yes | yes |
| `DET-011` | Alert on project ownership assignments | detective | `logging` | AC-2, AC-6 | AC-2, AC-2(4), AC-6(9), AU-6(1) | 2.4 | yes | yes |
| `DET-012` | Alert on audit configuration changes | detective | `logging` | AU-9 | AU-9, AU-9(4), AU-6(1) | 2.5 | yes | yes |
| `DET-013` | Alert on custom IAM role changes | detective | `logging` | AC-6, CM-3 | AC-6, AC-6(1), CM-3, AU-6(1) | 2.6 | yes | yes |
| `DET-014` | Alert on VPC firewall rule changes | detective | `logging` | SC-7, CM-3 | SC-7, SC-7(5), CM-3, AU-6(1) | 2.7 | yes | yes |
| `DET-015` | Alert on VPC route changes | detective | `logging` | AC-4, CM-3 | AC-4, CM-3, AU-6(1) | 2.8 | yes | yes |
| `DET-016` | Alert on VPC network and peering changes | detective | `logging` | SC-7, CM-3 | SC-7, CM-3, AU-6(1) | 2.9 | yes | yes |
| `DET-017` | Alert on Cloud Storage IAM permission changes | detective | `logging` | AC-3, AC-22 | AC-3, AC-22, AU-6(1) | 2.10 | yes | yes |
| `DET-018` | Alert on Cloud SQL instance configuration changes | detective | `logging` | CM-3, SC-7 | CM-3, SC-7, AU-6(1) | 2.11 | yes | yes |
| `DET-019` | Alert delivery to a monitored security channel | detective | `logging` | IR-6, SI-4 | IR-6, SI-4, SI-4(5), AU-6(1) | - | yes | yes |
| `DET-020` | Versioned security posture deployed at the organization | foundational | `scc` | CM-2, CA-2 | CM-2, CM-3, CA-2, CA-7 | - | no | yes |
| `ENC-001` | Separate key ring and key per data domain | foundational | `encryption` | SC-12, SC-28 | SC-12, SC-28, SC-28(1), AC-5 | - | yes | yes |
| `ENC-002` | Key rotation period driven by the FedRAMP baseline | preventive | `encryption` | SC-12 | SC-12, SC-12(1) | 1.10 | yes | yes |
| `ENC-003` | HSM-backed key protection at the High baseline | preventive | `encryption` | SC-13 | SC-13, SC-12(2) | - | yes | yes |
| `ENC-004` | Key destruction hold and destroy protection | preventive | `encryption` | CP-9, SC-12 | CP-9, SC-12, SC-12(3) | - | yes | yes |
| `ENC-005` | Encrypt and decrypt limited to Google service agents | preventive | `encryption` | AC-6, SC-12 | AC-6, AC-6(1), SC-12 | 1.9 | yes | yes |
| `ENC-006` | CMEK on the Security Command Center findings dataset | preventive | `scc` | SC-28 | SC-28, SC-28(1) | - | no | yes |
| `ENC-007` | Findings transport encrypted and residency-pinned | preventive | `scc` | SC-28, SA-9 | SC-28, SC-28(1), SA-9, SA-9(5) | - | yes | yes |
| `IAM-001` | Domain-restricted sharing | preventive | `org-policy` | AC-2, AC-3 | AC-2, AC-3, AC-6 | 1.1 | yes | no |
| `IAM-002` | Service account key creation disabled | preventive | `org-policy` | IA-5 | IA-5, IA-5(1), AC-2 | 1.4 | yes | no |
| `IAM-003` | Service account key upload disabled | preventive | `org-policy` | IA-5 | IA-5, IA-5(1) | 1.4 | yes | no |
| `IAM-004` | Automatic IAM grants to default service accounts disabled | preventive | `org-policy` | AC-6 | AC-6, AC-6(1), CM-7 | 1.3 | yes | no |
| `IAM-005` | Organization-wide read-only access for the security function | foundational | `root` | AC-6, CA-7 | AC-6, AC-6(1), CA-7, AU-6 | - | no | no |
| `IAM-006` | Key administration separated from key use | preventive | `encryption` | AC-5, AC-6 | AC-5, AC-6, AC-6(1), SC-12 | 1.9 | yes | yes |
| `IAM-007` | Log sink writer identities scoped to a single destination | preventive | `logging` | AC-6, AU-9 | AC-6, AC-6(1), AU-9 | - | yes | yes |
| `IAM-008` | SCC service agent limited to publishing findings | preventive | `scc` | AC-6 | AC-6, AC-6(1) | - | no | yes |
| `IAM-009` | Security contacts registered for Google incident notifications | foundational | `root` | IR-6, SI-5 | IR-6, IR-6(1), SI-5 | - | no | no |
| `IAM-010` | Minimal API surface enabled | preventive | `root` | CM-7 | CM-7, CM-7(1) | - | yes | no |
| `LOG-001` | Aggregated organization log sink to immutable storage | foundational | `logging` | AU-2, AU-3, AU-9, AU-11 | AU-2, AU-3, AU-3(2), AU-9, AU-11 | 2.2 | no | yes |
| `LOG-002` | Aggregated organization log sink to BigQuery for analysis | detective | `logging` | AU-6, AU-7 | AU-6, AU-6(1), AU-7 | - | no | yes |
| `LOG-003` | Project-scoped audit sink fallback for single-project deployments | foundational | `logging` | AU-2, AU-3 | AU-2, AU-3 | - | yes | yes |
| `LOG-004` | Locked retention policy on the audit evidence bucket | preventive | `logging` | AU-9, AU-11 | AU-9, AU-9(2), AU-11, CP-9 | 2.3 | yes | yes |
| `LOG-005` | Customer-managed encryption on audit evidence | preventive | `logging` | SC-28 | SC-28, SC-28(1) | - | yes | yes |
| `LOG-006` | Evidence bucket hardened against public and ACL-based exposure | preventive | `logging` | AC-3, AC-22, AU-9 | AC-3, AC-22, AU-9 | 5.1, 5.2 | yes | yes |
| `LOG-007` | Access logging on the audit evidence store | detective | `logging` | AU-9 | AU-9, AU-9(4), AU-2 | - | yes | yes |
| `LOG-008` | Data access audit logs enabled organization-wide | foundational | `logging` | AU-2, AU-12 | AU-2, AU-12, AC-3 | 2.1 | no | yes |
| `LOG-009` | Project-level data access audit configuration fallback | foundational | `logging` | AU-2, AU-12 | AU-2, AU-12 | 2.1 | yes | yes |
| `LOG-010` | Cloud Logging default bucket retention extended | preventive | `logging` | AU-11 | AU-11, AU-4 | - | no | yes |
| `LOG-011` | Cloud KMS key usage logged | detective | `encryption` | AU-2, AU-12 | AU-2, AU-12, SC-12 | - | yes | yes |
| `LOG-012` | Log exclusions disallowed at the High baseline | preventive | `logging` | AU-2 | AU-2, AU-12 | - | no | yes |
| `LOG-013` | Evidence dataset retention and destroy protection | preventive | `logging` | AU-11 | AU-11, CP-9 | - | no | yes |
| `NET-001` | VPC without automatically created subnets | foundational | `network` | SC-7, SA-9 | SC-7, SA-9(5), CM-7 | 3.1 | yes | no |
| `NET-002` | Private Google Access on the baseline subnet | preventive | `network` | SC-7, AC-4 | SC-7, SC-7(4), AC-4 | - | yes | no |
| `NET-003` | VPC flow logs with full metadata | detective | `network` | AU-2, AU-12, SI-4 | AU-2, AU-12, SI-4, SI-4(4) | 3.8 | yes | yes |
| `NET-004` | Explicit default-deny ingress with logging | preventive | `network` | SC-7 | SC-7, SC-7(5), AU-12 | 3.6, 3.7 | yes | yes |
| `NET-005` | Explicit default-deny egress with logging | preventive | `network` | AC-4, SC-7 | AC-4, SC-7, SC-7(5), AU-12 | - | yes | yes |
| `NET-006` | Administrative access brokered through Identity-Aware Proxy | preventive | `network` | AC-17, AU-2 | AC-17, AC-17(3), AU-2, IA-2 | 3.6, 3.7 | yes | yes |
| `NET-007` | Load balancer health check ranges permitted explicitly | preventive | `network` | SC-7 | SC-7, SC-7(5) | - | yes | yes |
| `NET-008` | Egress permitted only to the restricted Google API VIP | preventive | `network` | AC-4, SC-7 | AC-4, SC-7, SC-7(11) | - | yes | yes |
| `NET-009` | Cloud NAT for egress without external IP addresses | preventive | `network` | SC-7 | SC-7, AC-4, AU-12 | - | yes | yes |
| `NET-010` | DNS query logging enabled | detective | `network` | AU-2, SI-4 | AU-2, SI-4, SI-4(4) | 2.12 | yes | yes |
| `NET-011` | VPC Service Controls perimeter, dry-run at Moderate and enforced at High | preventive | `network` | SC-7, AC-4 | SC-7, SC-7(11), AC-4, AC-4(21) | - | no | yes |
| `NET-012` | Context-aware access level on the perimeter | preventive | `network` | AC-17, IA-2 | AC-2(11), AC-17, IA-2, AC-19 | - | no | yes |
| `ORG-001` | Environment folder hierarchy (prod / nonprod / sandbox) | foundational | `org-policy` | AC-4, CM-2, SC-7 | AC-4, CM-2, SC-7 | - | no | no |
| `ORG-002` | Default VPC creation suppressed in new projects | preventive | `org-policy` | CM-6, CM-7, SC-7 | CM-6, CM-7, SC-7 | 3.1 | yes | no |
| `ORG-003` | Data residency pinned by allowed resource locations | preventive | `org-policy` | AC-4, SA-9 | AC-4, SA-9, SA-9(5) | - | yes | no |
| `ORG-004` | CMEK required for regulated services | preventive | `org-policy` | SC-12, SC-28 | SC-12, SC-28, SC-28(1) | - | yes | no |
| `ORG-005` | Production folder widens the CMEK requirement | preventive | `org-policy` | CM-2, SC-28 | CM-2, SC-28(1) | - | no | no |
| `ORG-006` | Essential Contacts restricted to organizational domains | preventive | `org-policy` | IR-6, SI-5 | IR-6, SI-5 | - | yes | no |
| `ORG-007` | Custom constraint - GKE clusters must use private nodes | preventive | `org-policy` | SC-7 | SC-7, SC-7(3) | - | no | no |
| `ORG-008` | Custom constraint - Cloud SQL must reject unencrypted connections | preventive | `org-policy` | SC-8 | SC-8, SC-8(1) | 6.4 | no | no |
| `ORG-009` | Interactive serial port access disabled | preventive | `org-policy` | AC-17, AU-2 | AC-17, AC-17(3), AU-2 | 4.3 | yes | no |
| `ORG-010` | Shielded VM required for all instances | preventive | `org-policy` | SI-7 | SI-7, SI-7(1), SC-28 | 4.8 | yes | no |
| `ORG-011` | External IP addresses denied on VM instances | preventive | `org-policy` | SC-7 | SC-7, SC-7(3), AC-4 | 4.9 | yes | no |
| `ORG-012` | Nested virtualization disabled | preventive | `org-policy` | SC-7, CM-7 | SC-7, CM-7 | - | yes | no |
| `ORG-013` | Cloud Run ingress restricted to internal and load-balanced traffic | preventive | `org-policy` | SC-7, AC-4 | SC-7, SC-7(3), AC-4 | - | yes | no |
| `ORG-014` | Cloud SQL instances denied public IP addresses | preventive | `org-policy` | SC-7 | SC-7, SC-7(3) | 6.6 | yes | no |
| `ORG-015` | OS Login required for SSH access | preventive | `org-policy` | AC-2, AC-6, AU-2 | AC-2, AC-6, AU-2, IA-2 | 4.4 | yes | no |
| `ORG-016` | Uniform bucket-level access enforced | preventive | `org-policy` | AC-3 | AC-3, AC-6 | 5.2 | yes | no |
| `ORG-017` | Public access prevention enforced on Cloud Storage | preventive | `org-policy` | AC-3, AC-22 | AC-3, AC-22 | 5.1 | yes | no |

## Implementation index

Terraform addresses backing each control. CI fails if any of these stop existing.

| ID | Terraform addresses |
|---|---|
| `AW-001` | `assured-workloads:google_assured_workloads_workload.boundary` |
| `AW-002` | `assured-workloads:google_assured_workloads_workload.boundary` |
| `AW-003` | `root:module.assured_workloads`, `root:module.org_policy` |
| `DAT-001` | `scc:google_cloud_asset_organization_feed.resources` |
| `DAT-002` | `scc:google_cloud_asset_organization_feed.iam_policies` |
| `DAT-003` | `scc:google_pubsub_topic.asset_feed` |
| `DAT-004` | `root:module.scc`, `root:module.logging` |
| `DET-001` | `scc:google_scc_notification_config.org_findings`, `scc:google_pubsub_topic.findings` |
| `DET-002` | `scc:google_pubsub_subscription.findings` |
| `DET-003` | `scc:google_scc_v2_organization_scc_big_query_export.findings`, `scc:google_bigquery_dataset.findings` |
| `DET-004` | `scc:google_scc_source.compliance_baseline` |
| `DET-005` | `scc:google_scc_mute_config.accepted_risk` |
| `DET-006` | `scc:google_scc_management_organization_security_health_analytics_custom_module.kms_key_without_rotation` |
| `DET-007` | `scc:google_scc_management_organization_security_health_analytics_custom_module.instance_full_api_scope` |
| `DET-008` | `scc:google_scc_management_organization_security_health_analytics_custom_module.bucket_without_retention` |
| `DET-009` | `scc:google_scc_management_organization_event_threat_detection_custom_module.blocklisted_egress` |
| `DET-010` | `logging:google_logging_metric.org_policy_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-011` | `logging:google_logging_metric.project_ownership_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-012` | `logging:google_logging_metric.audit_config_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-013` | `logging:google_logging_metric.custom_role_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-014` | `logging:google_logging_metric.firewall_rule_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-015` | `logging:google_logging_metric.route_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-016` | `logging:google_logging_metric.network_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-017` | `logging:google_logging_metric.storage_iam_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-018` | `logging:google_logging_metric.sql_instance_changes`, `logging:google_monitoring_alert_policy.cis_section_2` |
| `DET-019` | `logging:google_monitoring_notification_channel.compliance` |
| `DET-020` | `scc:google_securityposture_posture.baseline`, `scc:google_securityposture_posture_deployment.baseline` |
| `ENC-001` | `encryption:google_kms_key_ring.domain`, `encryption:google_kms_crypto_key.domain` |
| `ENC-002` | `encryption:google_kms_crypto_key.domain` |
| `ENC-003` | `encryption:google_kms_crypto_key.domain` |
| `ENC-004` | `encryption:google_kms_crypto_key.domain`, `encryption:google_kms_key_ring.domain` |
| `ENC-005` | `encryption:google_kms_crypto_key_iam_member.encrypters` |
| `ENC-006` | `scc:google_bigquery_dataset.findings` |
| `ENC-007` | `scc:google_pubsub_topic.findings` |
| `IAM-001` | `org-policy:google_org_policy_policy.domain_restricted_sharing` |
| `IAM-002` | `org-policy:google_org_policy_policy.disable_sa_key_creation` |
| `IAM-003` | `org-policy:google_org_policy_policy.disable_sa_key_upload` |
| `IAM-004` | `org-policy:google_org_policy_policy.disable_default_sa_grants` |
| `IAM-005` | `root:google_organization_iam_member.security_readonly` |
| `IAM-006` | `encryption:google_kms_key_ring_iam_member.admins`, `encryption:google_kms_crypto_key_iam_member.encrypters` |
| `IAM-007` | `logging:google_storage_bucket_iam_member.org_sink_writer`, `logging:google_storage_bucket_iam_member.project_sink_writer`, `logging:google_bigquery_dataset_iam_member.sink_writer` |
| `IAM-008` | `scc:google_pubsub_topic_iam_member.scc_publisher`, `scc:google_bigquery_dataset_iam_member.scc_export_writer` |
| `IAM-009` | `root:google_essential_contacts_contact.security` |
| `IAM-010` | `root:google_project_service.required` |
| `LOG-001` | `logging:google_logging_organization_sink.evidence_gcs`, `logging:google_storage_bucket.evidence` |
| `LOG-002` | `logging:google_logging_organization_sink.evidence_bq`, `logging:google_bigquery_dataset.evidence` |
| `LOG-003` | `logging:google_logging_project_sink.evidence_gcs` |
| `LOG-004` | `logging:google_storage_bucket.evidence` |
| `LOG-005` | `logging:google_storage_bucket.evidence`, `logging:google_bigquery_dataset.evidence` |
| `LOG-006` | `logging:google_storage_bucket.evidence` |
| `LOG-007` | `logging:google_storage_bucket.access_logs` |
| `LOG-008` | `logging:google_organization_iam_audit_config.all_services` |
| `LOG-009` | `logging:google_project_iam_audit_config.all_services` |
| `LOG-010` | `logging:google_logging_organization_bucket_config.default_retention` |
| `LOG-011` | `encryption:google_project_iam_audit_config.kms` |
| `LOG-012` | `logging:google_logging_organization_sink.evidence_gcs` |
| `LOG-013` | `logging:google_bigquery_dataset.evidence` |
| `NET-001` | `network:google_compute_network.baseline` |
| `NET-002` | `network:google_compute_subnetwork.baseline` |
| `NET-003` | `network:google_compute_subnetwork.baseline` |
| `NET-004` | `network:google_compute_firewall.deny_all_ingress` |
| `NET-005` | `network:google_compute_firewall.deny_all_egress` |
| `NET-006` | `network:google_compute_firewall.allow_iap_admin` |
| `NET-007` | `network:google_compute_firewall.allow_health_checks` |
| `NET-008` | `network:google_compute_firewall.allow_egress_restricted_apis` |
| `NET-009` | `network:google_compute_router.nat`, `network:google_compute_router_nat.nat` |
| `NET-010` | `network:google_dns_policy.logging` |
| `NET-011` | `network:google_access_context_manager_service_perimeter.ops`, `network:google_access_context_manager_access_policy.org` |
| `NET-012` | `network:google_access_context_manager_access_level.corp` |
| `ORG-001` | `org-policy:google_folder.prod`, `org-policy:google_folder.nonprod`, `org-policy:google_folder.sandbox` |
| `ORG-002` | `org-policy:google_org_policy_policy.skip_default_network` |
| `ORG-003` | `org-policy:google_org_policy_policy.resource_locations` |
| `ORG-004` | `org-policy:google_org_policy_policy.restrict_non_cmek_services` |
| `ORG-005` | `org-policy:google_org_policy_policy.prod_folder_cmek` |
| `ORG-006` | `org-policy:google_org_policy_policy.essential_contacts_domains` |
| `ORG-007` | `org-policy:google_org_policy_custom_constraint.require_private_gke_nodes`, `org-policy:google_org_policy_policy.require_private_gke_nodes` |
| `ORG-008` | `org-policy:google_org_policy_custom_constraint.require_sql_tls`, `org-policy:google_org_policy_policy.require_sql_tls` |
| `ORG-009` | `org-policy:google_org_policy_policy.disable_serial_port` |
| `ORG-010` | `org-policy:google_org_policy_policy.require_shielded_vm` |
| `ORG-011` | `org-policy:google_org_policy_policy.restrict_vm_external_ip` |
| `ORG-012` | `org-policy:google_org_policy_policy.disable_nested_virtualization` |
| `ORG-013` | `org-policy:google_org_policy_policy.restrict_run_ingress` |
| `ORG-014` | `org-policy:google_org_policy_policy.restrict_sql_public_ip` |
| `ORG-015` | `org-policy:google_org_policy_policy.require_os_login` |
| `ORG-016` | `org-policy:google_org_policy_policy.uniform_bucket_level_access` |
| `ORG-017` | `org-policy:google_org_policy_policy.storage_public_access_prevention` |

## Reverse index (framework control -> repo control)

### FedRAMP Rev 5 (Moderate / High)

| Framework control | Implemented by |
|---|---|
| AC-2 | `DAT-002`, `DET-011`, `IAM-001`, `ORG-015` |
| AC-3 | `DET-017`, `IAM-001`, `LOG-006`, `ORG-016`, `ORG-017` |
| AC-4 | `AW-003`, `DET-015`, `NET-002`, `NET-005`, `NET-008`, `NET-011`, `ORG-001`, `ORG-003`, `ORG-013` |
| AC-5 | `IAM-006` |
| AC-6 | `DET-007`, `DET-011`, `DET-013`, `ENC-005`, `IAM-004`, `IAM-005`, `IAM-006`, `IAM-007`, `IAM-008`, `ORG-015` |
| AC-17 | `NET-006`, `NET-012`, `ORG-009` |
| AC-22 | `DET-017`, `LOG-006`, `ORG-017` |
| AU-2 | `DAT-002`, `LOG-001`, `LOG-003`, `LOG-008`, `LOG-009`, `LOG-011`, `LOG-012`, `NET-003`, `NET-006`, `NET-010`, `ORG-009`, `ORG-015` |
| AU-3 | `LOG-001`, `LOG-003` |
| AU-6 | `DAT-004`, `LOG-002` |
| AU-7 | `LOG-002` |
| AU-9 | `DET-008`, `DET-012`, `IAM-007`, `LOG-001`, `LOG-004`, `LOG-006`, `LOG-007` |
| AU-11 | `DET-003`, `DET-008`, `LOG-001`, `LOG-004`, `LOG-010`, `LOG-013` |
| AU-12 | `LOG-008`, `LOG-009`, `LOG-011`, `NET-003` |
| CA-2 | `DAT-004`, `DET-020` |
| CA-5 | `DET-005` |
| CA-7 | `AW-002`, `DAT-004`, `DET-001`, `DET-003`, `DET-004`, `IAM-005` |
| CM-2 | `AW-003`, `DET-020`, `ORG-001`, `ORG-005` |
| CM-3 | `DET-010`, `DET-013`, `DET-014`, `DET-015`, `DET-016`, `DET-018` |
| CM-6 | `DET-010`, `ORG-002` |
| CM-7 | `AW-001`, `IAM-010`, `ORG-002`, `ORG-012` |
| CM-8 | `DAT-001` |
| CP-9 | `ENC-004` |
| IA-2 | `NET-012` |
| IA-5 | `IAM-002`, `IAM-003` |
| IR-4 | `DET-001`, `DET-002` |
| IR-6 | `DET-019`, `IAM-009`, `ORG-006` |
| PS-3 | `AW-001` |
| PS-7 | `AW-001` |
| RA-5 | `DET-004`, `DET-005` |
| SA-9 | `AW-001`, `DAT-003`, `ENC-007`, `NET-001`, `ORG-003` |
| SC-7 | `DET-014`, `DET-016`, `DET-018`, `NET-001`, `NET-002`, `NET-004`, `NET-005`, `NET-007`, `NET-008`, `NET-009`, `NET-011`, `ORG-001`, `ORG-002`, `ORG-007`, `ORG-011`, `ORG-012`, `ORG-013`, `ORG-014` |
| SC-8 | `ORG-008` |
| SC-12 | `DET-006`, `ENC-001`, `ENC-002`, `ENC-004`, `ENC-005`, `ORG-004` |
| SC-13 | `ENC-003` |
| SC-28 | `DAT-003`, `ENC-001`, `ENC-006`, `ENC-007`, `LOG-005`, `ORG-004`, `ORG-005` |
| SI-3 | `DET-009` |
| SI-4 | `AW-002`, `DET-001`, `DET-002`, `DET-009`, `DET-019`, `NET-003`, `NET-010` |
| SI-5 | `IAM-009`, `ORG-006` |
| SI-7 | `ORG-010` |

### NIST SP 800-53 Rev 5

| Framework control | Implemented by |
|---|---|
| AC-2 | `DAT-002`, `DET-011`, `IAM-001`, `IAM-002`, `ORG-015` |
| AC-2(4) | `DAT-002`, `DET-011` |
| AC-2(11) | `NET-012` |
| AC-3 | `DET-017`, `IAM-001`, `LOG-006`, `LOG-008`, `ORG-016`, `ORG-017` |
| AC-4 | `AW-003`, `DET-015`, `NET-002`, `NET-005`, `NET-008`, `NET-009`, `NET-011`, `ORG-001`, `ORG-003`, `ORG-011`, `ORG-013` |
| AC-4(21) | `NET-011` |
| AC-5 | `ENC-001`, `IAM-006` |
| AC-6 | `DET-007`, `DET-013`, `ENC-005`, `IAM-001`, `IAM-004`, `IAM-005`, `IAM-006`, `IAM-007`, `IAM-008`, `ORG-015`, `ORG-016` |
| AC-6(1) | `DET-007`, `DET-013`, `ENC-005`, `IAM-004`, `IAM-005`, `IAM-006`, `IAM-007`, `IAM-008` |
| AC-6(9) | `DET-011` |
| AC-17 | `NET-006`, `NET-012`, `ORG-009` |
| AC-17(3) | `NET-006`, `ORG-009` |
| AC-19 | `NET-012` |
| AC-22 | `DET-017`, `LOG-006`, `ORG-017` |
| AU-2 | `DAT-001`, `DAT-002`, `LOG-001`, `LOG-003`, `LOG-007`, `LOG-008`, `LOG-009`, `LOG-011`, `LOG-012`, `NET-003`, `NET-006`, `NET-010`, `ORG-009`, `ORG-015` |
| AU-3 | `LOG-001`, `LOG-003` |
| AU-3(2) | `LOG-001` |
| AU-4 | `DET-002`, `LOG-010` |
| AU-6 | `DAT-004`, `IAM-005`, `LOG-002` |
| AU-6(1) | `DET-010`, `DET-011`, `DET-012`, `DET-013`, `DET-014`, `DET-015`, `DET-016`, `DET-017`, `DET-018`, `DET-019`, `LOG-002` |
| AU-7 | `LOG-002` |
| AU-9 | `DET-008`, `DET-012`, `IAM-007`, `LOG-001`, `LOG-004`, `LOG-006`, `LOG-007` |
| AU-9(2) | `DET-008`, `LOG-004` |
| AU-9(4) | `DET-012`, `LOG-007` |
| AU-11 | `DET-003`, `DET-008`, `LOG-001`, `LOG-004`, `LOG-010`, `LOG-013` |
| AU-12 | `LOG-008`, `LOG-009`, `LOG-011`, `LOG-012`, `NET-003`, `NET-004`, `NET-005`, `NET-009` |
| CA-2 | `DAT-004`, `DET-020` |
| CA-5 | `DET-005` |
| CA-7 | `AW-002`, `DAT-004`, `DET-001`, `DET-003`, `DET-004`, `DET-006`, `DET-020`, `IAM-005` |
| CA-7(3) | `DET-003` |
| CM-2 | `AW-003`, `DET-020`, `ORG-001`, `ORG-005` |
| CM-3 | `DAT-001`, `DET-010`, `DET-013`, `DET-014`, `DET-015`, `DET-016`, `DET-018`, `DET-020` |
| CM-6 | `AW-002`, `DET-010`, `ORG-002` |
| CM-7 | `AW-001`, `DET-007`, `IAM-004`, `IAM-010`, `NET-001`, `ORG-002`, `ORG-012` |
| CM-7(1) | `IAM-010` |
| CM-8 | `DAT-001`, `DAT-002` |
| CM-8(1) | `DAT-001` |
| CP-9 | `ENC-004`, `LOG-004`, `LOG-013` |
| IA-2 | `NET-006`, `NET-012`, `ORG-015` |
| IA-5 | `IAM-002`, `IAM-003` |
| IA-5(1) | `IAM-002`, `IAM-003` |
| IR-4 | `DET-001`, `DET-002` |
| IR-4(1) | `DET-001` |
| IR-6 | `DET-019`, `IAM-009`, `ORG-006` |
| IR-6(1) | `IAM-009` |
| PM-31 | `DAT-004` |
| PS-3 | `AW-001` |
| PS-7 | `AW-001` |
| RA-5 | `DET-003`, `DET-004`, `DET-005`, `DET-009` |
| RA-7 | `DET-005` |
| SA-9 | `AW-001`, `ENC-007`, `ORG-003` |
| SA-9(5) | `AW-001`, `DAT-003`, `ENC-007`, `NET-001`, `ORG-003` |
| SC-7 | `AW-003`, `DET-014`, `DET-016`, `DET-018`, `NET-001`, `NET-002`, `NET-004`, `NET-005`, `NET-007`, `NET-008`, `NET-009`, `NET-011`, `ORG-001`, `ORG-002`, `ORG-007`, `ORG-011`, `ORG-012`, `ORG-013`, `ORG-014` |
| SC-7(3) | `ORG-007`, `ORG-011`, `ORG-013`, `ORG-014` |
| SC-7(4) | `NET-002` |
| SC-7(5) | `DET-014`, `NET-004`, `NET-005`, `NET-007` |
| SC-7(11) | `NET-008`, `NET-011` |
| SC-8 | `ORG-008` |
| SC-8(1) | `ORG-008` |
| SC-12 | `DET-006`, `ENC-001`, `ENC-002`, `ENC-004`, `ENC-005`, `IAM-006`, `LOG-011`, `ORG-004` |
| SC-12(1) | `DET-006`, `ENC-002` |
| SC-12(2) | `ENC-003` |
| SC-12(3) | `ENC-004` |
| SC-13 | `ENC-003` |
| SC-28 | `ENC-001`, `ENC-006`, `ENC-007`, `LOG-005`, `ORG-004`, `ORG-010` |
| SC-28(1) | `DAT-003`, `ENC-001`, `ENC-006`, `ENC-007`, `LOG-005`, `ORG-004`, `ORG-005` |
| SI-3 | `DET-009` |
| SI-4 | `AW-002`, `DET-001`, `DET-002`, `DET-004`, `DET-009`, `DET-019`, `NET-003`, `NET-010` |
| SI-4(4) | `DET-009`, `NET-003`, `NET-010` |
| SI-4(5) | `DET-001`, `DET-019` |
| SI-5 | `IAM-009`, `ORG-006` |
| SI-7 | `ORG-010` |
| SI-7(1) | `ORG-010` |

### CIS Google Cloud Platform Foundation Benchmark

| Framework control | Implemented by |
|---|---|
| 1.1 | `IAM-001` |
| 1.3 | `IAM-004` |
| 1.4 | `IAM-002`, `IAM-003` |
| 1.9 | `ENC-005`, `IAM-006` |
| 1.10 | `DET-006`, `ENC-002` |
| 2.1 | `LOG-008`, `LOG-009` |
| 2.2 | `LOG-001` |
| 2.3 | `LOG-004` |
| 2.4 | `DET-011` |
| 2.5 | `DET-012` |
| 2.6 | `DET-013` |
| 2.7 | `DET-014` |
| 2.8 | `DET-015` |
| 2.9 | `DET-016` |
| 2.10 | `DET-017` |
| 2.11 | `DET-018` |
| 2.12 | `NET-010` |
| 3.1 | `NET-001`, `ORG-002` |
| 3.6 | `NET-004`, `NET-006` |
| 3.7 | `NET-004`, `NET-006` |
| 3.8 | `NET-003` |
| 4.1 | `DET-007` |
| 4.2 | `DET-007` |
| 4.3 | `ORG-009` |
| 4.4 | `ORG-015` |
| 4.8 | `ORG-010` |
| 4.9 | `ORG-011` |
| 5.1 | `LOG-006`, `ORG-017` |
| 5.2 | `LOG-006`, `ORG-016` |
| 6.4 | `ORG-008` |
| 6.6 | `ORG-014` |

## Caveats and limitations

- **`AW-001`** - The one control in this matrix whose FedRAMP mapping is NOT authored. FEDRAMP_MODERATE and FEDRAMP_HIGH are first-party Google constructs that change platform behaviour: the service catalogue is restricted to FedRAMP-authorized services, data location is pinned to US regions, and Google support personnel touching the workload are US persons on US soil with background checks. PS-3 and PS-7 are personnel controls that no Terraform anywhere can implement, which is exactly why this module exists. It still does not grant an ATO, assess any NIST control, or configure IAM, logging, encryption or network posture.
- **`AW-002`** - Google raises a violation when a resource inside the workload drifts out of the regime's guarantees. Without it, the first time you learn about it is at assessment.
- **`AW-003`** - provisioned_resources_parent points at the production folder, so the workload inherits the org policy constraints rather than sitting beside them. Assured Workloads does not apply retroactively - resources must be created inside the workload folder to be covered.
- **`DAT-001`** - The control family everyone skips because "inventory" sounds administrative. Without a complete, current inventory you cannot show that a control applies everywhere it should, which makes every coverage number in this repo unfalsifiable.
- **`DAT-004`** - Implemented by scripts/export-evidence.sh rather than by Terraform: it reads SCC findings, deployed org policies, Compliance Manager framework deployments and asset inventory back out of the live organization and writes a JSON/CSV bundle. The Terraform addresses listed are the modules whose outputs the script consumes. Point of the control: the repo's claims and the organization's actual state are diffable.
- **`DET-001`** - Requires SCC Premium or Enterprise tier. Tier activation is a billing action performed in the console against a billing account; there is no API and no Terraform resource for it. Filtered to active HIGH and CRITICAL, because an alert stream nobody triages manufactures the appearance of monitoring.
- **`DET-002`** - Empty expiration_policy ttl means the subscription never garbage-collects itself. A subscription that disappears after 31 idle days is a monitoring gap that appears exactly when monitoring stops happening.
- **`DET-003`** - NEEDS RESOURCE-NAME VERIFICATION. google_scc_v2_organization_scc_big_query_export is the v2 API surface; the v1 organization equivalent was never exposed in Terraform, only the project-scoped form. If your provider version rejects it, the fallback is the documented gcloud command in docs/CROSSWALK.md - not a different resource name. SCC retains findings for 13 months and then deletes them, which is shorter than most ATO cycles.
- **`DET-005`** - A mute config suppresses, it does not remediate. Its value is that the accepted risk and its written justification live next to the finding instead of in a spreadsheet nobody opens. Review it at every control assessment or it becomes a way to make findings disappear.
- **`DET-006`** - Closes the gap left by ORG-004: restrictNonCmekServices forces CMEK to be used and nothing forces the key behind it to ever rotate.
- **`DET-008`** - No org policy constraint can require a retention policy, which is the gap that lets someone create a bucket, point audit logs at it, and delete the evidence a month later without violating anything preventive.
- **`DET-009`** - Ships with RFC 5737 documentation addresses as placeholders. They are not threat intelligence. Replace them with a real feed before this control means anything.
- **`DET-010`** - Not a numbered CIS control. Included because an org policy change is the single most consequential configuration event on GCP: it can disable every preventive control in this repo in one API call.
- **`DET-012`** - Turning off Data Access logging is the first move of a competent attacker and produces exactly one audit record. This is the alert that catches it.
- **`DET-013`** - A custom role's permission set can be widened after it has been granted, so the grant looks unchanged in every IAM review while the privilege grows.
- **`DET-015`** - A new route is the quietest exfiltration path available: no firewall rule changes, no external IP appears, nothing looks different in the console.
- **`DET-019`** - A metric with no alert policy is a graph nobody opens, and an alert policy with no channel is a row in a console nobody visits. Point this at a distribution list, never an individual.
- **`DET-020`** - NEEDS RESOURCE-NAME VERIFICATION. The Security Posture API resources landed in the provider recently and the nested constraint schema has already changed shape once. This is also the honest substitute for Compliance Manager framework deployments (CIS GCP Foundations v3.0, CIS Critical Security Controls v8, CIS GKE v1.7), which have no stable Terraform resource in google provider v6 and are applied with gcloud - exact commands in docs/CROSSWALK.md. A posture carries a revision ID, which is what turns "we enforce this" into "we enforced revision 4 from 12 March".
- **`ENC-001`** - Cloud KMS IAM is granted at ring or key level, so one shared ring means every service needing any key can be granted access to all of them. Domain separation bounds the blast radius of a key compromise.
- **`ENC-002`** - 90 days at Moderate (the CIS ceiling), 30 at High. Checkov cannot resolve the variable so CKV_GCP_43 is skipped with a written reason; the ceiling is enforced instead by a variable validation block and by policies/encryption.rego against the resolved plan.
- **`ENC-003`** - SOFTWARE at Moderate, HSM at High, so key material at High never exists outside a FIPS 140-2 Level 3 boundary. HSM keys cost roughly an order of magnitude more per key version, which is the actual reason this is baseline-driven rather than always on.
- **`ENC-004`** - 30 days of recoverability at Moderate, 90 at High, plus prevent_destroy on the Terraform resources. Ransomware and insider key destruction are why this is measured in weeks. Note that GCP never deletes key rings or keys at all - only key versions - so `terraform destroy` will not clean this up.
- **`ENC-007`** - Findings contain resource names, principal identities and the substance of the misconfiguration. message_storage_policy keeps that inside the authorization boundary; without it Pub/Sub may persist messages in any region.
- **`IAM-001`** - An empty allowed-customer-ID list is a legitimate and maximally strict configuration: no external principal may be added at all. policies/ org_policy.rego raises a warning rather than a denial so the operator confirms it was deliberate.
- **`IAM-003`** - Uploading an externally generated public key is the obvious way around IAM-002. Both halves have to be closed together or neither is closed.
- **`IAM-006`** - Key admins hold roles/cloudkms.admin and no encrypt/decrypt grant, so the role that manages keys cannot read the data they protect. The encrypt/decrypt binding contains Google service agents only - no human principal appears in it.
- **`IAM-007`** - objectCreator rather than objectAdmin: the sink identity can write evidence and cannot read or delete it, which is what makes AU-9 more than a statement of intent.
- **`IAM-009`** - Left unset, Google's security and vulnerability notifications go to whoever happens to hold project Owner, which is usually nobody who reads them.
- **`LOG-001`** - include_children = true is what makes this survive an organization that creates projects weekly. A per-project sink is a control that silently stops applying the moment someone creates a project.
- **`LOG-002`** - Filtered to Cloud Audit Logs only, unlike the bucket sink. BigQuery streaming cost scales with volume, and an unaffordable control gets switched off within a quarter, which is worse than a narrower one that survives.
- **`LOG-003`** - Exists so single_project mode is a real posture rather than an empty plan. It protects one project and cannot protect a project that does not exist yet, which is the entire difference between the two scopes.
- **`LOG-004`** - IRREVERSIBLE once applied. A locked bucket cannot be deleted and its retention period cannot be shortened by anyone, including the organization owner and Google support. That is exactly the property an assessor wants and exactly why you should not lock a bucket you are still iterating on. Retention is 365 days at Moderate, 2555 at High.
- **`LOG-006`** - Uniform bucket-level access, enforced public access prevention, versioning on and force_destroy off. The last of these matters most: force_destroy would let `terraform destroy` remove audit evidence, defeating the retention policy sitting next to it.
- **`LOG-007`** - Reads of the evidence are themselves an auditable event. This bucket logs to itself, which Checkov flags (CKV_GCP_63) and which is skipped with a written reason: a third bucket only moves the question, since it then needs its own access logs.
- **`LOG-008`** - The highest-impact and highest-cost control in this repo, and the one most often quietly reverted. DATA_READ on allServices can dominate the Cloud Logging bill in a busy organization. The honest mitigations are sink-side exclusions or narrowing `service` from allServices to the services holding regulated data - both decisions an assessor will ask you to justify. No exempted_members anywhere: an exemption is a principal whose reads are invisible.
- **`LOG-010`** - The aggregated sinks solve long-term retention, but analysts work in Logs Explorer, and the _Default bucket holds 30 days out of the box. An incident that started last quarter has to be investigable in the tool people actually use.
- **`LOG-011`** - "Who decrypted what, when" is frequently the only evidence available after a data incident, and Cloud KMS DATA_READ logging is off by default.
- **`LOG-012`** - Baseline-driven behaviour, not a separate resource. At Moderate a sub-WARNING non-audit exclusion is permitted as noise reduction; at High the exclusion block is not rendered at all. The exclusion never matches Cloud Audit Logs in either case.
- **`LOG-013`** - Table and partition expiry mirror the bucket retention window. delete_contents_on_destroy is false. BigQuery has no WORM equivalent, which is precisely why the bucket copy in LOG-004 exists as well.
- **`NET-001`** - auto_create_subnetworks produces a subnet in every region Google operates, which makes data residency unenforceable at the network layer and gives an attacker forty places to land.
- **`NET-002`** - The precondition that makes ORG-011 (no external IPs) survivable. Without it, denying external IPs strands every instance and the fix someone reaches for at 3am is re-enabling external IPs.
- **`NET-003`** - Sampled at 0.5 with INCLUDE_ALL_METADATA. The metadata setting is what makes flow logs useful in an investigation rather than merely present for an auditor.
- **`NET-005`** - GCP's implied firewall rules are deny-ingress and allow-egress. No CIS control covers this because CIS focuses on ingress, but exfiltration is an egress problem, so the authored AC-4 mapping is the one that matters.
- **`NET-006`** - SSH and RDP are permitted only from 35.235.240.0/20, the IAP TCP forwarding range, and only to tagged hosts. Checkov's CKV_GCP_2 is skipped with a written reason: this is the intended replacement for public SSH, not an exception to it.
- **`NET-007`** - Included because without it the deny-all rule silently marks every backend unhealthy, and the usual remedy is someone adding an allow-all rule under time pressure. A control that predictably causes an outage is a control that will be removed.
- **`NET-008`** - 199.36.153.4/30 is the restricted VIP, which - unlike private.googleapis.com - refuses to serve APIs excluded from a VPC Service Controls perimeter. Choosing the wrong VIP silently defeats NET-011.
- **`NET-009`** - NAT logging is set to ALL because an egress path with no record is an exfiltration path with no record.
- **`NET-010`** - The highest-signal, lowest-volume telemetry available for detecting command-and-control and staged exfiltration, and it is off by default.
- **`NET-011`** - The only GCP mechanism that puts a boundary around API access to data rather than around network reachability. Dry-run first is not timidity: a perimeter enforced before its ingress and egress rules have been modelled against real traffic will break CI and support tooling and be disabled within a week, leaving a control that exists in Terraform and not in reality.
- **`NET-012`** - Conditions are combined with AND, not OR. An OR here means "corporate IP or managed device", which is satisfied by an unmanaged laptop on the VPN. Session re-authentication interval is set through a Cloud Identity user access binding, not the access level - the API has no session field, so that part of AC-12 is not implemented here.
- **`ORG-001`** - Not a CIS control. Included because folders are the only durable authorization boundary above a project on GCP, and every other org-scoped control in this repo needs somewhere to attach that is narrower than the whole organization.
- **`ORG-003`** - Baseline-driven. Moderate permits the whole `in:us-locations` value group; High narrows to us-central1 and us-east4 by name, because the value group silently expands whenever Google launches a US region and an authorization boundary should not grow without a change record.
- **`ORG-004`** - No CIS GCP v3.0 control requires CMEK; CIS is satisfied by Google-managed encryption. The mapping to SC-28(1) is authored, and rests on the reading that "cryptographic protection under organizational key management" means the organization can revoke the key.
- **`ORG-005`** - Demonstrates a folder override travelling in the safe direction. Org policy inheritance makes it exactly as easy to write a folder policy that weakens the parent, which is the most common way a GCP guardrail is defeated without anyone disabling it.
- **`ORG-007`** - Maps to CIS GKE Benchmark v1.7 section 5.6 rather than CIS GCP Foundations, which is why the CIS column is empty. The CEL condition references `resource.privateClusterConfig.enablePrivateNodes` and has not been validated against the live API - verify with a deliberately non-compliant cluster CREATE before relying on it.
- **`ORG-008`** - The CEL condition uses `sslMode`, which replaced the older `requireSsl` field. Field paths on custom constraints are API-version specific and Google has renamed this one before; validate before relying on it.
- **`ORG-011`** - Breaks more existing workloads than any other constraint in this repo. It is only survivable alongside NET-002 (Private Google Access) and NET-009 (Cloud NAT); enable those first.
- **`ORG-012`** - Authored mapping. Rationale: guest networks inside a nested hypervisor are invisible to VPC flow logs and to any perimeter drawn at the VPC layer, so SC-7 boundary claims stop being true inside them.
- **`ORG-015`** - The AU-2 mapping is the important half and the one people miss: metadata SSH keys produce no Cloud Audit Log entry at all, so host access on those instances is simply not an auditable event.

## Framework notes

- FedRAMP Rev 5 baselines are expressed using NIST SP 800-53 Rev 5 control identifiers, so the FedRAMP and NIST columns look similar by design. The difference is membership: the FedRAMP column lists only controls that appear in the Moderate or High baseline, while the NIST column also lists enhancements this repo implements that are not in either baseline.
- The CIS column is the only one with a native, vendor-maintained assessor behind it. Security Command Center Compliance Manager ships CIS GCP Foundations v3.0, CIS Critical Security Controls v8 and CIS GKE v1.7 framework definitions. It ships no FedRAMP framework, and its NIST 800-53 coverage is partial and not Rev 5 aligned.
- Consequently every FedRAMP and NIST mapping in this matrix is authored by a practitioner and reviewed by nobody with authority. It is a defensible starting point for a control implementation summary, not a substitute for a 3PAO. See docs/CROSSWALK.md for the reasoning behind each family mapping and for the specific places where the crosswalk is weakest.
- Assured Workloads is the single exception: FEDRAMP_MODERATE and FEDRAMP_HIGH are first-party Google constructs that change platform behaviour, which is why AW-001 is the only control in this matrix whose FedRAMP mapping is not inferred.
- Nothing here has been applied against a real Google Cloud organization. The matrix proves that claimed controls resolve to real Terraform addresses. It does not prove they work.
