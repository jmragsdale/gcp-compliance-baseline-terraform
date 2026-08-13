output "folder_ids" {
  description = "Map of environment name to folder resource name (folders/NNN). Empty when folders are not created."
  value = var.org_scoped && var.create_folders ? {
    prod    = google_folder.prod[0].name
    nonprod = google_folder.nonprod[0].name
    sandbox = google_folder.sandbox[0].name
  } : {}
}

output "prod_folder_id" {
  description = "Production folder resource name, used as the Assured Workloads and VPC-SC attachment point."
  value       = var.org_scoped && var.create_folders ? google_folder.prod[0].name : null
}

output "enforced_constraints" {
  description = "Every constraint this module enforces, for the evidence bundle to diff against the live org."
  value = concat(
    [
      "iam.allowedPolicyMemberDomains",
      "iam.disableServiceAccountKeyCreation",
      "iam.disableServiceAccountKeyUpload",
      "iam.automaticIamGrantsForDefaultServiceAccounts",
      "compute.requireOsLogin",
      "compute.disableSerialPortAccess",
      "compute.vmExternalIpAccess",
      "compute.requireShieldedVm",
      "compute.disableNestedVirtualization",
      "compute.skipDefaultNetworkCreation",
      "run.allowedIngress",
      "storage.uniformBucketLevelAccess",
      "storage.publicAccessPrevention",
      "sql.restrictPublicIp",
      "gcp.resourceLocations",
      "gcp.restrictNonCmekServices",
      "essentialcontacts.allowedContactDomains",
    ],
    var.org_scoped ? [
      "custom.requirePrivateGkeNodes",
      "custom.requireCloudSqlEncryptedOnly",
    ] : [],
  )
}
