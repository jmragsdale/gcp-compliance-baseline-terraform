output "workload_name" {
  description = "Full resource name of the Assured Workloads workload."
  value       = google_assured_workloads_workload.boundary.name
}

output "workload_folder" {
  description = "Folder created for the regulated workload. Resources must be created inside it to inherit the compliance regime."
  value       = try(google_assured_workloads_workload.boundary.resources[0].resource_id, null)
}

output "compliance_regime" {
  description = "Compliance regime in force, echoed into the evidence bundle."
  value       = google_assured_workloads_workload.boundary.compliance_regime
}
