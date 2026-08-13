output "network_id" {
  description = "Self link of the baseline VPC."
  value       = google_compute_network.baseline.id
}

output "network_name" {
  description = "Name of the baseline VPC."
  value       = google_compute_network.baseline.name
}

output "subnet_id" {
  description = "Self link of the baseline subnet."
  value       = google_compute_subnetwork.baseline.id
}

output "perimeter_mode" {
  description = "Whether the VPC Service Controls perimeter is enforced or observing. \"disabled\" when the module is not creating one."
  value = (var.org_scoped && var.enable_vpc_service_controls
    ? (var.vpcsc_dry_run ? "dry-run" : "enforced")
  : "disabled")
}

output "perimeter_name" {
  description = "Full resource name of the service perimeter, or null when disabled."
  value       = var.org_scoped && var.enable_vpc_service_controls ? google_access_context_manager_service_perimeter.ops[0].name : null
}

output "nat_enabled" {
  description = "Whether Cloud NAT was created."
  value       = var.enable_cloud_nat
}
