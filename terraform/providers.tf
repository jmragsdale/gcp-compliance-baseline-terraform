# Both providers are always configured. Several Security Command Center and
# Assured Workloads surfaces only ship in google-beta, and Terraform requires a
# provider configuration to exist for a module call even when that module is
# switched off by `count`.
provider "google" {
  project               = var.ops_project_id
  region                = var.region
  billing_project       = var.ops_project_id
  user_project_override = true
}

provider "google-beta" {
  project               = var.ops_project_id
  region                = var.region
  billing_project       = var.ops_project_id
  user_project_override = true
}
