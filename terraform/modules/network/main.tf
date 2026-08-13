data "google_project" "host" {
  project_id = var.project_id
}

# ===========================================================================
# Baseline VPC
#
# SC-7 (boundary protection). auto_create_subnetworks would produce a /20 in
# every region on earth, which makes SA-9(5) data residency unenforceable at
# the network layer and gives an attacker 40 places to land.
# ===========================================================================

resource "google_compute_network" "baseline" {
  name                    = var.network_name
  project                 = var.project_id
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
  description             = "Compliance baseline VPC. No auto subnets, default-deny both directions, flow logs on (NIST 800-53 SC-7, AC-4)."

  # CIS GCP v3.0 3.1 relies on the org policy that suppresses the default
  # network; this VPC is the sanctioned replacement.
  delete_default_routes_on_create = false
}

resource "google_compute_subnetwork" "baseline" {
  name          = "${var.network_name}-${var.region}"
  project       = var.project_id
  region        = var.region
  network       = google_compute_network.baseline.id
  ip_cidr_range = var.subnet_cidr

  # SC-7(4) / AC-4. Private Google Access is what lets instances with no
  # external IP still reach Google APIs, which is the precondition for the
  # "no external IPs" org policy being survivable.
  private_ip_google_access = true

  # AU-2 / AU-12 and CIS GCP v3.0 3.8. Flow logs are the only record of
  # east-west traffic. Sampling at 0.5 with 5-second intervals is the usual
  # compromise; INCLUDE_ALL_METADATA is what makes them useful in an
  # investigation rather than merely present for an auditor.
  log_config {
    aggregation_interval = "INTERVAL_5_SEC"
    flow_sampling        = 0.5
    metadata             = "INCLUDE_ALL_METADATA"
  }
}

# ===========================================================================
# Firewall baseline
#
# SC-7(5) deny-all, permit-by-exception. GCP's implied rules are allow-egress
# and deny-ingress at priority 65535, which means egress is wide open unless
# you say otherwise. Both directions are pinned here at 65534 so the intent is
# explicit and visible in `gcloud compute firewall-rules list`.
# ===========================================================================

resource "google_compute_firewall" "deny_all_ingress" {
  name        = "${var.network_name}-deny-all-ingress"
  project     = var.project_id
  network     = google_compute_network.baseline.name
  description = "Explicit default-deny ingress with logging (NIST 800-53 SC-7(5), CIS GCP v3.0 3.6/3.7)."

  direction     = "INGRESS"
  priority      = 65534
  source_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }

  # AU-12. A deny rule that does not log tells you nothing about what was
  # blocked, which is most of the value of having it.
  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "deny_all_egress" {
  name        = "${var.network_name}-deny-all-egress"
  project     = var.project_id
  network     = google_compute_network.baseline.name
  description = "Explicit default-deny egress with logging. Data exfiltration is an egress problem (NIST 800-53 SC-7(5), AC-4)."

  direction          = "EGRESS"
  priority           = 65534
  destination_ranges = ["0.0.0.0/0"]

  deny {
    protocol = "all"
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# AC-17(3) managed access control points. 35.235.240.0/20 is the IAP TCP
# forwarding range: administrative access arrives through an IAM-authorized,
# fully audited broker rather than an open SSH port. This is the control that
# lets compute.vmExternalIpAccess be denied without stranding operators.
#
#checkov:skip=CKV_GCP_2:SSH is permitted only from the IAP TCP forwarding range (35.235.240.0/20), not from 0.0.0.0/0, and only to tagged hosts. That is the intended replacement for public SSH, not an exception to it.
resource "google_compute_firewall" "allow_iap_admin" {
  name        = "${var.network_name}-allow-iap-admin"
  project     = var.project_id
  network     = google_compute_network.baseline.name
  description = "Administrative access via Identity-Aware Proxy TCP forwarding only (NIST 800-53 AC-17(3), CIS GCP v3.0 3.6/3.7)."

  direction     = "INGRESS"
  priority      = 1000
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["iap-managed"]

  allow {
    protocol = "tcp"
    ports    = ["22", "3389"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# SC-7. Google's load balancer health check probes. Without this the deny-all
# ingress rule silently marks every backend unhealthy, and the usual "fix" is
# someone adding an allow-all rule at 3am.
resource "google_compute_firewall" "allow_health_checks" {
  name        = "${var.network_name}-allow-health-checks"
  project     = var.project_id
  network     = google_compute_network.baseline.name
  description = "Google Cloud load balancer and health check probe ranges only."

  direction     = "INGRESS"
  priority      = 1000
  source_ranges = ["35.191.0.0/16", "130.211.0.0/22"]
  target_tags   = ["lb-backend"]

  allow {
    protocol = "tcp"
  }

  log_config {
    metadata = "EXCLUDE_ALL_METADATA"
  }
}

# AC-4 information flow enforcement. The only permitted egress destination is
# the restricted VIP for Google APIs (199.36.153.4/30), which -- unlike
# private.googleapis.com -- refuses to serve APIs excluded from a VPC Service
# Controls perimeter. Egress to the internet at large stays denied.
resource "google_compute_firewall" "allow_egress_restricted_apis" {
  name        = "${var.network_name}-allow-egress-restricted-apis"
  project     = var.project_id
  network     = google_compute_network.baseline.name
  description = "Egress permitted only to the VPC-SC restricted Google API VIP (NIST 800-53 AC-4, SC-7(11))."

  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = ["199.36.153.4/30"]

  allow {
    protocol = "tcp"
    ports    = ["443"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# ===========================================================================
# Cloud NAT
#
# SC-7. Egress to package repositories without giving any instance an external
# IP. NAT logging is on because an egress path with no record is an
# exfiltration path with no record.
# ===========================================================================

resource "google_compute_router" "nat" {
  count = var.enable_cloud_nat ? 1 : 0

  name    = "${var.network_name}-nat-router"
  project = var.project_id
  region  = var.region
  network = google_compute_network.baseline.id
}

resource "google_compute_router_nat" "nat" {
  count = var.enable_cloud_nat ? 1 : 0

  name    = "${var.network_name}-nat"
  project = var.project_id
  region  = var.region
  router  = google_compute_router.nat[0].name

  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"

  subnetwork {
    name                    = google_compute_subnetwork.baseline.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }

  log_config {
    enable = true
    filter = "ALL"
  }
}

# ===========================================================================
# DNS query logging
#
# CIS GCP v3.0 2.12 and NIST 800-53 AU-2 / SI-4. DNS is the highest-signal,
# lowest-volume telemetry available for detecting command-and-control and
# staged exfiltration, and it is off by default.
# ===========================================================================

resource "google_dns_policy" "logging" {
  name        = "${var.network_name}-dns-logging"
  project     = var.project_id
  description = "Enables DNS query logging for the baseline VPC (CIS GCP v3.0 2.12, NIST 800-53 AU-2, SI-4)."

  enable_logging = true

  networks {
    network_url = google_compute_network.baseline.id
  }
}
