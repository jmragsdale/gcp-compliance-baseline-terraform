# ===========================================================================
# Cloud Asset Inventory feed
#
# CM-8 (system component inventory) and AU-2. The control family everyone
# skips, because "inventory" sounds administrative. It is not: without a
# complete, current inventory you cannot answer whether a control applies
# everywhere it should, which makes every coverage claim in this repo
# unfalsifiable.
#
# The feed publishes on change rather than on a schedule, so the record of
# "when did this resource start existing" is exact rather than "sometime in the
# last 24 hours".
# ===========================================================================

resource "google_pubsub_topic" "asset_feed" {
  count = var.enable_asset_feed ? 1 : 0

  name    = "asset-inventory-feed"
  project = var.project_id
  labels  = merge(var.labels, { purpose = "asset-inventory" })

  message_storage_policy {
    allowed_persistence_regions = var.allowed_message_regions
  }

  kms_key_name               = var.kms_key_id
  message_retention_duration = "604800s"
}

# CM-8(1) / CM-3. Resource lifecycle: every create, update and delete of every
# asset type in the organization.
resource "google_cloud_asset_organization_feed" "resources" {
  count = var.org_scoped && var.enable_asset_feed ? 1 : 0

  billing_project = var.project_id
  org_id          = var.org_id
  feed_id         = "compliance-baseline-resources"
  content_type    = "RESOURCE"

  # Every asset type. Narrowing this is the usual first cost optimisation and
  # the usual first inventory gap.
  asset_types = [".*"]

  feed_output_config {
    pubsub_destination {
      topic = google_pubsub_topic.asset_feed[0].id
    }
  }
}

# AC-2(4) / AU-2. IAM policy changes across the whole org, in near real time.
# This is the feed that answers "who was granted what, when" without waiting
# for a log query to finish.
resource "google_cloud_asset_organization_feed" "iam_policies" {
  count = var.org_scoped && var.enable_asset_feed ? 1 : 0

  billing_project = var.project_id
  org_id          = var.org_id
  feed_id         = "compliance-baseline-iam"
  content_type    = "IAM_POLICY"
  asset_types     = [".*"]

  feed_output_config {
    pubsub_destination {
      topic = google_pubsub_topic.asset_feed[0].id
    }
  }
}
