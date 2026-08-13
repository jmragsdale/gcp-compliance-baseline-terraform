output "key_ids" {
  description = "Domain name to fully qualified crypto key ID, consumed by the logging, SCC and network modules for CMEK."
  value       = { for domain, key in google_kms_crypto_key.domain : domain => key.id }
}

output "key_ring_ids" {
  description = "Domain name to key ring ID."
  value       = { for domain, ring in google_kms_key_ring.domain : domain => ring.id }
}

output "audit_key_id" {
  description = "Key protecting audit evidence. Null when the audit domain is not in data_domains."
  value       = try(google_kms_crypto_key.domain["audit"].id, null)
}

output "rotation_period" {
  description = "Effective rotation period, echoed for the evidence bundle."
  value       = var.rotation_period
}

output "protection_level" {
  description = "Effective protection level, echoed for the evidence bundle."
  value       = var.protection_level
}
