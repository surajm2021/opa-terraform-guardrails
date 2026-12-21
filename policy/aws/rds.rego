# RDS databases are encrypted at rest and not reachable from the internet.
#
# deny:
# - aws_db_instance and aws_rds_cluster without storage_encrypted = true
#   (read replicas inherit encryption from their source and are skipped; Aurora
#   Serverless v1 clusters are always encrypted);
# - aws_db_instance and aws_rds_cluster_instance with publicly_accessible = true.
#
# warn:
# - automated backups kept for fewer than min_backup_retention_days (default 7);
# - deletion_protection turned off.
# Read replicas are skipped for the warnings: their backups and lifecycle follow
# the source database.
package terraform.aws.rds

import data.lib.terraform as tf

default min_backup_retention_days := 7

min_backup_retention_days := data.guardrails.min_backup_retention_days

# Standalone instances (Aurora instances are aws_rds_cluster_instance).
instances contains rc if {
	some rc in tf.resources("aws_db_instance")
	not startswith(tf.attr(rc, "engine", ""), "aurora")
}

replica(rc) if tf.attr(rc, "replicate_source_db", "") != ""

databases contains rc if {
	some rc in instances
	not replica(rc)
}

databases contains rc if some rc in tf.resources("aws_rds_cluster")

always_encrypted(rc) if {
	rc.type == "aws_rds_cluster"
	tf.attr(rc, "engine_mode", "") == "serverless"
}

deny contains msg if {
	some rc in databases
	not always_encrypted(rc)
	tf.attr(rc, "storage_encrypted", false) != true
	msg := sprintf("%s: storage_encrypted must be true", [rc.address])
}

# Everything that can be made publicly accessible.
endpoints := instances | tf.resources("aws_rds_cluster_instance")

deny contains msg if {
	some rc in endpoints
	tf.attr(rc, "publicly_accessible", false) == true
	msg := sprintf("%s: publicly_accessible must be false", [rc.address])
}

warn contains msg if {
	some rc in databases
	days := tf.attr(rc, "backup_retention_period", 0)
	days < min_backup_retention_days
	msg := sprintf(
		"%s: backup_retention_period is %d; keep at least %d days of automated backups",
		[rc.address, days, min_backup_retention_days],
	)
}

warn contains msg if {
	some rc in databases
	tf.attr(rc, "deletion_protection", false) != true
	msg := sprintf("%s: deletion_protection is off", [rc.address])
}
