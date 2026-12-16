# S3 buckets must not be public.
#
# - Every bucket needs S3 Block Public Access, either from an
#   aws_s3_bucket_public_access_block attached to it or from an account-level
#   aws_s3_account_public_access_block, with all four settings turned on.
# - Public canned ACLs are denied outright.
#
# A public access block counts as attached when its `bucket` argument refers to
# the bucket in the configuration (aws_s3_bucket.logs.id) or, when both names are
# known at plan time, names the same bucket.
package terraform.aws.s3

import data.lib.terraform as tf

block_settings := [
	"block_public_acls",
	"block_public_policy",
	"ignore_public_acls",
	"restrict_public_buckets",
]

public_acls := {"public-read", "public-read-write", "authenticated-read"}

# Every setting of a public access block that isn't explicitly true.
weak_settings(block) := {setting |
	some setting in block_settings
	tf.attr(block, setting, false) != true
}

attached(block, bucket) if tf.refers_to(block, "bucket", bucket)

attached(block, bucket) if {
	name := tf.attr(bucket, "bucket", "")
	name != ""
	tf.attr(block, "bucket", "") == name
}

account_blocked if {
	some block in tf.present_resources("aws_s3_account_public_access_block")
	count(weak_settings(block)) == 0
}

covered(bucket) if account_blocked

covered(bucket) if {
	some block in tf.present_resources("aws_s3_bucket_public_access_block")
	attached(block, bucket)
	count(weak_settings(block)) == 0
}

deny contains msg if {
	some bucket in tf.resources("aws_s3_bucket")
	not covered(bucket)
	msg := sprintf(
		"%s: no aws_s3_bucket_public_access_block with all four settings enabled covers this bucket",
		[bucket.address],
	)
}

deny contains msg if {
	some block in tf.resources("aws_s3_bucket_public_access_block")
	some setting in weak_settings(block)
	msg := sprintf("%s: %s must be true", [block.address, setting])
}

deny contains msg if {
	some block in tf.resources("aws_s3_account_public_access_block")
	some setting in weak_settings(block)
	msg := sprintf("%s: %s must be true", [block.address, setting])
}

deny contains msg if {
	some acl in tf.resources("aws_s3_bucket_acl")
	tf.attr(acl, "acl", "") in public_acls
	msg := sprintf(`%s: canned ACL "%s" makes the bucket public`, [acl.address, acl.change.after.acl])
}

deny contains msg if {
	some bucket in tf.resources("aws_s3_bucket")
	tf.attr(bucket, "acl", "") in public_acls
	msg := sprintf(`%s: canned ACL "%s" makes the bucket public`, [bucket.address, bucket.change.after.acl])
}
