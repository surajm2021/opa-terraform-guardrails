# Customer managed KMS keys rotate, and their key policies don't open them up to
# everyone.
#
# deny:
# - symmetric encryption keys (the default key spec and usage) without
#   enable_key_rotation = true; asymmetric and HMAC keys can't rotate
#   automatically and are skipped;
# - a rotation period longer than max_key_rotation_days (default 365);
# - key policy statements that Allow any principal ("*") without a Condition.
#
# warn:
# - deletion_window_in_days shorter than min_key_deletion_window_days (default 30).
package terraform.aws.kms

import data.lib.terraform as tf

default max_key_rotation_days := 365

max_key_rotation_days := data.guardrails.max_key_rotation_days

default min_key_deletion_window_days := 30

min_key_deletion_window_days := data.guardrails.min_key_deletion_window_days

symmetric(rc) if {
	tf.attr(rc, "customer_master_key_spec", "SYMMETRIC_DEFAULT") == "SYMMETRIC_DEFAULT"
	tf.attr(rc, "key_usage", "ENCRYPT_DECRYPT") == "ENCRYPT_DECRYPT"
}

deny contains msg if {
	some rc in tf.resources("aws_kms_key")
	symmetric(rc)
	tf.attr(rc, "enable_key_rotation", false) != true
	msg := sprintf("%s: enable_key_rotation must be true", [rc.address])
}

deny contains msg if {
	some rc in tf.resources("aws_kms_key")
	days := tf.attr(rc, "rotation_period_in_days", 0)
	days > max_key_rotation_days
	msg := sprintf(
		"%s: rotation_period_in_days is %d; rotate at least every %d days",
		[rc.address, days, max_key_rotation_days],
	)
}

warn contains msg if {
	some rc in tf.resources("aws_kms_key")
	days := tf.attr(rc, "deletion_window_in_days", 30)
	days < min_key_deletion_window_days
	msg := sprintf(
		"%s: deletion_window_in_days is %d; use at least %d so an accidental deletion can be cancelled",
		[rc.address, days, min_key_deletion_window_days],
	)
}

# Key policy statements, from the policy argument of aws_kms_key or from
# aws_kms_key_policy. Policies that are only known after apply are skipped.
policy_holders := tf.resources("aws_kms_key") | tf.resources("aws_kms_key_policy")

policy_statements contains [rc, i, statement] if {
	some rc in policy_holders
	text := tf.attr(rc, "policy", "")
	text != ""
	doc := json.unmarshal(text)
	statements := as_array(doc.Statement)
	some i, statement in statements
}

as_array(value) := value if {
	is_array(value)
} else := [value]

any_principal(statement) if statement.Principal == "*"

any_principal(statement) if statement.Principal.AWS == "*"

any_principal(statement) if "*" in statement.Principal.AWS

deny contains msg if {
	some entry in policy_statements
	[rc, i, statement] := entry
	statement.Effect == "Allow"
	any_principal(statement)
	not statement.Condition
	name := statement_name(statement, i)
	msg := concat("", [rc.address, ": key policy statement ", name, " allows any principal without a condition"])
}

# The statement's Sid in quotes, or its position (#0, #1, ...) when it has none.
statement_name(statement, i) := concat("", [`"`, statement.Sid, `"`]) if {
	is_string(statement.Sid)
	statement.Sid != ""
} else := concat("", ["#", format_int(i, 10)])
