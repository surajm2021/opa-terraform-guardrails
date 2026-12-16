# Every taggable resource carries the tags the organisation relies on for cost
# allocation, ownership and automation.
#
# A resource is taggable when the AWS provider tracks `tags_all` for it. That
# attribute already includes the provider's default_tags, so tags set once in the
# provider block count. Tags whose values are only known after apply are skipped
# rather than reported.
#
# Configure with a conftest data file (see examples/data/guardrails.yaml):
#
#   guardrails:
#     required_tags: [Owner, Environment, CostCenter]
#     tag_values:
#       Environment: [dev, staging, prod]
package terraform.aws.tags

import data.lib.terraform as tf

default required_tags := ["Owner", "Environment"]

required_tags := data.guardrails.required_tags

default tag_values := {}

tag_values := data.guardrails.tag_values

taggable(rc) if "tags_all" in object.keys(rc.change.after)

taggable(rc) if "tags_all" in object.keys(object.get(rc.change, "after_unknown", {}))

as_object(value) := value if {
	is_object(value)
} else := {}

# Effective tags: the resource's own tags plus the provider's default tags.
effective_tags(rc) := object.union(
	as_object(object.get(rc.change.after, "tags", {})),
	as_object(object.get(rc.change.after, "tags_all", {})),
)

# A tag counts as present when it has a non-blank value, or when its value is
# only known after apply.
has_tag(rc, key) if trim_space(effective_tags(rc)[key]) != ""

has_tag(rc, key) if tf.unknown(rc, "tags_all")

missing_tags(rc) := sort([key | some key in required_tags; not has_tag(rc, key)])

deny contains msg if {
	some rc in tf.planned
	taggable(rc)
	missing := missing_tags(rc)
	count(missing) > 0
	msg := concat("", [rc.address, ": missing required tags: ", concat(", ", missing)])
}

deny contains msg if {
	some rc in tf.planned
	taggable(rc)
	some key, allowed in tag_values
	value := effective_tags(rc)[key]
	trim_space(value) != ""
	not value in allowed
	msg := concat("", [
		sprintf(`%s: tag %s is "%s"; allowed values: `, [rc.address, key, value]),
		concat(", ", sort(allowed)),
	])
}
