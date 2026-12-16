# Helpers for reading `terraform show -json` plan output.
#
# Policies work on resource_changes: every managed resource Terraform plans to
# create, update or leave alone, with its values after the change. Resources
# being destroyed are ignored, since a guardrail can't object to something
# going away.
package lib.terraform

# Resources that will exist after the apply (created, updated or unchanged).
planned contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	not "delete" in rc.change.actions
	not rc.change.actions == ["no-op"]
}

# Resources that will exist after the apply, including unchanged ones. Use this
# when an existing resource can satisfy a requirement (for example, a public
# access block that is already in place).
present contains rc if {
	some rc in input.resource_changes
	rc.mode == "managed"
	not "delete" in rc.change.actions
}

# planned resources of one type.
resources(type) := {rc | some rc in planned; rc.type == type}

# present resources of one type.
present_resources(type) := {rc | some rc in present; rc.type == type}

# The value of attribute `name` after the change, or `fallback` when it is
# missing or null.
attr(rc, name, fallback) := value if {
	value := rc.change.after[name]
	value != null
} else := fallback

# True when Terraform can't know the attribute's value until apply.
unknown(rc, name) if rc.change.after_unknown[name] == true

# Address of the resource relative to its module ("aws_s3_bucket.logs" for
# "module.storage.aws_s3_bucket.logs"), which is how the configuration block
# and expression references name it.
relative_address(rc) := trim_prefix(rc.address, concat("", [rc.module_address, "."])) if {
	rc.module_address
} else := rc.address

# The configuration block for a resource in the root module or a module called
# directly from it.
config(rc) := resource if {
	not rc.module_address
	some resource in input.configuration.root_module.resources
	resource.address == rc.address
}

config(rc) := resource if {
	name := trim_prefix(rc.module_address, "module.")
	not contains(name, ".")
	some resource in input.configuration.root_module.module_calls[name].module.resources
	resource.address == relative_address(rc)
}

# References in the configuration expression for attribute `name`, such as
# ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"].
references(rc, name) := refs if {
	refs := config(rc).expressions[name].references
} else := []

# True when attribute `name` of rc refers to resource `target` in the same module.
refers_to(rc, name, target) if {
	object.get(rc, "module_address", "") == object.get(target, "module_address", "")
	some ref in references(rc, name)
	startswith(concat("", [ref, "."]), concat("", [relative_address(target), "."]))
}
