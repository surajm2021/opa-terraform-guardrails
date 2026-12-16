# Contributing to opa-terraform-guardrails

Thanks for helping make Terraform changes safer. These policies block deployments, so a false
positive costs someone an afternoon and a false negative lets a real problem through. This guide
explains how to write a policy that avoids both.

## Principles

- **Judge the plan, not the code.** Policies read `terraform show -json` output, where variables,
  modules and defaults are already resolved. Use the helpers in `policy/lib/terraform.rego` rather
  than walking `resource_changes` by hand.
- **Only judge what changes.** Use `tf.resources(type)` (created or updated resources) for the
  thing being checked. Use `tf.present_resources(type)` only when an existing resource can satisfy
  a requirement.
- **Unknown is not wrong.** Values that are only known after apply (`after_unknown`) must not cause
  a denial on their own. Follow configuration references instead, or skip the check.
- **Messages people can act on.** Every message starts with the resource address, then says what
  is wrong and what to set: `aws_db_instance.orders: storage_encrypted must be true`.
- **Rego v1.** Use `if`, `contains` and `in`; no `import rego.v1` needed with OPA 1.x.

## Development setup

You need [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) 1.x and
[conftest](https://www.conftest.dev/install/).

```bash
git clone https://github.com/surajm2021/opa-terraform-guardrails.git
cd opa-terraform-guardrails

opa fmt --write policy/
opa check policy/
conftest test --all-namespaces --policy policy examples/plans/*.json
```

## Adding a policy

1. **One package per concern**, named `terraform.aws.<area>` in `policy/aws/<area>.rego`.
2. **Start with a comment block** explaining what the policy denies and why, and any case it
   deliberately allows.
3. **Write `deny` rules** (and `warn` for advice that shouldn't block) that produce one message per
   resource and problem.
4. **Add example plans** in `examples/plans/`: one that passes and one that shows every denial.
   Real `terraform show -json` output is best; trim it to the resources that matter and replace
   account IDs and names.
5. **Document it** in the README's policy table, with a short section on what passes, and add a
   line under `Unreleased` in `CHANGELOG.md`.

## Commit messages

- Imperative mood, capitalised, no trailing full stop: `Add RDS encryption policy`.
- Subject under about 72 characters; explain edge cases in the body.

## Pull request checklist

- [ ] `opa fmt`, `opa check` and conftest runs are clean
- [ ] passing and failing example plans included
- [ ] no denial based only on unknown values
- [ ] README and CHANGELOG updated

## License

By contributing you agree that your contributions are licensed under the [MIT License](LICENSE).
