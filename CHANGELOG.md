# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it is released.

## [Unreleased]

### Added

- `terraform.aws.kms` policy: deny symmetric keys without automatic rotation, rotation periods over
  `max_key_rotation_days` (default 365) and key policy statements that allow any principal without a
  condition; warn on deletion windows shorter than `min_key_deletion_window_days` (default 30).
- `terraform.aws.rds` policy: deny unencrypted RDS instances and Aurora clusters and publicly
  accessible instances; warn on backup retention below `min_backup_retention_days` (default 7) and
  on missing deletion protection. Read replicas are only checked for public access.
- `terraform.aws.network` policy: deny ingress from `0.0.0.0/0` or `::/0` that allows all protocols
  or reaches a sensitive port, across inline security group rules, `aws_security_group_rule` and
  `aws_vpc_security_group_ingress_rule`; the port list is configurable via `data.guardrails`.
- `terraform.aws.tags` policy: every taggable resource needs the required tags (default `Owner` and
  `Environment`, including provider `default_tags`), with optional allowed values per tag.
- `data.guardrails` settings loaded with conftest `--data`, and `examples/data/guardrails.yaml`.
- `terraform.aws.s3` policy: buckets must be covered by S3 Block Public Access (bucket-level or
  account-level) with all four settings enabled, public access blocks can't turn a setting off, and
  public canned ACLs are denied.
- `lib.terraform` helpers for reading plan JSON: planned and present resources, attribute values,
  unknown values, configuration blocks (root module and direct module calls) and references.
- Example plans in `examples/plans/`.
- README, contributing guide and this changelog.

[Unreleased]: https://github.com/surajm2021/opa-terraform-guardrails/commits/main
