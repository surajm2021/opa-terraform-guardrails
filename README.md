# opa-terraform-guardrails

![OPA](https://img.shields.io/badge/OPA-Rego%20v1-7D9199?logo=openpolicyagent&logoColor=white)
![conftest](https://img.shields.io/badge/conftest-ready-4B8BBE)
![Terraform](https://img.shields.io/badge/terraform-plan%20JSON-7B42BC?logo=terraform&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)

**Policy-as-code guardrails that check Terraform plans for common AWS security mistakes before
they are applied.**

Security reviews of Terraform pull requests tend to catch the same mistakes again and again: a
bucket without Block Public Access, a security group open to the internet on port 22, a database
that isn't encrypted. These OPA policies catch them automatically. They read the JSON form of a
Terraform plan, so they see the real values after variables, modules and defaults are resolved,
and they run anywhere [conftest](https://www.conftest.dev/) or
[OPA](https://www.openpolicyagent.org/) runs: a laptop, a CI job or a pull request check.

```text
$ conftest test --all-namespaces --policy policy examples/plans/s3-violations.json
FAIL - examples/plans/s3-violations.json - terraform.aws.s3 - aws_s3_bucket.assets: no aws_s3_bucket_public_access_block with all four settings enabled covers this bucket
FAIL - examples/plans/s3-violations.json - terraform.aws.s3 - aws_s3_bucket.exports: no aws_s3_bucket_public_access_block with all four settings enabled covers this bucket
FAIL - examples/plans/s3-violations.json - terraform.aws.s3 - aws_s3_bucket_acl.assets: canned ACL "public-read" makes the bucket public
FAIL - examples/plans/s3-violations.json - terraform.aws.s3 - aws_s3_bucket_public_access_block.assets: block_public_policy must be true
FAIL - examples/plans/s3-violations.json - terraform.aws.s3 - aws_s3_bucket_public_access_block.assets: restrict_public_buckets must be true
```

---

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Policies](#policies)
- [Configuration](#configuration)
- [How plans are read](#how-plans-are-read)
- [Running with OPA directly](#running-with-opa-directly)
- [Project layout](#project-layout)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [License](#license)

## How it works

```mermaid
flowchart LR
    TF["terraform plan<br/>-out tfplan"] --> JSON["terraform show -json<br/>plan.json"]
    JSON --> CT["conftest test<br/>--all-namespaces"]
    subgraph POL["policy/"]
        LIB["lib.terraform<br/>plan helpers"]
        S3["terraform.aws.s3"]
        TAGS["terraform.aws.tags"]
        NET["terraform.aws.network"]
        RDS["terraform.aws.rds"]
        KMS["terraform.aws.kms"]
    end
    DATA["--data<br/>guardrails.yaml"] -.-> POL
    CT --> POL
    POL --> OUT{"deny messages?"}
    OUT -->|"none"| PASS["exit 0<br/>apply can go ahead"]
    OUT -->|"one or more"| FAIL["exit 1<br/>fix before apply"]
    POL --> WARN["warn messages<br/>printed, don't fail<br/>(unless --fail-on-warn)"]
```

1. Terraform writes the plan, and `terraform show -json` turns it into JSON.
2. conftest loads every policy under `policy/` and evaluates each package's `deny` and `warn`
   rules against the plan.
3. Each message names the resource address and the problem. Any denial makes conftest exit with
   status 1, which fails the CI job. Warnings are printed as `WARN` and only fail the run with
   `--fail-on-warn`, so they suit advice you want to see without blocking a deploy.

Policies only judge resources the plan creates or updates. Resources being destroyed are ignored,
and unchanged resources only count when they satisfy a requirement (an existing public access
block, for example).

## Quick start

Install [conftest](https://www.conftest.dev/install/) (or OPA, see below), then:

```bash
git clone https://github.com/surajm2021/opa-terraform-guardrails.git

cd your-terraform-project
terraform init
terraform plan -out tfplan
terraform show -json tfplan > plan.json

conftest test --all-namespaces --policy ../opa-terraform-guardrails/policy plan.json
```

`--all-namespaces` matters: each policy lives in its own package (`terraform.aws.s3`, ...), and
without the flag conftest only evaluates the `main` package.

Try it on the included examples first:

```bash
conftest test --all-namespaces --policy policy examples/plans/s3-compliant.json     # passes
conftest test --all-namespaces --policy policy examples/plans/s3-violations.json    # 5 failures
conftest test --all-namespaces --policy policy examples/plans/tags-violations.json  # 2 failures
conftest test --all-namespaces --policy policy examples/plans/network-violations.json  # 4 failures
conftest test --all-namespaces --policy policy examples/plans/rds-violations.json  # 4 failures, 4 warnings
conftest test --all-namespaces --policy policy examples/plans/kms-violations.json  # 4 failures, 1 warning

# with organisation settings (an extra required tag and allowed values)
conftest test --all-namespaces --policy policy --data examples/data \
  examples/plans/tags-violations.json                                             # 4 failures
```

## Policies

| Package | Resource types | Denies |
|---------|----------------|--------|
| `terraform.aws.s3` | `aws_s3_bucket`, `aws_s3_bucket_public_access_block`, `aws_s3_account_public_access_block`, `aws_s3_bucket_acl` | Buckets not covered by Block Public Access with all four settings on; public access blocks with any setting off; `public-read`, `public-read-write` and `authenticated-read` canned ACLs |
| `terraform.aws.tags` | Every taggable resource | Missing or blank required tags (default `Owner`, `Environment`); tag values outside an allowed list |
| `terraform.aws.network` | `aws_security_group`, `aws_security_group_rule`, `aws_vpc_security_group_ingress_rule` | Ingress from `0.0.0.0/0` or `::/0` that allows all protocols or reaches a sensitive port (SSH, RDP, databases, caches, cluster APIs) |
| `terraform.aws.rds` | `aws_db_instance`, `aws_rds_cluster`, `aws_rds_cluster_instance` | Unencrypted storage; publicly accessible instances. Warns on short backup retention and missing deletion protection |
| `terraform.aws.kms` | `aws_kms_key`, `aws_kms_key_policy` | Symmetric keys without automatic rotation; rotation periods over 365 days; key policies that allow any principal without a condition. Warns on short deletion windows |

### `terraform.aws.s3`: no public buckets

A bucket passes when either:

- an `aws_s3_bucket_public_access_block` is attached to it with `block_public_acls`,
  `block_public_policy`, `ignore_public_acls` and `restrict_public_buckets` all `true`; or
- the plan contains an `aws_s3_account_public_access_block` (new or existing) with all four
  settings `true`, which covers every bucket in the account.

A public access block counts as attached when its `bucket` argument refers to the bucket in the
configuration (`bucket = aws_s3_bucket.logs.id`), which works even though the bucket ID isn't
known until apply. When both bucket names are known at plan time, a matching name counts too.

Public canned ACLs are denied whether they're set on `aws_s3_bucket_acl` or on the legacy `acl`
argument of `aws_s3_bucket`.

**Intentionally public buckets** (static websites behind CloudFront are the usual case) are better
served by a private bucket with an origin access control. Exceptions through a data file are on
the [roadmap](#roadmap).

### `terraform.aws.tags`: required tags

Tags drive cost allocation, ownership and automation, and missing ones are painful to backfill.
The policy applies to every resource the AWS provider can tag (those with a `tags_all`
attribute in the plan) and reports, in one message per resource, every required tag that is
missing or blank:

```text
FAIL - plan.json - terraform.aws.tags - aws_instance.web: missing required tags: CostCenter, Owner
FAIL - plan.json - terraform.aws.tags - aws_security_group.web: tag Environment is "production"; allowed values: dev, prod, staging
```

- `tags_all` includes the provider's `default_tags`, so tags set once in the provider block count
  for every resource. That's the easiest way to satisfy this policy.
- A tag counts as present if its value is only known after apply.
- Resources that can't be tagged (public access blocks, IAM policy attachments, ...) are ignored.

### `terraform.aws.network`: no internet-facing admin or data ports

Opening SSH to the world "just for a minute" is how a lot of incidents start. The policy checks
every way Terraform can add an ingress rule:

| Resource | Where the rule is |
|----------|-------------------|
| `aws_security_group` | inline `ingress` blocks (`cidr_blocks`, `ipv6_cidr_blocks`) |
| `aws_security_group_rule` | `type = "ingress"` (`cidr_blocks`, `ipv6_cidr_blocks`) |
| `aws_vpc_security_group_ingress_rule` | `cidr_ipv4`, `cidr_ipv6` |

A rule is denied when its source is `0.0.0.0/0` or `::/0` and either it allows every protocol
(`-1`), or its TCP/UDP port range includes a sensitive port. Wide ranges are reported once, with
every sensitive port they expose:

```text
FAIL - plan.json - terraform.aws.network - aws_security_group.bastion: ingress from 0.0.0.0/0 on port 22 exposes 22 (SSH)
FAIL - plan.json - terraform.aws.network - aws_vpc_security_group_ingress_rule.wide_open: ingress from 0.0.0.0/0 on ports 1000-7000 exposes 1433 (SQL Server), 1521 (Oracle), ...
```

Default sensitive ports: 22 (SSH), 23 (Telnet), 135 (MS RPC), 445 (SMB), 1433 (SQL Server),
1521 (Oracle), 2375/2376 (Docker API), 3306 (MySQL), 3389 (RDP), 5432 (PostgreSQL), 5601 (Kibana),
6379 (Redis), 6443 (Kubernetes API), 9200 (Elasticsearch), 11211 (Memcached) and 27017 (MongoDB).
Web ports 80 and 443 are allowed from anywhere, and rules whose source is another security group
or a private range are fine. Egress rules aren't checked.

Instead of opening SSH or RDP, use AWS Systems Manager Session Manager, which needs no inbound
ports at all.

### `terraform.aws.rds`: encrypted, private databases

| Rule | Level | Applies to |
|------|-------|------------|
| `storage_encrypted` must be `true` | deny | `aws_db_instance`, `aws_rds_cluster` |
| `publicly_accessible` must be `false` | deny | `aws_db_instance`, `aws_rds_cluster_instance` |
| `backup_retention_period` of at least 7 days | warn | `aws_db_instance`, `aws_rds_cluster` |
| `deletion_protection` turned on | warn | `aws_db_instance`, `aws_rds_cluster` |

```text
FAIL - plan.json - terraform.aws.rds - aws_db_instance.legacy: storage_encrypted must be true
FAIL - plan.json - terraform.aws.rds - aws_rds_cluster_instance.reports_1: publicly_accessible must be false
WARN - plan.json - terraform.aws.rds - aws_rds_cluster.reports: backup_retention_period is 1; keep at least 7 days of automated backups
```

- Encryption can't be added to an existing database in place: it means a snapshot, an encrypted
  copy and a restore. Catching it in the plan that creates the database saves that migration.
- Read replicas (`replicate_source_db` set) inherit encryption, backups and lifecycle from their
  source, so they're only checked for public access.
- Aurora instances are checked through their cluster for encryption and backups, and through
  `aws_rds_cluster_instance` for public access. Aurora Serverless v1 clusters are always encrypted.
- The backup threshold is `guardrails.min_backup_retention_days` in the data file.

### `terraform.aws.kms`: rotating keys with tight policies

| Rule | Level |
|------|-------|
| Symmetric encryption keys set `enable_key_rotation = true` | deny |
| `rotation_period_in_days` is at most 365 | deny |
| No key policy statement allows `"*"` (or `{"AWS": "*"}`) without a `Condition` | deny |
| `deletion_window_in_days` is at least 30 | warn |

```text
FAIL - plan.json - terraform.aws.kms - aws_kms_key.logs: enable_key_rotation must be true
FAIL - plan.json - terraform.aws.kms - aws_kms_key.shared: key policy statement "AllowAll" allows any principal without a condition
WARN - plan.json - terraform.aws.kms - aws_kms_key.shared: deletion_window_in_days is 7; use at least 30 so an accidental deletion can be cancelled
```

- Asymmetric (`RSA_*`, `ECC_*`) and HMAC keys can't rotate automatically, so they're not
  required to.
- A wildcard principal is fine when a condition narrows it, which is the usual way to share a key
  with a whole AWS Organization (`aws:PrincipalOrgID`). Statements are named by `Sid`, or by
  position (`#2`) when they have none.
- Key policies are read from the `policy` argument of `aws_kms_key` and from `aws_kms_key_policy`.
  Policies that are only known after apply are skipped.
- A 30-day deletion window gives time to notice and cancel a scheduled deletion; anything encrypted
  with a deleted key is unrecoverable.

## Configuration

Policies that need organisation-specific values read them from `data.guardrails`, which conftest
loads from YAML or JSON files passed with `--data`. Without a data file, the defaults apply.

```yaml
# examples/data/guardrails.yaml
guardrails:
  required_tags:          # default: [Owner, Environment]
    - Owner
    - Environment
    - CostCenter
  tag_values:             # default: no restrictions
    Environment: [dev, staging, prod]
```

```bash
conftest test --all-namespaces --policy policy --data examples/data plan.json
```

| Key | Used by | Default |
|-----|---------|---------|
| `guardrails.required_tags` | `terraform.aws.tags` | `["Owner", "Environment"]` |
| `guardrails.tag_values` | `terraform.aws.tags` | `{}` (any value) |
| `guardrails.min_backup_retention_days` | `terraform.aws.rds` | `7` |
| `guardrails.max_key_rotation_days` | `terraform.aws.kms` | `365` |
| `guardrails.min_key_deletion_window_days` | `terraform.aws.kms` | `30` |
| `guardrails.sensitive_ports` | `terraform.aws.network` | the list above, as `{"22": "SSH", ...}` (port numbers as strings) |

## How plans are read

The shared helpers in `policy/lib/terraform.rego` (package `lib.terraform`) keep the policies short
and consistent:

| Helper | Returns |
|--------|---------|
| `planned` | Managed resources the plan creates or updates |
| `present` | Managed resources that exist after the apply, including unchanged ones |
| `resources(type)` / `present_resources(type)` | The same, filtered by resource type |
| `attr(rc, name, fallback)` | An attribute's planned value, or `fallback` when it's missing or null |
| `unknown(rc, name)` | Whether the value is only known after apply |
| `config(rc)` | The resource's configuration block, from the root module or a module it calls directly |
| `refers_to(rc, name, target)` | Whether argument `name` of `rc` references `target` in the configuration |

Limits worth knowing:

- Configuration references are followed for the root module and modules called directly from it.
  Deeper nesting falls back to matching known names.
- Resources created with `count` or `for_each` are matched by known names, since their
  configuration references use `count.index` or `each.key`.

## Running with OPA directly

conftest isn't required. With the OPA CLI:

```bash
opa eval --format pretty --data policy --input plan.json 'data.terraform.aws[_].deny'
```

An empty result means the plan passes.

## Project layout

```text
opa-terraform-guardrails/
├── policy/
│   ├── lib/
│   │   └── terraform.rego   # plan helpers shared by every policy
│   └── aws/
│       ├── s3.rego          # terraform.aws.s3
│       ├── tags.rego        # terraform.aws.tags
│       ├── network.rego     # terraform.aws.network
│       ├── rds.rego         # terraform.aws.rds
│       └── kms.rego         # terraform.aws.kms
├── examples/
│   ├── data/                # example guardrail settings for --data
│   └── plans/               # sample `terraform show -json` output, passing and failing
├── CHANGELOG.md
└── CONTRIBUTING.md
```

## Roadmap

- [ ] `opa test` suites with plan fixtures
- [ ] CI: `opa fmt`, `opa check`, `opa test` and `conftest verify`
- [ ] Exceptions via a data file
- [ ] IAM: no wildcard actions on all resources
- [ ] EBS encryption
- [ ] CloudTrail log file validation
- [ ] GitHub Action example gating Terraform plans

Changes are recorded in [CHANGELOG.md](CHANGELOG.md).

## Contributing

Issues and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first; in
short: one policy or fix per pull request, a passing and a failing example plan for every rule,
and messages that start with the resource address.

Idea, design and AWS testing by Suraj Shinare. The code was written with AI tools.

## License

[MIT](LICENSE)
