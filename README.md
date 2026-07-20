# terraform-sentinel

A zero-dependency Terraform plan security scanner written in Python. Catches insecure IaC patterns before they reach your cloud — wildcard IAM, public S3, exposed ports, missing encryption, and hardcoded secrets.

## How it works

1. You run `terraform plan` and export the plan as JSON
2. `terraform-sentinel` parses the JSON and inspects every resource being created or updated
3. Findings are printed with severity, the rule that triggered, and a plain-English explanation
4. Exits code 1 on any CRITICAL or HIGH finding — blocks your CI/CD pipeline

## Rules

| Rule | Severity | What it catches |
|------|----------|-----------------|
| `IAM_WILDCARD_ACTION` | CRITICAL | IAM policy with `Action: *` |
| `IAM_WILDCARD_RESOURCE` | HIGH | IAM action scoped to `Resource: *` |
| `S3_PUBLIC_ACCESS_ENABLED` | HIGH | S3 public access block disabled |
| `S3_NO_ENCRYPTION` | MEDIUM | S3 bucket without server-side encryption |
| `SG_OPEN_SENSITIVE_PORT` | CRITICAL | SSH/RDP/DB port open to 0.0.0.0/0 |
| `RDS_NOT_ENCRYPTED` | HIGH | RDS instance without storage encryption |
| `EBS_NOT_ENCRYPTED` | HIGH | EBS volume without encryption |
| `EFS_NOT_ENCRYPTED` | HIGH | EFS file system without encryption |
| `CLOUDTRAIL_NO_LOG_VALIDATION` | HIGH | CloudTrail log file validation off |
| `CLOUDTRAIL_NO_KMS` | MEDIUM | CloudTrail not encrypted with KMS |
| `HARDCODED_SECRET` | CRITICAL | AWS keys, passwords, tokens in resource values |

## Usage

```bash
# Generate a Terraform plan JSON
terraform plan -out=tfplan
terraform show -json tfplan > plan.json

# Scan it
python3 terraform-sentinel.py plan.json
```

## Example Output

```
Scanning: plan.json

  TERRAFORM SENTINEL  (3 findings)
  ────────────────────────────────────────────────────────────────────────────
  SEVERITY     RULE                                 RESOURCE
  ────────────────────────────────────────────────────────────────────────────
  CRITICAL     IAM_WILDCARD_ACTION                  aws_iam_policy.deployer
               ↳ Policy allows Action:* — grants unlimited AWS permissions

  CRITICAL     SG_OPEN_SENSITIVE_PORT               aws_security_group.bastion
               ↳ Port 22 (SSH) open to 0.0.0.0/0 — expose only through VPN

  MEDIUM       S3_NO_ENCRYPTION                     aws_s3_bucket.artifacts
               ↳ S3 bucket has no server-side encryption

  ────────────────────────────────────────────────────────────────────────────
  Summary: 2 CRITICAL · 1 MEDIUM
```

## CI/CD Integration

```yaml
# .github/workflows/security-scan.yml
name: Terraform Security Scan
on: [pull_request]

jobs:
  sentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
      - name: Plan
        run: |
          terraform init
          terraform plan -out=tfplan
          terraform show -json tfplan > plan.json
      - name: Security scan
        run: python3 terraform-sentinel.py plan.json
        # Exits 1 on CRITICAL/HIGH — blocks merge
```

## Zero dependencies

stdlib only: `json`, `re`, `sys`, `os`

## License

MIT — Eric Fong (github.com/opsec12)
