#!/usr/bin/env python3
"""
terraform-sentinel — Terraform Plan Security Scanner
Scans a Terraform plan JSON for insecure IaC patterns before apply.

Usage:
    terraform plan -out=tfplan
    terraform show -json tfplan > plan.json
    python3 terraform-sentinel.py plan.json

Exits code 1 if CRITICAL or HIGH findings exist (CI/CD safe).
Zero dependencies — stdlib only.
"""

import json
import re
import sys
import os
from typing import List

# ── ANSI Colors ───────────────────────────────────────────────────────────────

RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"


# ── Finding ───────────────────────────────────────────────────────────────────

class Finding:
    def __init__(self, severity: str, resource: str, rule: str, detail: str):
        self.severity = severity   # CRITICAL | HIGH | MEDIUM | LOW
        self.resource = resource   # e.g. aws_iam_policy.my_policy
        self.rule     = rule       # e.g. IAM_WILDCARD_ACTION
        self.detail   = detail     # human-readable explanation

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


# ── Plan Loading ──────────────────────────────────────────────────────────────

def load_plan(path: str) -> dict:
    """Read and parse a Terraform plan JSON file."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"{RED}Error: file not found: {path}{RESET}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"{RED}Error: invalid JSON in {path}: {e}{RESET}")
        sys.exit(1)


def get_resources(plan: dict) -> list:
    """Return only resources that are being created or updated (not no-ops)."""
    return [
        r for r in plan.get("resource_changes", [])
        if r.get("change", {}).get("actions", []) != ["no-op"]
    ]


# ── Rules ─────────────────────────────────────────────────────────────────────
#
# Each rule is a function:  check_xxx(resource: dict, findings: list) -> None
# It inspects one resource and appends Finding objects to the list.
#
# HOW IT WORKS:
#   Terraform plan JSON has a "resource_changes" array.
#   Each entry looks like:
#     {
#       "address": "aws_iam_policy.my_policy",
#       "type":    "aws_iam_policy",
#       "change":  { "actions": ["create"], "after": { ... resource config ... } }
#     }
#   We inspect "after" (what the resource will look like after apply).

def check_iam_wildcard(resource: dict, findings: List[Finding]):
    """
    Rule: IAM_WILDCARD_ACTION / IAM_WILDCARD_RESOURCE
    What:  IAM policies that allow Action: "*" or apply to Resource: "*"
    Why:   Wildcard actions grant unlimited AWS permissions — any compromise
           of that principal is a full account takeover.
    """
    rtype = resource.get("type", "")
    name  = resource.get("address", "")

    if rtype not in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"):
        return

    after      = resource.get("change", {}).get("after", {}) or {}
    policy_raw = after.get("policy") or after.get("policy_document", "")

    # Policy document may be a JSON string or already a dict
    if isinstance(policy_raw, str):
        try:
            policy = json.loads(policy_raw)
        except (json.JSONDecodeError, TypeError):
            return
    elif isinstance(policy_raw, dict):
        policy = policy_raw
    else:
        return

    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue

        actions   = stmt.get("Action", [])
        resources = stmt.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]

        if "*" in actions or "iam:*" in actions:
            findings.append(Finding(
                severity="CRITICAL",
                resource=name,
                rule="IAM_WILDCARD_ACTION",
                detail="Policy allows Action:* — grants unlimited AWS permissions to this principal",
            ))

        if "*" in resources and any(a.startswith("iam:") for a in actions):
            findings.append(Finding(
                severity="HIGH",
                resource=name,
                rule="IAM_WILDCARD_RESOURCE",
                detail="IAM action applies to Resource:* — overly permissive, scope to specific ARNs",
            ))


def check_s3_public(resource: dict, findings: List[Finding]):
    """
    Rule: S3_PUBLIC_ACCESS_ENABLED / S3_NO_ENCRYPTION
    What:  S3 buckets with public access unblocked or no server-side encryption.
    Why:   Public S3 buckets are responsible for the majority of cloud data breaches.
           Encryption at rest is a baseline compliance requirement (SOC 2, HIPAA).
    """
    rtype = resource.get("type", "")
    name  = resource.get("address", "")
    after = resource.get("change", {}).get("after", {}) or {}

    if rtype == "aws_s3_bucket_public_access_block":
        for flag in ("block_public_acls", "block_public_policy",
                     "ignore_public_acls", "restrict_public_buckets"):
            if not after.get(flag, True):
                findings.append(Finding(
                    severity="HIGH",
                    resource=name,
                    rule="S3_PUBLIC_ACCESS_ENABLED",
                    detail=f"{flag} is false — bucket may be publicly accessible from the internet",
                ))

    if rtype == "aws_s3_bucket":
        if not after.get("server_side_encryption_configuration"):
            findings.append(Finding(
                severity="MEDIUM",
                resource=name,
                rule="S3_NO_ENCRYPTION",
                detail="S3 bucket has no server-side encryption — enable AES-256 or aws:kms",
            ))


def check_security_groups(resource: dict, findings: List[Finding]):
    """
    Rule: SG_OPEN_SENSITIVE_PORT / SG_OPEN_ALL_PORTS
    What:  Security group ingress rules that allow 0.0.0.0/0 on management or
           database ports.
    Why:   Exposing SSH, RDP, or database ports to the internet invites brute-force
           attacks and is flagged by every cloud security benchmark (CIS, AWS Foundational).
    """
    rtype = resource.get("type", "")
    name  = resource.get("address", "")

    SENSITIVE_PORTS = {
        22: "SSH", 3389: "RDP", 1433: "MSSQL",
        3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB",
    }

    if rtype not in ("aws_security_group", "aws_security_group_rule",
                     "aws_vpc_security_group_ingress_rule"):
        return

    after = resource.get("change", {}).get("after", {}) or {}

    # Standalone sg rule resource
    if rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
        cidrs      = after.get("cidr_blocks", []) or [after.get("cidr_ipv4", "")]
        from_port  = after.get("from_port", 0)
        to_port    = after.get("to_port", 0)
        if isinstance(cidrs, str):
            cidrs = [cidrs]
        if "0.0.0.0/0" in cidrs or "::/0" in cidrs:
            for port, svc in SENSITIVE_PORTS.items():
                if from_port <= port <= to_port:
                    findings.append(Finding(
                        severity="CRITICAL",
                        resource=name,
                        rule="SG_OPEN_SENSITIVE_PORT",
                        detail=f"Port {port} ({svc}) open to 0.0.0.0/0 — expose only through VPN or bastion",
                    ))
        return

    # Inline ingress rules on aws_security_group
    for rule in after.get("ingress", []) or []:
        cidrs     = rule.get("cidr_blocks", []) or []
        from_port = rule.get("from_port", 0)
        to_port   = rule.get("to_port", 0)
        if "0.0.0.0/0" in cidrs or "::/0" in rule.get("ipv6_cidr_blocks", []):
            for port, svc in SENSITIVE_PORTS.items():
                if from_port <= port <= to_port:
                    findings.append(Finding(
                        severity="CRITICAL",
                        resource=name,
                        rule="SG_OPEN_SENSITIVE_PORT",
                        detail=f"Port {port} ({svc}) open to 0.0.0.0/0",
                    ))


def check_kms_encryption(resource: dict, findings: List[Finding]):
    """
    Rule: RDS_NOT_ENCRYPTED / EBS_NOT_ENCRYPTED / EFS_NOT_ENCRYPTED
    What:  Compute/storage resources without encryption at rest.
    Why:   Encryption at rest is a hard requirement for SOC 2, HIPAA, and FedRAMP.
           Unencrypted RDS/EBS means anyone with raw disk access reads your data.
    """
    rtype = resource.get("type", "")
    name  = resource.get("address", "")
    after = resource.get("change", {}).get("after", {}) or {}

    checks = {
        "aws_db_instance":    ("storage_encrypted", "RDS_NOT_ENCRYPTED",
                               "RDS storage_encrypted is false — data at rest is unprotected"),
        "aws_ebs_volume":     ("encrypted",          "EBS_NOT_ENCRYPTED",
                               "EBS volume encrypted is false — enable before attaching to EC2"),
        "aws_efs_file_system":("encrypted",          "EFS_NOT_ENCRYPTED",
                               "EFS file system encrypted is false"),
    }

    if rtype in checks:
        field, rule, detail = checks[rtype]
        if not after.get(field, False):
            findings.append(Finding(severity="HIGH", resource=name, rule=rule, detail=detail))


def check_cloudtrail(resource: dict, findings: List[Finding]):
    """
    Rule: CLOUDTRAIL_NO_LOG_VALIDATION / CLOUDTRAIL_NO_KMS / CLOUDTRAIL_NO_GLOBAL_EVENTS
    What:  CloudTrail configurations that weaken audit trail integrity.
    Why:   An attacker who disables or tampers with CloudTrail logs can hide their
           tracks. Log validation and KMS encryption are CIS AWS benchmark requirements.
    """
    if resource.get("type") != "aws_cloudtrail":
        return

    name  = resource.get("address", "")
    after = resource.get("change", {}).get("after", {}) or {}

    if not after.get("enable_log_file_validation", False):
        findings.append(Finding(
            severity="HIGH",
            resource=name,
            rule="CLOUDTRAIL_NO_LOG_VALIDATION",
            detail="Log file validation disabled — logs can be deleted or tampered without detection",
        ))

    if not after.get("kms_key_id"):
        findings.append(Finding(
            severity="MEDIUM",
            resource=name,
            rule="CLOUDTRAIL_NO_KMS",
            detail="CloudTrail not encrypted with KMS — logs readable by any principal with S3 access",
        ))

    if not after.get("include_global_service_events", True):
        findings.append(Finding(
            severity="MEDIUM",
            resource=name,
            rule="CLOUDTRAIL_NO_GLOBAL_EVENTS",
            detail="Global service events (IAM, STS, Route53) not captured — blind spot for identity attacks",
        ))


def check_hardcoded_secrets(resource: dict, findings: List[Finding]):
    """
    Rule: HARDCODED_SECRET
    What:  Detects AWS keys, passwords, tokens hardcoded in resource values.
    Why:   Secrets committed to IaC plans end up in Terraform state files and version
           control. Use AWS Secrets Manager or SSM Parameter Store instead.
    """
    name  = resource.get("address", "")
    after = resource.get("change", {}).get("after", {}) or {}
    raw   = json.dumps(after)

    PATTERNS = [
        (r'AKIA[0-9A-Z]{16}',          "AWS Access Key ID"),
        (r'(?i)"password"\s*:\s*"[^"]+"', "Hardcoded password"),
        (r'(?i)"secret"\s*:\s*"[^"]+"',   "Hardcoded secret"),
        (r'(?i)"api_key"\s*:\s*"[^"]+"',  "Hardcoded API key"),
        (r'(?i)"token"\s*:\s*"[^"]+"',    "Hardcoded token"),
    ]

    for pattern, label in PATTERNS:
        if re.search(pattern, raw):
            findings.append(Finding(
                severity="CRITICAL",
                resource=name,
                rule="HARDCODED_SECRET",
                detail=f"Possible {label} in resource config — use AWS Secrets Manager or var with sensitive=true",
            ))
            break  # One finding per resource is enough


# ── Rule Registry ─────────────────────────────────────────────────────────────

RULES = [
    check_iam_wildcard,
    check_s3_public,
    check_security_groups,
    check_kms_encryption,
    check_cloudtrail,
    check_hardcoded_secrets,
]


def run_checks(plan: dict) -> List[Finding]:
    findings = []
    for resource in get_resources(plan):
        for rule_fn in RULES:
            rule_fn(resource, findings)
    return findings


# ── Output ────────────────────────────────────────────────────────────────────

SEV_COLOR = {
    "CRITICAL": RED + BOLD,
    "HIGH":     RED,
    "MEDIUM":   YELLOW,
    "LOW":      CYAN,
}


def print_findings(findings: List[Finding]):
    if not findings:
        print(f"\n{GREEN}✓ No security issues found in Terraform plan{RESET}\n")
        return

    findings.sort(key=lambda f: SEV_ORDER.get(f.severity, 9))

    counts: dict = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    plural = "s" if len(findings) != 1 else ""
    width  = 72

    print(f"\n{BOLD}  TERRAFORM SENTINEL  ({len(findings)} finding{plural}){RESET}")
    print(f"  {'─' * width}")
    print(f"  {'SEVERITY':<12} {'RULE':<36} RESOURCE")
    print(f"  {'─' * width}")

    for f in findings:
        c   = SEV_COLOR.get(f.severity, "")
        sev = f"{c}{f.severity:<12}{RESET}"
        print(f"  {sev} {f.rule:<36} {f.resource}")
        print(f"             {CYAN}↳ {f.detail}{RESET}\n")

    print(f"  {'─' * width}")
    parts = [
        f"{SEV_COLOR[s]}{counts[s]} {s}{RESET}"
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        if s in counts
    ]
    print(f"  Summary: {' · '.join(parts)}\n")


# ── Entry Point ───────────────────────────────────────────────────────────────

def main():
    plan_file = sys.argv[1] if len(sys.argv) > 1 else "plan.json"

    if not os.path.exists(plan_file):
        print(f"\n{BOLD}terraform-sentinel{RESET} — Terraform Plan Security Scanner\n")
        print("Usage:")
        print("  terraform plan -out=tfplan")
        print("  terraform show -json tfplan > plan.json")
        print(f"  python3 terraform-sentinel.py plan.json\n")
        sys.exit(0)

    print(f"{BOLD}Scanning:{RESET} {plan_file}")
    plan     = load_plan(plan_file)
    findings = run_checks(plan)
    print_findings(findings)

    # Block CI/CD pipeline if any CRITICAL or HIGH findings
    if any(f.severity in ("CRITICAL", "HIGH") for f in findings):
        sys.exit(1)


if __name__ == "__main__":
    main()
