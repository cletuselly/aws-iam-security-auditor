"""Detection rule for overly broad IAM role trust policies."""

import json
from urllib.parse import unquote

from auditor.models.finding import Finding

ASSUME_ROLE_ACTIONS = {
    "sts:AssumeRole",
    "sts:AssumeRoleWithSAML",
    "sts:AssumeRoleWithWebIdentity",
}


def _parse_trust_policy(policy_document):
    """Convert a trust policy into a Python dictionary."""

    if isinstance(policy_document, dict):
        return policy_document

    if isinstance(policy_document, str):
        try:
            return json.loads(unquote(policy_document))
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid trust policy JSON document.") from exc

    raise ValueError("Trust policy must be a dictionary or JSON string.")


def _has_broad_aws_principal(principal):
    """Check whether a statement trusts any AWS principal."""

    if principal == "*":
        return True

    if not isinstance(principal, dict):
        return False

    aws_principal = principal.get("AWS")

    if aws_principal == "*":
        return True

    if isinstance(aws_principal, list):
        return "*" in aws_principal

    return False


def detect_broad_role_trust(roles):
    """Detect IAM roles with broad AWS principals in trust policies."""

    findings = []

    for role in roles:
        role_name = role.get("role_name", "Unknown")
        trust_policy = role.get("trust_policy")

        if not trust_policy:
            continue

        policy_document = _parse_trust_policy(trust_policy)

        statements = policy_document.get("Statement", [])

        if isinstance(statements, dict):
            statements = [statements]

        if not isinstance(statements, list):
            raise TypeError(
                f"Invalid trust policy statements for role {role_name}."
            )

        matching_statements = []

        for statement in statements:
            if not isinstance(statement, dict):
                continue

            if statement.get("Effect") != "Allow":
                continue

            actions = statement.get("Action", [])

            if isinstance(actions, str):
                actions = [actions]

            if not isinstance(actions, list):
                continue

            if not any(
                action in ASSUME_ROLE_ACTIONS
                for action in actions
                if isinstance(action, str)
            ):
                continue

            if not _has_broad_aws_principal(
                statement.get("Principal")
            ):
                continue

            matching_statements.append(statement)

        if not matching_statements:
            continue

        has_unconditional_statement = any(
            not statement.get("Condition")
            for statement in matching_statements
        )

        severity = (
            "HIGH" if has_unconditional_statement else "MEDIUM"
        )

        title = (
            "Broad IAM role trust detected"
            if severity == "HIGH"
            else "Conditional broad IAM role trust — manual review"
        )

        findings.append(
            Finding(
                finding_id="IAM-TRUST-001",
                title=title,
                severity=severity,
                resource_type="IAM Role",
                resource_name=role_name,
                description=(
                    "This role trust policy contains a broad AWS principal. "
                    "Review who can assume this role and whether its trust "
                    "conditions adequately restrict access."
                ),
                evidence={
                    "role_name": role_name,
                    "trust_statements": matching_statements,
                    "has_condition": not has_unconditional_statement,
                },
                recommendation=(
                    "Replace broad AWS principals with specific trusted "
                    "accounts or principals wherever possible. Review all "
                    "conditions and restrict the trust relationship to "
                    "the intended identities."
                ),
            )
        )

    return findings
