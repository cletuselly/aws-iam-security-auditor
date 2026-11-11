
"""Detection rule for potentially risky IAM wildcard permissions."""

from auditor.models.finding import Finding


def detect_wildcard_permissions(policies):
    """Detect IAM policies granting broad wildcard permissions."""

    findings = []

    for policy in policies:
        policy_name = policy.get("policy_name", "Unknown")
        policy_arn = policy.get("policy_arn", "Unknown")
        policy_document = policy.get("policy_document", {})

        statements = policy_document.get("Statement", [])

        if isinstance(statements, dict):
            statements = [statements]

        for statement in statements:
            if statement.get("Effect") != "Allow":
                continue

            if "Condition" in statement:
                continue

            if "Action" not in statement:
                continue

            if "NotAction" in statement or "NotResource" in statement:
                continue

            actions = statement["Action"]
            resources = statement.get("Resource", [])

            if isinstance(actions, str):
                actions = [actions]

            if isinstance(resources, str):
                resources = [resources]

            wildcard_actions = [
                action for action in actions
                if isinstance(action, str) and "*" in action
            ]

            if not wildcard_actions:
                continue

            if not any(
                isinstance(resource, str) and resource == "*"
                for resource in resources
            ):
                continue

            # Full unrestricted access is handled by the
            # administrative access detection rule.
            if "*" in wildcard_actions and "*" in resources:
                continue

            findings.append(
                Finding(
                    finding_id="IAM-WILDCARD-001",
                    title="Broad wildcard permissions detected",
                    severity="HIGH",
                    resource_type="IAM Policy",
                    resource_name=policy_name,
                    description=(
                        "This policy grants wildcard permissions within "
                        "one or more AWS services across all resources. "
                        "Review whether these permissions are necessary."
                    ),
                    evidence={
                        "policy_name": policy_name,
                        "policy_arn": policy_arn,
                        "wildcard_actions": wildcard_actions,
                        "resources": resources,
                        "statement": statement,
                    },
                    recommendation=(
                        "Replace broad wildcard actions with specific "
                        "permissions and restrict resources wherever possible."
                    ),
                )
            )

            break

    return findings
