
"""Detection rule for potentially unrestricted administrative access."""

from auditor.models.finding import Finding


def detect_administrative_access(policies):
    """Detect policies that grant broad administrative permissions."""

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

            actions = statement.get("Action", [])
            resources = statement.get("Resource", [])

            if isinstance(actions, str):
                actions = [actions]

            if isinstance(resources, str):
                resources = [resources]

            unrestricted = (
                "*" in actions
                and "*" in resources
            )

            administrator_policy = (
                policy_name == "AdministratorAccess"
                and policy_arn.startswith(
                    "arn:aws:iam::aws:policy/"
                )
            )

            if unrestricted or administrator_policy:
                findings.append(
                    Finding(
                        finding_id="IAM-ADMIN-001",
                        title="Potential unrestricted administrative access",
                        severity="CRITICAL",
                        resource_type="IAM Policy",
                        resource_name=policy_name,
                        description=(
                            "This policy contains an Allow statement "
                            "with unrestricted actions and resources, "
                            "or is the AWS-managed AdministratorAccess "
                            "policy. Review its effective permissions."
                        ),
                        evidence={
                            "policy_name": policy_name,
                            "policy_arn": policy_arn,
                            "statement": statement,
                        },
                        recommendation=(
                            "Review whether unrestricted administrative "
                            "access is required. Replace broad permissions "
                            "with least-privilege permissions where possible."
                        ),
                    )
                )

                break

    return findings
