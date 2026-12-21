"""Detection rule for weak AWS IAM account password policies."""

from auditor.models.finding import Finding


def detect_weak_password_policy(policy_result):
    """Detect password policy settings that fail the security baseline."""

    if not isinstance(policy_result, dict):
        return []

    findings = []

    # Do not assess data that was not collected successfully.
    if policy_result.get("complete") is not True:
        return findings

    # Assess the documented AWS default policy separately.
    if policy_result.get("uses_default_policy") is True:
        findings.append(
            Finding(
                finding_id="IAM-PASSWORD-001",
                title="AWS default IAM password policy",
                severity="MEDIUM",
                resource_type="AWS Account",
                resource_name="IAM Account Password Policy",
                description=(
                    "No custom IAM password policy is configured. "
                    "AWS applies its default policy, which requires "
                    "a minimum of 8 characters and at least three "
                    "of four character types. This does not meet "
                    "the project's stricter password security baseline."
                ),
                evidence={
                    "uses_default_policy": True,
                    "default_minimum_password_length": 8,
                    "default_character_type_requirement": "3 of 4",
                    "required_minimum_password_length": 14,
                    "required_character_types": 4,
                    "required_password_reuse_prevention": 24,
                },
                recommendation=(
                    "Configure a custom IAM account password policy "
                    "that meets the project's security baseline."
                ),
            )
        )

        return findings

    policy = policy_result.get("password_policy")

    if not isinstance(policy, dict):
        return findings

    checks = [
        (
            "MinimumPasswordLength",
            14,
            "Minimum password length",
            lambda value: (
                isinstance(value, int) and not isinstance(value, bool) and value >= 14
            ),
        ),
        (
            "RequireUppercaseCharacters",
            True,
            "Uppercase characters",
            lambda value: value is True,
        ),
        (
            "RequireLowercaseCharacters",
            True,
            "Lowercase characters",
            lambda value: value is True,
        ),
        (
            "RequireNumbers",
            True,
            "Numbers",
            lambda value: value is True,
        ),
        (
            "RequireSymbols",
            True,
            "Symbols",
            lambda value: value is True,
        ),
        (
            "PasswordReusePrevention",
            24,
            "Password reuse prevention",
            lambda value: (
                isinstance(value, int) and not isinstance(value, bool) and value >= 24
            ),
        ),
    ]

    for setting, required_value, description, is_compliant in checks:
        actual_value = policy.get(setting)

        if is_compliant(actual_value):
            continue

        findings.append(
            Finding(
                finding_id="IAM-PASSWORD-001",
                title=f"Weak IAM password policy: {description}",
                severity="MEDIUM",
                resource_type="AWS Account",
                resource_name="IAM Account Password Policy",
                description=(
                    f"The account password policy does not meet "
                    f"the required setting for {description}. "
                    f"Required: {required_value}. "
                    f"Configured: {actual_value}."
                ),
                evidence={
                    "setting": setting,
                    "configured_value": actual_value,
                    "required_value": required_value,
                },
                recommendation=(
                    f"Update the IAM account password policy to "
                    f"meet the requirement for {description}."
                ),
            )
        )

    return findings
