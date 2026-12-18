
"""Detection rule for IAM users without MFA."""

from auditor.models.finding import Finding


def detect_users_without_mfa(users):
    """Detect console-enabled IAM users without registered MFA devices."""

    findings = []

    for user in users:
        login_profile_exists = user.get("login_profile_exists")
        mfa_collection_complete = user.get(
            "mfa_collection_complete",
            False,
        )
        mfa_devices = user.get("mfa_devices", [])

        # Only assess users with confirmed console access.
        if login_profile_exists is not True:
            continue

        # Do not assess users if MFA information is incomplete.
        if mfa_collection_complete is not True:
            continue

        # Skip users who have at least one MFA device.
        if mfa_devices:
            continue

        username = user.get("username", "Unknown")

        findings.append(
            Finding(
                finding_id="IAM-MFA-001",
                title="Console-enabled IAM user without MFA",
                severity="HIGH",
                resource_type="IAM User",
                resource_name=username,
                description=(
                    "This IAM user has a console login profile, "
                    "but no registered MFA devices were found. "
                    "Successful MFA device collection was confirmed."
                ),
                evidence={
                    "username": username,
                    "arn": user.get("arn", "Unknown"),
                    "login_profile_exists": True,
                    "mfa_collection_complete": True,
                    "mfa_device_count": 0,
                },
                recommendation=(
                    "Register an MFA device for this IAM user and "
                    "enforce MFA for console authentication. "
                    "Consider phishing-resistant MFA methods where supported."
                ),
            )
        )

    return findings
