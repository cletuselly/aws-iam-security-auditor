
"""Detection rule for potentially stale IAM access keys."""

from datetime import datetime, timedelta, timezone

from auditor.models.finding import Finding


def detect_stale_access_keys(access_keys, inactivity_days=90):
    """Detect active IAM access keys not used within the threshold."""

    findings = []
    now = datetime.now(timezone.utc)
    threshold = now - timedelta(days=inactivity_days)

    for key in access_keys:
        if key.get("status") != "Active":
            continue

        last_used_date = key.get("last_used_date")

        # Missing last-used data is not proof of inactivity.
        if not last_used_date:
            continue

        try:
            last_used = datetime.fromisoformat(
                last_used_date.replace("Z", "+00:00")
            )

            if last_used.tzinfo is None:
                last_used = last_used.replace(tzinfo=timezone.utc)

        except (ValueError, TypeError):
            continue

        if last_used >= threshold:
            continue

        username = key.get("username", "Unknown")
        key_id = key.get("access_key_id", "Unknown")
        days_unused = (now - last_used).days

        findings.append(
            Finding(
                finding_id="IAM-KEY-001",
                title="Potentially stale IAM access key",
                severity="MEDIUM",
                resource_type="IAM Access Key",
                resource_name=key_id,
                description=(
                    f"An active access key belonging to {username} "
                    f"has not been used for approximately "
                    f"{days_unused} days."
                ),
                evidence={
                    "username": username,
                    "access_key_id": key_id,
                    "status": key.get("status"),
                    "created_at": key.get("created_at"),
                    "last_used_date": last_used.isoformat(),
                    "days_unused": days_unused,
                    "inactivity_threshold_days": inactivity_days,
                },
                recommendation=(
                    "Confirm whether the access key is still required. "
                    "If it is no longer needed, deactivate it, verify "
                    "that dependent applications are unaffected, "
                    "and then delete it."
                ),
            )
        )

    return findings
