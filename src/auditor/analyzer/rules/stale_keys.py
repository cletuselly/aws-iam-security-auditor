
"""Detection rule for potentially stale IAM access keys."""

from datetime import datetime, timedelta, timezone

from auditor.models.finding import Finding


def detect_stale_access_keys(access_keys, inactivity_days=90):
    """Detect active IAM access keys that may be stale."""

    findings = []
    now = datetime.now(timezone.utc)
    threshold = now - timedelta(days=inactivity_days)

    for key in access_keys:
        if key.get("status") != "Active":
            continue

        # Do not make assumptions when AWS could not retrieve usage data.
        if key.get("collection_errors"):
            continue

        last_used_date = key.get("last_used_date")
        never_used = not last_used_date

        # Use the last-used date, or creation date for never-used keys.
        reference_date = last_used_date or key.get("created_at")

        if not reference_date:
            continue

        try:
            reference_date = datetime.fromisoformat(
                reference_date.replace("Z", "+00:00")
            )

            if reference_date.tzinfo is None:
                reference_date = reference_date.replace(
                    tzinfo=timezone.utc
                )

        except (ValueError, TypeError):
            continue

        if reference_date >= threshold:
            continue

        days_inactive = (now - reference_date).days

        username = key.get("username", "Unknown")
        key_id = key.get("access_key_id", "Unknown")

        if never_used:
            description = (
                f"An active access key belonging to {username} "
                f"has never been used and was created approximately "
                f"{days_inactive} days ago."
            )
        else:
            description = (
                f"An active access key belonging to {username} "
                f"has not been used for approximately "
                f"{days_inactive} days."
            )

        evidence = {
            "username": username,
            "access_key_id": key_id,
            "status": key.get("status"),
            "created_at": key.get("created_at"),
            "last_used_date": last_used_date,
            "days_inactive": days_inactive,
            "inactivity_threshold_days": inactivity_days,
            "never_used": never_used,
        }

        findings.append(
            Finding(
                finding_id="IAM-KEY-001",
                title="Potentially stale IAM access key",
                severity="MEDIUM",
                resource_type="IAM Access Key",
                resource_name=key_id,
                description=description,
                evidence=evidence,
                recommendation=(
                    "Confirm whether the access key is still required. "
                    "If it is no longer needed, deactivate it, verify "
                    "that dependent applications are unaffected, "
                    "and then delete it."
                ),
            )
        )

    return findings
