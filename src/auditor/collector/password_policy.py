"""Collector for the AWS account IAM password policy."""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError


def collect_password_policy(session):
    """Collect the AWS account password policy."""

    iam = session.client("iam")

    result = {
        "password_policy": None,
        "uses_default_policy": False,
        "collection_errors": [],
        "complete": False,
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        response = iam.get_account_password_policy()

        result["password_policy"] = response["PasswordPolicy"]
        result["complete"] = True

    except ClientError as exc:
        error_code = exc.response.get("Error", {}).get("Code")

        if error_code == "NoSuchEntity":
            # No custom policy exists. AWS default policy applies.
            result["uses_default_policy"] = True
            result["complete"] = True

        else:
            result["collection_errors"].append(f"Password policy: {exc!s}")

    except BotoCoreError as exc:
        result["collection_errors"].append(f"Password policy: {exc!s}")

    return result
