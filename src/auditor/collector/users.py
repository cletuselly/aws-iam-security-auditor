
"""Read-only collector for AWS IAM users."""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError


def _collect_user_details(iam, user):
    """Collect security-related details for one IAM user."""

    username = user["UserName"]

    result = {
        "username": username,
        "user_id": user["UserId"],
        "arn": user["Arn"],
        "created_at": user["CreateDate"].isoformat(),
        "password_last_used": (
            user["PasswordLastUsed"].isoformat()
            if user.get("PasswordLastUsed")
            else None
        ),
        "login_profile_exists": None,
        "mfa_devices": [],
        "mfa_collection_complete": False,
        "access_keys": [],
        "groups": [],
        "attached_policies": [],
        "inline_policy_names": [],
        "collection_errors": [],
    }

    # Check whether the user has a console login profile.
    try:
        iam.get_login_profile(UserName=username)
        result["login_profile_exists"] = True

    except ClientError as exc:
        code = exc.response["Error"]["Code"]

        if code == "NoSuchEntity":
            result["login_profile_exists"] = False
        else:
            result["collection_errors"].append(
                f"Login profile: {code}"
            )

    except BotoCoreError as exc:
        result["collection_errors"].append(
            f"Login profile: {exc!s}"
        )

    # Collect MFA devices.
    try:
        paginator = iam.get_paginator("list_mfa_devices")

        for page in paginator.paginate(UserName=username):
            for device in page["MFADevices"]:
                result["mfa_devices"].append({
                    "serial_number": device["SerialNumber"],
                })

        result["mfa_collection_complete"] = True

    except (ClientError, BotoCoreError) as exc:
        result["collection_errors"].append(
            f"MFA devices: {exc!s}"
        )

    # Collect access keys.
    try:
        paginator = iam.get_paginator("list_access_keys")

        for page in paginator.paginate(UserName=username):
            for key in page["AccessKeyMetadata"]:
                result["access_keys"].append({
                    "access_key_id": key["AccessKeyId"],
                    "status": key["Status"],
                    "created_at": key["CreateDate"].isoformat(),
                })

    except (ClientError, BotoCoreError) as exc:
        result["collection_errors"].append(
            f"Access keys: {exc!s}"
        )

    # Collect IAM group memberships.
    try:
        paginator = iam.get_paginator("list_groups_for_user")

        for page in paginator.paginate(UserName=username):
            for group in page["Groups"]:
                result["groups"].append({
                    "group_name": group["GroupName"],
                    "arn": group["Arn"],
                })

    except (ClientError, BotoCoreError) as exc:
        result["collection_errors"].append(
            f"Groups: {exc!s}"
        )

    # Collect attached managed policies.
    try:
        paginator = iam.get_paginator(
            "list_attached_user_policies"
        )

        for page in paginator.paginate(UserName=username):
            for policy in page["AttachedPolicies"]:
                result["attached_policies"].append({
                    "policy_name": policy["PolicyName"],
                    "policy_arn": policy["PolicyArn"],
                })

    except (ClientError, BotoCoreError) as exc:
        result["collection_errors"].append(
            f"Attached policies: {exc!s}"
        )

    # Collect inline policy names.
    try:
        paginator = iam.get_paginator("list_user_policies")

        for page in paginator.paginate(UserName=username):
            result["inline_policy_names"].extend(
                page["PolicyNames"]
            )

    except (ClientError, BotoCoreError) as exc:
        result["collection_errors"].append(
            f"Inline policies: {exc!s}"
        )

    return result


def collect_iam_users(session):
    """Collect IAM users and their security-related metadata."""

    iam = session.client("iam")

    users = []
    collection_errors = []

    paginator = iam.get_paginator("list_users")

    try:
        for page in paginator.paginate():
            for user in page["Users"]:
                try:
                    users.append(
                        _collect_user_details(iam, user)
                    )

                except (ClientError, BotoCoreError) as exc:
                    collection_errors.append(
                        f"User {user.get('UserName', 'unknown')}: "
                        f"{type(exc).__name__}: {exc}"
                    )

    except (ClientError, BotoCoreError) as exc:
        collection_errors.append(
            f"List users: {type(exc).__name__}: {exc}"
        )

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "users": users,
        "total_users": len(users),
        "collection_errors": collection_errors,
        "complete": not collection_errors
        and not any(
            user["collection_errors"] for user in users
        ),
    }
