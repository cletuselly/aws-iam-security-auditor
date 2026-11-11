
"""Read-only collector for IAM user access keys."""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError


def collect_iam_access_keys(session):
    """Collect IAM user access keys and their last-used information."""

    iam = session.client("iam")

    access_keys = []
    collection_errors = []

    try:
        user_paginator = iam.get_paginator("list_users")

        for page in user_paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]

                try:
                    key_paginator = iam.get_paginator("list_access_keys")

                    for key_page in key_paginator.paginate(
                        UserName=username
                    ):
                        for key in key_page["AccessKeyMetadata"]:
                            key_id = key["AccessKeyId"]

                            result = {
                                "username": username,
                                "access_key_id": key_id,
                                "status": key["Status"],
                                "created_at": key["CreateDate"].isoformat(),
                                "last_used_date": None,
                                "last_used_service": None,
                                "last_used_region": None,
                                "collection_errors": [],
                            }

                            try:
                                response = iam.get_access_key_last_used(
                                    AccessKeyId=key_id
                                )

                                last_used = response["AccessKeyLastUsed"]

                                result["last_used_date"] = (
                                    last_used["LastUsedDate"].isoformat()
                                    if last_used.get("LastUsedDate")
                                    else None
                                )
                                result["last_used_service"] = (
                                    last_used.get("ServiceName")
                                )
                                result["last_used_region"] = (
                                    last_used.get("Region")
                                )

                            except (ClientError, BotoCoreError) as exc:
                                result["collection_errors"].append(
                                    f"Last-used lookup: {exc!s}"
                                )

                            access_keys.append(result)

                except (ClientError, BotoCoreError) as exc:
                    collection_errors.append(
                        f"User {username}: {exc!s}"
                    )

    except (ClientError, BotoCoreError) as exc:
        collection_errors.append(
            f"List users: {exc!s}"
        )

    key_errors = [
        error
        for key in access_keys
        for error in key["collection_errors"]
    ]

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "access_keys": access_keys,
        "total_access_keys": len(access_keys),
        "collection_errors": collection_errors,
        "complete": not collection_errors and not key_errors,
    }
