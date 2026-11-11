"""Read-only collector for AWS IAM groups."""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError


def collect_iam_groups(session):
    """Collect IAM groups and their security-related metadata."""

    iam = session.client("iam")

    groups = []
    collection_errors = []

    try:
        paginator = iam.get_paginator("list_groups")

        for page in paginator.paginate():
            for group in page["Groups"]:
                group_name = group["GroupName"]

                result = {
                    "group_name": group_name,
                    "group_id": group["GroupId"],
                    "arn": group["Arn"],
                    "created_at": group["CreateDate"].isoformat(),
                    "users": [],
                    "attached_policies": [],
                    "inline_policy_names": [],
                    "collection_errors": [],
                }

                # Collect users belonging to this group.
                try:
                    paginator = iam.get_paginator(
                        "get_group"
                    )

                    for group_page in paginator.paginate(
                        GroupName=group_name
                    ):
                        for user in group_page["Users"]:
                            result["users"].append({
                                "username": user["UserName"],
                                "arn": user["Arn"],
                            })

                except (ClientError, BotoCoreError) as exc:
                    result["collection_errors"].append(
                        f"Group users: {exc!s}"
                    )

                # Collect attached managed policies.
                try:
                    paginator = iam.get_paginator(
                        "list_attached_group_policies"
                    )

                    for policy_page in paginator.paginate(
                        GroupName=group_name
                    ):
                        for policy in policy_page[
                            "AttachedPolicies"
                        ]:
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
                    paginator = iam.get_paginator(
                        "list_group_policies"
                    )

                    for policy_page in paginator.paginate(
                        GroupName=group_name
                    ):
                        result["inline_policy_names"].extend(
                            policy_page["PolicyNames"]
                        )

                except (ClientError, BotoCoreError) as exc:
                    result["collection_errors"].append(
                        f"Inline policies: {exc!s}"
                    )

                groups.append(result)

    except (ClientError, BotoCoreError) as exc:
        collection_errors.append(
            f"List groups: {type(exc).__name__}: {exc}"
        )

    complete = (
        not collection_errors
        and not any(
            group["collection_errors"] for group in groups
        )
    )

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "groups": groups,
        "total_groups": len(groups),
        "collection_errors": collection_errors,
        "complete": complete,
    }