
"""Read-only collector for AWS IAM roles."""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError


def collect_iam_roles(session):
    """Collect IAM roles and their security-related metadata."""

    iam = session.client("iam")

    roles = []
    collection_errors = []

    try:
        paginator = iam.get_paginator("list_roles")

        for page in paginator.paginate():
            for role in page["Roles"]:
                role_name = role["RoleName"]

                result = {
                    "role_name": role_name,
                    "role_id": role["RoleId"],
                    "arn": role["Arn"],
                    "created_at": role["CreateDate"].isoformat(),
                    "path": role["Path"],
                    "description": role.get("Description"),
                    "max_session_duration": role.get(
                        "MaxSessionDuration"
                    ),
                    "trust_policy": role.get(
                        "AssumeRolePolicyDocument"
                    ),
                    "permissions_boundary": role.get(
                        "PermissionsBoundary"
                    ),
                    "attached_policies": [],
                    "inline_policy_names": [],
                    "collection_errors": [],
                }

                # Collect attached managed policies.
                try:
                    policy_paginator = iam.get_paginator(
                        "list_attached_role_policies"
                    )

                    for policy_page in policy_paginator.paginate(
                        RoleName=role_name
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
                    inline_paginator = iam.get_paginator(
                        "list_role_policies"
                    )

                    for policy_page in inline_paginator.paginate(
                        RoleName=role_name
                    ):
                        result["inline_policy_names"].extend(
                            policy_page["PolicyNames"]
                        )

                except (ClientError, BotoCoreError) as exc:
                    result["collection_errors"].append(
                        f"Inline policies: {exc!s}"
                    )

                roles.append(result)

    except (ClientError, BotoCoreError) as exc:
        collection_errors.append(
            f"List roles: {type(exc).__name__}: {exc}"
        )

    complete = (
        not collection_errors
        and not any(
            role["collection_errors"] for role in roles
        )
    )

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "roles": roles,
        "total_roles": len(roles),
        "collection_errors": collection_errors,
        "complete": complete,
    }
