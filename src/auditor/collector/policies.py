
"""Read-only collector for AWS IAM managed policies."""

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError


def collect_iam_policies(session):
    """Collect IAM managed policies and their security metadata."""

    iam = session.client("iam")

    policies = []
    collection_errors = []

    try:
        paginator = iam.get_paginator("list_policies")

        for page in paginator.paginate(Scope="All"):
            for policy in page["Policies"]:
                policy_arn = policy["Arn"]
                policy_name = policy["PolicyName"]

                result = {
                    "policy_name": policy_name,
                    "policy_id": policy["PolicyId"],
                    "arn": policy_arn,
                    "path": policy["Path"],
                    "created_at": policy["CreateDate"].isoformat(),
                    "updated_at": policy["UpdateDate"].isoformat(),
                    "default_version_id": policy[
                        "DefaultVersionId"
                    ],
                    "attachment_count": policy[
                        "AttachmentCount"
                    ],
                    "is_attachable": policy["IsAttachable"],
                    "permissions_boundary_usage_count": policy[
                        "PermissionsBoundaryUsageCount"
                    ],
                    "policy_type": (
                        "AWS-managed"
                        if policy["Arn"].startswith(
                            "arn:aws:iam::aws:policy/"
                        )
                        else "Customer-managed"
                    ),
                    "policy_document": None,
                    "collection_errors": [],
                }

                # Retrieve the default policy version.
                try:
                    version = iam.get_policy_version(
                        PolicyArn=policy_arn,
                        VersionId=policy["DefaultVersionId"],
                    )

                    result["policy_document"] = version[
                        "PolicyVersion"
                    ]["Document"]

                except (ClientError, BotoCoreError) as exc:
                    result["collection_errors"].append(
                        f"Policy document: {exc!s}"
                    )

                policies.append(result)

    except (ClientError, BotoCoreError) as exc:
        collection_errors.append(
            f"List policies: {type(exc).__name__}: {exc}"
        )

    complete = (
        not collection_errors
        and not any(
            policy["collection_errors"] for policy in policies
        )
    )

    return {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "policies": policies,
        "total_policies": len(policies),
        "collection_errors": collection_errors,
        "complete": complete,
    }
