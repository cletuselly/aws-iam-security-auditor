"""AWS session management for the IAM Security Auditor."""

import boto3
from botocore.exceptions import BotoCoreError, ClientError


def create_aws_session(
    profile_name: str | None = None,
    region_name: str | None = None,
) -> boto3.Session:
    """Create a Boto3 session using the configured AWS credentials."""
    return boto3.Session(
        profile_name=profile_name,
        region_name=region_name,
    )


def get_aws_identity(session: boto3.Session) -> dict:
    """Return the AWS account and identity for the supplied session."""
    try:
        sts = session.client("sts")
        return sts.get_caller_identity()
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(
            f"Could not verify AWS identity: {exc}"
        ) from exc
