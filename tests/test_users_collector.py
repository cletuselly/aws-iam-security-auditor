
"""Tests for collecting IAM user security details."""

from datetime import datetime, timezone
from unittest.mock import MagicMock

from botocore.exceptions import ClientError

from auditor.collector.users import _collect_user_details


def create_mock_iam(mfa_pages):
    """Create a mock IAM client with simulated AWS responses."""

    iam = MagicMock()

    paginator_responses = {
        "list_mfa_devices": mfa_pages,
        "list_access_keys": [{"AccessKeyMetadata": []}],
        "list_groups_for_user": [{"Groups": []}],
        "list_attached_user_policies": [{"AttachedPolicies": []}],
        "list_user_policies": [{"PolicyNames": []}],
    }

    paginators = {}

    for operation, pages in paginator_responses.items():
        paginator = MagicMock()
        paginator.paginate.return_value = pages
        paginators[operation] = paginator

    iam.get_paginator.side_effect = (
        lambda operation: paginators[operation]
    )

    iam.get_login_profile.return_value = {}

    return iam, paginators


def create_mock_user():
    """Create a simulated IAM user."""

    return {
        "UserName": "test-user",
        "UserId": "AIDATESTUSER123",
        "Arn": "arn:aws:iam::123456789012:user/test-user",
        "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
    }


def test_mfa_collection_succeeds_with_no_devices():
    """Verify successful MFA collection when no devices exist."""

    iam, paginators = create_mock_iam([
        {"MFADevices": []}
    ])

    result = _collect_user_details(iam, create_mock_user())

    assert result["login_profile_exists"] is True
    assert result["mfa_devices"] == []
    assert result["mfa_collection_complete"] is True
    assert result["collection_errors"] == []

    paginators["list_mfa_devices"].paginate.assert_called_once_with(
        UserName="test-user"
    )


def test_mfa_collection_succeeds_with_a_device():
    """Verify that an existing MFA device is collected."""

    iam, _ = create_mock_iam([
        {
            "MFADevices": [
                {
                    "SerialNumber": "arn:aws:iam::123456789012:mfa/test-user",
                }
            ]
        }
    ])

    result = _collect_user_details(iam, create_mock_user())

    assert len(result["mfa_devices"]) == 1
    assert result["mfa_devices"][0]["serial_number"] == (
    "arn:aws:iam::123456789012:mfa/test-user"
)
    assert result["mfa_collection_complete"] is True
    assert result["collection_errors"] == []


def test_mfa_collection_failure_is_not_marked_complete():
    """Verify that an MFA collection error is recorded."""

    iam, paginators = create_mock_iam([
        {"MFADevices": []}
    ])

    paginators["list_mfa_devices"].paginate.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "ListMFADevices",
    )

    result = _collect_user_details(iam, create_mock_user())

    assert result["mfa_devices"] == []
    assert result["mfa_collection_complete"] is False
    assert any(
        error.startswith("MFA devices:")
        for error in result["collection_errors"]
    )
