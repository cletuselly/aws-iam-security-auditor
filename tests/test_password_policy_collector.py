"""Tests for the IAM password policy collector."""

from unittest.mock import MagicMock

from botocore.exceptions import ClientError

from auditor.collector.password_policy import collect_password_policy


def test_collect_password_policy_successfully():
    """Verify successful collection of a custom password policy."""

    session = MagicMock()
    iam = session.client.return_value

    iam.get_account_password_policy.return_value = {
        "PasswordPolicy": {
            "MinimumPasswordLength": 14,
            "RequireUppercaseCharacters": True,
            "RequireLowercaseCharacters": True,
            "RequireNumbers": True,
            "RequireSymbols": True,
            "PasswordReusePrevention": 24,
        }
    }

    result = collect_password_policy(session)

    assert result["complete"] is True
    assert result["uses_default_policy"] is False
    assert result["password_policy"]["MinimumPasswordLength"] == 14
    assert result["collection_errors"] == []

    iam.get_account_password_policy.assert_called_once_with()


def test_no_custom_password_policy_exists():
    """Verify handling when AWS reports no custom password policy."""

    session = MagicMock()
    iam = session.client.return_value

    iam.get_account_password_policy.side_effect = ClientError(
        {
            "Error": {
                "Code": "NoSuchEntity",
                "Message": "Password policy not found",
            }
        },
        "GetAccountPasswordPolicy",
    )

    result = collect_password_policy(session)

    assert result["complete"] is True
    assert result["uses_default_policy"] is True
    assert result["password_policy"] is None
    assert result["collection_errors"] == []


def test_password_policy_access_denied():
    """Verify handling when AWS denies password policy access."""

    session = MagicMock()
    iam = session.client.return_value

    iam.get_account_password_policy.side_effect = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "Access denied",
            }
        },
        "GetAccountPasswordPolicy",
    )

    result = collect_password_policy(session)

    assert result["complete"] is False
    assert result["uses_default_policy"] is False
    assert result["password_policy"] is None
    assert len(result["collection_errors"]) == 1
