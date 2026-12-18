
"""Tests for IAM users without MFA detection."""

from auditor.analyzer.rules.mfa import detect_users_without_mfa


def test_detects_console_user_without_mfa():
    """Detect a console-enabled user with no MFA devices."""

    users = [
        {
            "username": "test-user",
            "arn": "arn:aws:iam::123456789012:user/test-user",
            "login_profile_exists": True,
            "mfa_collection_complete": True,
            "mfa_devices": [],
        }
    ]

    findings = detect_users_without_mfa(users)

    assert len(findings) == 1
    assert findings[0].finding_id == "IAM-MFA-001"
    assert findings[0].severity == "HIGH"
    assert findings[0].resource_name == "test-user"
    assert findings[0].evidence["mfa_device_count"] == 0


def test_ignores_user_with_mfa_device():
    """Do not flag a user who has an MFA device."""

    users = [
        {
            "username": "secure-user",
            "login_profile_exists": True,
            "mfa_collection_complete": True,
            "mfa_devices": [
                {"serial_number": "mfa-device-001", "enabled": True}
            ],
        }
    ]

    findings = detect_users_without_mfa(users)

    assert findings == []


def test_ignores_programmatic_only_user():
    """Do not flag a user without a console login profile."""

    users = [
        {
            "username": "programmatic-user",
            "login_profile_exists": False,
            "mfa_collection_complete": True,
            "mfa_devices": [],
        }
    ]

    findings = detect_users_without_mfa(users)

    assert findings == []


def test_ignores_user_when_mfa_collection_is_incomplete():
    """Do not flag a user when MFA information could not be collected."""

    users = [
        {
            "username": "unknown-user",
            "login_profile_exists": True,
            "mfa_collection_complete": False,
            "mfa_devices": [],
        }
    ]

    findings = detect_users_without_mfa(users)

    assert findings == []


def test_ignores_user_when_login_profile_status_is_unknown():
    """Do not flag a user whose console access status is unknown."""

    users = [
        {
            "username": "unknown-login-user",
            "login_profile_exists": None,
            "mfa_collection_complete": True,
            "mfa_devices": [],
        }
    ]

    findings = detect_users_without_mfa(users)

    assert findings == []
