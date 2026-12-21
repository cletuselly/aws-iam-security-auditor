"""Tests for IAM password policy detection."""

from auditor.analyzer.rules.password_policy import (
    detect_weak_password_policy,
)


def create_policy_result(policy):
    """Create a simulated successfully collected password policy."""

    return {
        "password_policy": policy,
        "uses_default_policy": False,
        "collection_errors": [],
        "complete": True,
    }


def test_compliant_password_policy_produces_no_findings():
    policy = {
        "MinimumPasswordLength": 14,
        "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True,
        "RequireNumbers": True,
        "RequireSymbols": True,
        "PasswordReusePrevention": 24,
    }

    result = detect_weak_password_policy(create_policy_result(policy))

    assert result == []


def test_weak_password_policy_produces_findings():
    policy = {
        "MinimumPasswordLength": 8,
        "RequireUppercaseCharacters": False,
        "RequireLowercaseCharacters": True,
        "RequireNumbers": False,
        "RequireSymbols": False,
        "PasswordReusePrevention": 5,
    }

    result = detect_weak_password_policy(create_policy_result(policy))

    assert len(result) == 5

    detected_settings = [finding.evidence["setting"] for finding in result]

    assert "MinimumPasswordLength" in detected_settings
    assert "RequireUppercaseCharacters" in detected_settings
    assert "RequireNumbers" in detected_settings
    assert "RequireSymbols" in detected_settings
    assert "PasswordReusePrevention" in detected_settings


def test_default_password_policy_is_reported():
    policy_result = {
        "password_policy": None,
        "uses_default_policy": True,
        "collection_errors": [],
        "complete": True,
    }

    result = detect_weak_password_policy(policy_result)

    assert len(result) == 1
    assert result[0].finding_id == "IAM-PASSWORD-001"


def test_incomplete_collection_produces_no_findings():
    policy_result = {
        "password_policy": None,
        "uses_default_policy": False,
        "collection_errors": ["Access denied"],
        "complete": False,
    }

    result = detect_weak_password_policy(policy_result)

    assert result == []


def test_missing_password_policy_data_produces_no_findings():
    policy_result = {
        "password_policy": None,
        "uses_default_policy": False,
        "collection_errors": [],
        "complete": True,
    }

    result = detect_weak_password_policy(policy_result)

    assert result == []


def test_invalid_policy_result_returns_no_findings():
    """Verify invalid input is handled safely."""

    assert detect_weak_password_policy(None) == []
    assert detect_weak_password_policy("invalid") == []
    assert detect_weak_password_policy([]) == []
