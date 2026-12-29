"""Tests for the central IAM security analysis engine."""

from datetime import datetime, timedelta, timezone

from auditor.analyzer import engine
from auditor.analyzer.engine import run_security_analysis


def test_engine_detects_administrative_access():
    policies = [
        {
            "policy_name": "AdminPolicy",
            "policy_arn": "arn:aws:iam::123456789012:policy/AdminPolicy",
            "policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                    }
                ]
            },
        }
    ]

    result = run_security_analysis(
        policies=policies,
        access_keys=[],
    )

    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].title == ("Potential unrestricted administrative access")


def test_engine_detects_wildcard_permissions():
    policies = [
        {
            "policy_name": "BroadS3Access",
            "policy_arn": "arn:aws:iam::123456789012:policy/BroadS3Access",
            "policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:*",
                        "Resource": "*",
                    }
                ]
            },
        }
    ]

    result = run_security_analysis(
        policies=policies,
        access_keys=[],
    )

    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].title == "Broad wildcard permissions detected"


def test_engine_detects_stale_access_keys():
    last_used = datetime.now(timezone.utc) - timedelta(days=120)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIATEST123456789",
            "status": "Active",
            "last_used_date": last_used.isoformat(),
        }
    ]

    result = run_security_analysis(
        policies=[],
        access_keys=access_keys,
    )

    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].title == "Potentially stale IAM access key"


def test_engine_returns_empty_list_when_no_risks_exist():
    policies = [
        {
            "policy_name": "ReadOnlyS3",
            "policy_arn": "arn:aws:iam::123456789012:policy/ReadOnlyS3",
            "policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::example-bucket/*",
                    }
                ]
            },
        }
    ]

    result = run_security_analysis(
        policies=policies,
        access_keys=[],
    )

    assert result.success is True
    assert result.findings == []


def test_engine_collects_findings_from_all_detection_rules():
    last_used = datetime.now(timezone.utc) - timedelta(days=120)

    policies = [
        {
            "policy_name": "AdminPolicy",
            "policy_arn": "arn:aws:iam::123456789012:policy/AdminPolicy",
            "policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                    }
                ]
            },
        },
        {
            "policy_name": "BroadS3Access",
            "policy_arn": "arn:aws:iam::123456789012:policy/BroadS3Access",
            "policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:*",
                        "Resource": "*",
                    }
                ]
            },
        },
    ]

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIATEST123456789",
            "status": "Active",
            "last_used_date": last_used.isoformat(),
        }
    ]

    result = run_security_analysis(
        policies=policies,
        access_keys=access_keys,
    )

    assert result.success is True

    finding_titles = {finding.title for finding in result.findings}

    assert "Potential unrestricted administrative access" in finding_titles
    assert "Broad wildcard permissions detected" in finding_titles
    assert "Potentially stale IAM access key" in finding_titles
    assert len(result.findings) == 3


def test_engine_respects_custom_inactivity_threshold():
    last_used = datetime.now(timezone.utc) - timedelta(days=45)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIACUSTOM123456",
            "status": "Active",
            "last_used_date": last_used.isoformat(),
        }
    ]

    result = run_security_analysis(
        policies=[],
        access_keys=access_keys,
        inactivity_days=30,
    )

    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].evidence["inactivity_threshold_days"] == 30

    result = run_security_analysis(
        policies=[],
        access_keys=access_keys,
        inactivity_days=60,
    )

    assert result.success is True
    assert result.findings == []


def test_engine_continues_when_detection_rule_fails(monkeypatch):
    def failing_admin_rule(policies):
        raise ValueError("Invalid policy document")

    monkeypatch.setattr(
        engine,
        "detect_administrative_access",
        failing_admin_rule,
    )

    last_used = datetime.now(timezone.utc) - timedelta(days=120)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIATEST123456789",
            "status": "Active",
            "last_used_date": last_used.isoformat(),
        }
    ]

    result = engine.run_security_analysis(
        policies=[],
        access_keys=access_keys,
    )

    assert result.success is False
    assert len(result.rule_errors) == 1

    assert result.rule_errors[0].rule_name == ("Administrative access detection")
    assert result.rule_errors[0].error_type == "ValueError"
    assert result.rule_errors[0].message == "Invalid policy document"

    assert len(result.findings) == 1
    assert result.findings[0].title == ("Potentially stale IAM access key")


def test_engine_detects_users_without_mfa():
    users = [
        {
            "username": "test-user",
            "arn": "arn:aws:iam::123456789012:user/test-user",
            "login_profile_exists": True,
            "mfa_devices": [],
            "mfa_collection_complete": True,
        }
    ]

    result = run_security_analysis(
        policies=[],
        access_keys=[],
        users=users,
    )

    assert result.success is True
    assert len(result.findings) == 1

    finding = result.findings[0]

    assert finding.finding_id == "IAM-MFA-001"
    assert finding.title == "Console-enabled IAM user without MFA"
    assert finding.severity == "HIGH"
    assert finding.resource_name == "test-user"


def test_engine_detects_weak_password_policy():
    password_policy = {
        "password_policy": {
            "MinimumPasswordLength": 8,
            "RequireUppercaseCharacters": False,
            "RequireLowercaseCharacters": True,
            "RequireNumbers": False,
            "RequireSymbols": False,
            "PasswordReusePrevention": 5,
        },
        "uses_default_policy": False,
        "collection_errors": [],
        "complete": True,
    }

    result = run_security_analysis(
        policies=[],
        access_keys=[],
        password_policy=password_policy,
    )

    assert result.success is True
    assert len(result.findings) == 5

    assert all(finding.finding_id == "IAM-PASSWORD-001" for finding in result.findings)
def test_engine_detects_broad_role_trust():
    roles = [
        {
            "role_name": "BroadTrustRole",
            "trust_policy": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "sts:AssumeRole",
                    }
                ]
            },
        }
    ]

    result = run_security_analysis(
        policies=[],
        access_keys=[],
        roles=roles,
    )

    assert result.success is True
    assert len(result.findings) == 1
    assert result.findings[0].finding_id == "IAM-TRUST-001"
    assert result.findings[0].resource_name == "BroadTrustRole"
