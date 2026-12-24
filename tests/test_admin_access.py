
from auditor.analyzer.rules.admin_access import (
    detect_administrative_access,
)


def test_detects_unrestricted_administrative_access():
    policies = [
        {
            "policy_name": "DangerousPolicy",
            "policy_arn": "arn:aws:iam::123456789012:policy/DangerousPolicy",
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

    findings = detect_administrative_access(policies)

    assert len(findings) == 1
    assert findings[0].severity == "CRITICAL"
    assert findings[0].resource_name == "DangerousPolicy"


def test_ignores_restricted_permissions():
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

    findings = detect_administrative_access(policies)

    assert findings == []

def test_flags_conditional_unrestricted_permissions_for_manual_review():
    policies = [
        {
            "policy_name": "ConditionalPolicy",
            "policy_arn": "arn:aws:iam::123456789012:policy/ConditionalPolicy",
            "policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                        "Condition": {
                            "Bool": {
                                "aws:SecureTransport": "true"
                            }
                        },
                    }
                ]
            },
        }
    ]

    findings = detect_administrative_access(policies)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].title == "Conditional administrative access — manual review"

def test_detects_aws_managed_administrator_access():
    policies = [
        {
            "policy_name": "AdministratorAccess",
            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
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

    findings = detect_administrative_access(policies)

    assert len(findings) == 1
    assert findings[0].severity == "CRITICAL"
    assert findings[0].resource_name == "AdministratorAccess"
