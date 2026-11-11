
from auditor.analyzer.rules.wildcard_permissions import (
    detect_wildcard_permissions,
)


def test_detects_service_wide_wildcard_permissions():
    policies = [
        {
            "policy_name": "BroadS3Access",
            "policy_arn": (
                "arn:aws:iam::123456789012:policy/BroadS3Access"
            ),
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

    findings = detect_wildcard_permissions(policies)

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].resource_name == "BroadS3Access"


def test_ignores_specific_permissions_on_specific_resources():
    policies = [
        {
            "policy_name": "ReadOnlyS3",
            "policy_arn": (
                "arn:aws:iam::123456789012:policy/ReadOnlyS3"
            ),
            "policy_document": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": (
                            "arn:aws:s3:::example-bucket/*"
                        ),
                    }
                ]
            },
        }
    ]

    findings = detect_wildcard_permissions(policies)

    assert findings == []


def test_ignores_full_administrative_wildcard_permissions():
    policies = [
        {
            "policy_name": "AdministratorPolicy",
            "policy_arn": (
                "arn:aws:iam::123456789012:policy/AdministratorPolicy"
            ),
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

    findings = detect_wildcard_permissions(policies)

    assert findings == []
