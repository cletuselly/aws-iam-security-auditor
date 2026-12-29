from urllib.parse import quote

import pytest

from auditor.analyzer.rules.trust_policy import (
    detect_broad_role_trust,
)


def test_detects_unrestricted_aws_wildcard_principal():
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

    findings = detect_broad_role_trust(roles)

    assert len(findings) == 1
    assert findings[0].finding_id == "IAM-TRUST-001"
    assert findings[0].severity == "HIGH"
    assert findings[0].resource_name == "BroadTrustRole"


def test_flags_conditional_wildcard_for_manual_review():
    roles = [
        {
            "role_name": "ConditionalTrustRole",
            "trust_policy": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "*"},
                        "Action": "sts:AssumeRole",
                        "Condition": {
                            "StringEquals": {
                                "aws:PrincipalOrgID": "o-example"
                            }
                        },
                    }
                ]
            },
        }
    ]

    findings = detect_broad_role_trust(roles)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert "manual review" in findings[0].title.lower()


def test_ignores_specific_aws_account_principal():
    roles = [
        {
            "role_name": "TrustedAccountRole",
            "trust_policy": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "AWS": "arn:aws:iam::123456789012:root"
                        },
                        "Action": "sts:AssumeRole",
                    }
                ]
            },
        }
    ]

    findings = detect_broad_role_trust(roles)

    assert findings == []


def test_ignores_specific_service_principal():
    roles = [
        {
            "role_name": "LambdaExecutionRole",
            "trust_policy": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {
                            "Service": "lambda.amazonaws.com"
                        },
                        "Action": "sts:AssumeRole",
                    }
                ]
            },
        }
    ]

    findings = detect_broad_role_trust(roles)

    assert findings == []


def test_accepts_url_encoded_trust_policy():
    policy = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "*"},
                "Action": "sts:AssumeRole",
            }
        ]
    }

    encoded_policy = quote(
        __import__("json").dumps(policy)
    )

    roles = [
        {
            "role_name": "EncodedTrustRole",
            "trust_policy": encoded_policy,
        }
    ]

    findings = detect_broad_role_trust(roles)

    assert len(findings) == 1
    assert findings[0].severity == "HIGH"


def test_ignores_role_without_trust_policy():
    roles = [
        {
            "role_name": "MissingTrustPolicy",
            "trust_policy": None,
        }
    ]

    findings = detect_broad_role_trust(roles)

    assert findings == []


def test_rejects_invalid_trust_policy_json():
    roles = [
        {
            "role_name": "InvalidTrustRole",
            "trust_policy": "{invalid-json",
        }
    ]

    with pytest.raises(ValueError):
        detect_broad_role_trust(roles)
