"""Central engine for running IAM security detection rules."""

from auditor.analyzer.rules.admin_access import (
    detect_administrative_access,
)
from auditor.analyzer.rules.mfa import (
    detect_users_without_mfa,
)
from auditor.analyzer.rules.password_policy import (
    detect_weak_password_policy,
)
from auditor.analyzer.rules.stale_keys import (
    detect_stale_access_keys,
)
from auditor.analyzer.rules.trust_policy import (
    detect_broad_role_trust,
)
from auditor.analyzer.rules.wildcard_permissions import (
    detect_wildcard_permissions,
)
from auditor.models.analysis_result import AnalysisResult, RuleError
from auditor.models.finding import Finding


def run_security_analysis(
    policies,
    access_keys,
    inactivity_days=90,
    users=None,
    password_policy=None,
    roles=None,
):
    """Run all IAM security detection rules and collect findings and errors."""

    findings: list[Finding] = []
    rule_errors: list[RuleError] = []

    users = users or []
    password_policy = password_policy or {}
    roles = roles or []

    detection_rules = [
        (
            "Administrative access detection",
            lambda: detect_administrative_access(policies),
        ),
        (
            "Wildcard permissions detection",
            lambda: detect_wildcard_permissions(policies),
        ),
        (
            "Stale access-key detection",
            lambda: detect_stale_access_keys(
                access_keys,
                inactivity_days=inactivity_days,
            ),
        ),
        (
            "MFA detection",
            lambda: detect_users_without_mfa(users),
        ),
        (
            "Password policy detection",
            lambda: detect_weak_password_policy(password_policy),
        ),
        (
            "IAM role trust policy detection",
            lambda: detect_broad_role_trust(roles),
        ),
    ]

    for rule_name, rule in detection_rules:
        try:
            rule_findings = rule()
            findings.extend(rule_findings)

        except Exception as exc:  # noqa: BLE001
            rule_errors.append(
                RuleError(
                    rule_name=rule_name,
                    error_type=type(exc).__name__,
                    message=str(exc),
                )
            )
    return AnalysisResult(
        findings=findings,
        rule_errors=rule_errors,
    )
