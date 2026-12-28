"""Tests for the command-line interface and audit collection workflow."""

from pathlib import Path
from types import SimpleNamespace

from auditor import cli
from auditor.models.analysis_result import AnalysisResult


def test_collect_audit_data_runs_default_collectors(monkeypatch):
    """Verify that all six default collectors are executed."""

    calls = []

    def make_collector(name, result):
        def collector(session):
            calls.append(name)
            return result

        return collector

    monkeypatch.setattr(
        cli,
        "collect_iam_users",
        make_collector("users", {"users": [], "collection_errors": []}),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_policies",
        make_collector("policies", {"policies": [], "collection_errors": []}),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_access_keys",
        make_collector(
            "access_keys",
            {"access_keys": [], "collection_errors": []},
        ),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_groups",
        make_collector("groups", {"groups": [], "collection_errors": []}),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_roles",
        make_collector("roles", {"roles": [], "collection_errors": []}),
    )
    monkeypatch.setattr(
        cli,
        "collect_password_policy",
        make_collector(
            "password_policy",
            {
                "password_policy": None,
                "uses_default_policy": True,
                "collection_errors": [],
                "complete": True,
            },
        ),
    )

    audit_data, collection_errors = cli.collect_audit_data(session=object())

    assert calls == [
        "users",
        "policies",
        "access_keys",
        "groups",
        "roles",
        "password_policy",
    ]

    assert set(audit_data) == {
        "users",
        "policies",
        "access_keys",
        "groups",
        "roles",
        "password_policy",
    }

    assert collection_errors == []


def test_credential_report_is_optional(monkeypatch):
    """Verify that credentials are collected only when requested."""

    calls = []

    def successful_collector(data_key):
        return lambda session: {
            data_key: [],
            "collection_errors": [],
        }

    monkeypatch.setattr(
        cli,
        "collect_iam_users",
        successful_collector("users"),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_policies",
        successful_collector("policies"),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_access_keys",
        successful_collector("access_keys"),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_groups",
        successful_collector("groups"),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_roles",
        successful_collector("roles"),
    )
    monkeypatch.setattr(
        cli,
        "collect_password_policy",
        lambda session: {
            "password_policy": None,
            "uses_default_policy": False,
            "collection_errors": [],
            "complete": True,
        },
    )

    def fake_credentials_collector(session):
        calls.append("credentials")
        return {
            "credentials": [],
            "collection_errors": [],
        }

    monkeypatch.setattr(
        cli,
        "collect_credential_report",
        fake_credentials_collector,
    )

    audit_data, collection_errors = cli.collect_audit_data(session=object())

    assert calls == []
    assert "credentials" not in audit_data
    assert collection_errors == []

    audit_data, collection_errors = cli.collect_audit_data(
        session=object(),
        include_credential_report=True,
    )

    assert calls == ["credentials"]
    assert "credentials" in audit_data
    assert collection_errors == []


def test_collect_audit_data_preserves_collection_errors(monkeypatch):
    """Verify that collector failures do not stop other collectors."""

    def failing_users_collector(session):
        raise RuntimeError("Unable to collect IAM users.")

    def successful_collector(data_key):
        return {
            data_key: [],
            "collection_errors": [],
        }

    def collector_with_errors(session):
        return {
            "users": [
                {
                    "username": "test-user",
                    "collection_errors": ["Unable to retrieve MFA devices."],
                }
            ],
            "collection_errors": ["Unable to list some IAM users."],
        }

    monkeypatch.setattr(
        cli,
        "collect_iam_users",
        failing_users_collector,
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_policies",
        lambda session: successful_collector("policies"),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_access_keys",
        lambda session: successful_collector("access_keys"),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_groups",
        lambda session: successful_collector("groups"),
    )
    monkeypatch.setattr(
        cli,
        "collect_iam_roles",
        lambda session: successful_collector("roles"),
    )
    monkeypatch.setattr(
        cli,
        "collect_password_policy",
        lambda session: {
            "password_policy": None,
            "uses_default_policy": False,
            "collection_errors": [],
            "complete": True,
        },
    )

    audit_data, collection_errors = cli.collect_audit_data(session=object())

    assert audit_data["users"] == {}
    assert "policies" in audit_data
    assert "access_keys" in audit_data
    assert "groups" in audit_data
    assert "roles" in audit_data
    assert "password_policy" in audit_data

    assert any("RuntimeError" in error for error in collection_errors)

    # Test top-level and per-resource collection errors.
    monkeypatch.setattr(
        cli,
        "collect_iam_users",
        collector_with_errors,
    )

    audit_data, collection_errors = cli.collect_audit_data(session=object())

    assert any("Unable to list some IAM users." in error for error in collection_errors)
    assert any(
        "test-user" in error and "Unable to retrieve MFA devices." in error
        for error in collection_errors
    )


def test_run_audit_completes_workflow_and_generates_reports(
    monkeypatch,
    tmp_path,
):
    """Verify the complete audit workflow without contacting AWS."""

    args = SimpleNamespace(
        profile="test-profile",
        region="us-east-1",
        include_credential_report=False,
        inactivity_days=90,
        output_dir=tmp_path,
    )

    fake_session = object()
    identity = {
        "Account": "123456789012",
        "Arn": "arn:aws:iam::123456789012:user/test-user",
    }

    analysis_result = AnalysisResult(
        findings=[],
        rule_errors=[],
    )

    audit_data = {
        "policies": {"policies": [{"policy_name": "test-policy"}]},
        "access_keys": {"access_keys": [{"username": "test-user"}]},
        "roles": {
        "roles": [{"role_name": "test-role"}],
    },
    }

    collection_errors = ["users: Unable to retrieve some user details."]
    report_calls = []

    monkeypatch.setattr(
        cli,
        "create_aws_session",
        lambda **kwargs: fake_session,
    )
    monkeypatch.setattr(
        cli,
        "get_aws_identity",
        lambda session: identity,
    )
    monkeypatch.setattr(
        cli,
        "collect_audit_data",
        lambda session, include_credential_report: (
            audit_data,
            collection_errors.copy(),
        ),
    )

    def fake_analysis(**kwargs):
        assert kwargs["policies"] == audit_data["policies"]["policies"]
        assert kwargs["access_keys"] == audit_data["access_keys"]["access_keys"]
        assert kwargs["inactivity_days"] == 90
        assert kwargs["password_policy"] == {}
        return analysis_result
        assert kwargs["roles"] == audit_data["roles"]["roles"]
    monkeypatch.setattr(
        cli,
        "run_security_analysis",
        fake_analysis,
    )

    def fake_reporter(report_type):
        def generate_report(*, analysis_result, output_file):
            report_calls.append(report_type)
            return Path(output_file)

        return generate_report

    monkeypatch.setattr(
        cli,
        "generate_json_report",
        fake_reporter("json"),
    )
    monkeypatch.setattr(
        cli,
        "generate_html_report",
        fake_reporter("html"),
    )
    monkeypatch.setattr(
        cli,
        "generate_csv_report",
        fake_reporter("csv"),
    )

    result = cli.run_audit(args)

    assert result["identity"] == identity
    assert result["analysis_result"] is analysis_result
    assert result["analysis_result"].collection_errors == collection_errors

    assert report_calls == ["json", "html", "csv"]

    assert result["report_paths"] == {
        "json": tmp_path / "iam_audit.json",
        "html": tmp_path / "iam_audit.html",
        "csv": tmp_path / "iam_audit.csv",
    }


def test_main_returns_zero_when_audit_succeeds(monkeypatch, capsys):
    """Verify that a successful audit returns exit code zero."""

    analysis_result = AnalysisResult(
        findings=[],
        rule_errors=[],
    )

    audit_result = {
        "identity": {
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/test-user",
        },
        "analysis_result": analysis_result,
        "report_paths": {
            "json": Path("reports/iam_audit.json"),
            "html": Path("reports/iam_audit.html"),
            "csv": Path("reports/iam_audit.csv"),
        },
    }

    monkeypatch.setattr(
        cli,
        "run_audit",
        lambda args: audit_result,
    )

    exit_code = cli.main([])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Audit Status: SUCCESSFUL" in captured.out
    assert "AWS Account: 123456789012" in captured.out
    assert "Total Findings: 0" in captured.out


def test_main_returns_one_when_audit_is_incomplete(monkeypatch, capsys):
    """Verify that an incomplete audit returns exit code one."""

    analysis_result = AnalysisResult(
        findings=[],
        rule_errors=[],
        collection_errors=["Unable to collect some IAM users."],
    )

    audit_result = {
        "identity": {
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/test-user",
        },
        "analysis_result": analysis_result,
        "report_paths": {
            "json": Path("reports/iam_audit.json"),
            "html": Path("reports/iam_audit.html"),
            "csv": Path("reports/iam_audit.csv"),
        },
    }

    monkeypatch.setattr(
        cli,
        "run_audit",
        lambda args: audit_result,
    )

    exit_code = cli.main([])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "Audit Status: INCOMPLETE" in captured.out
    assert "Collection Errors: 1" in captured.out


def test_main_returns_two_when_audit_cannot_start(monkeypatch, capsys):
    """Verify that AWS setup failures return exit code two."""

    def failing_audit(args):
        raise RuntimeError("Could not verify AWS identity.")

    monkeypatch.setattr(
        cli,
        "run_audit",
        failing_audit,
    )

    exit_code = cli.main([])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Audit could not start:" in captured.err
    assert "Could not verify AWS identity." in captured.err
