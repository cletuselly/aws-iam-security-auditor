"""Command-line interface for the AWS IAM Security Auditor."""

import argparse
import sys
from pathlib import Path

from botocore.exceptions import BotoCoreError

from auditor.analyzer.engine import run_security_analysis
from auditor.aws_session import create_aws_session, get_aws_identity
from auditor.collector.access_keys import collect_iam_access_keys
from auditor.collector.credentials import collect_credential_report
from auditor.collector.groups import collect_iam_groups
from auditor.collector.password_policy import collect_password_policy
from auditor.collector.policies import collect_iam_policies
from auditor.collector.roles import collect_iam_roles
from auditor.collector.users import collect_iam_users
from auditor.reporters.csv_report import generate_csv_report
from auditor.reporters.html_report import generate_html_report
from auditor.reporters.json_report import generate_json_report


def parse_arguments(args=None):
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser(
        description=(
            "Run an AWS IAM security audit. IAM inspection is read-only; "
            "credential report generation is optional."
        )
    )

    parser.add_argument(
        "--profile",
        help="AWS CLI profile to use.",
    )

    parser.add_argument(
        "--region",
        help="AWS region to use for the AWS session.",
    )

    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Directory where audit reports will be saved.",
    )

    parser.add_argument(
        "--inactivity-days",
        type=int,
        default=90,
        help="Number of inactive days before an access key is flagged.",
    )

    parser.add_argument(
        "--include-credential-report",
        action="store_true",
        help=(
            "Request AWS to generate an IAM credential report "
            "and include it in the audit."
        ),
    )

    parsed_args = parser.parse_args(args)

    if parsed_args.inactivity_days < 1:
        parser.error("--inactivity-days must be greater than zero.")

    return parsed_args


def collect_audit_data(session, include_credential_report=False):
    """Collect IAM data while preserving individual collection failures."""

    collectors = [
        ("users", collect_iam_users),
        ("policies", collect_iam_policies),
        ("access_keys", collect_iam_access_keys),
        ("groups", collect_iam_groups),
        ("roles", collect_iam_roles),
        ("password_policy", collect_password_policy),
    ]

    if include_credential_report:
        collectors.append(("credentials", collect_credential_report))

    audit_data = {}
    collection_errors = []

    for data_key, collector in collectors:
        try:
            result = collector(session)
            audit_data[data_key] = result

            for error in result.get("collection_errors", []):
                collection_errors.append(f"{data_key}: {error}")

            records = result.get(data_key, [])

            # Password policy is a single dictionary, not a list.
            if isinstance(records, dict):
                records = [records]

            if records is None:
                records = []

            for record in records:
                if not isinstance(record, dict):
                    continue

                resource_name = (
                    record.get("username")
                    or record.get("policy_name")
                    or record.get("group_name")
                    or record.get("role_name")
                    or "Unknown resource"
                )

                for error in record.get("collection_errors", []):
                    collection_errors.append(f"{data_key} ({resource_name}): {error}")

        except Exception as exc:  # noqa: BLE001
            audit_data[data_key] = {}
            collection_errors.append(f"{data_key}: {type(exc).__name__}: {exc}")

    return audit_data, collection_errors


def run_audit(args):
    """Run the complete IAM security audit and generate reports."""

    session = create_aws_session(
        profile_name=args.profile,
        region_name=args.region,
    )

    identity = get_aws_identity(session)

    audit_data, collection_errors = collect_audit_data(
        session,
        include_credential_report=args.include_credential_report,
    )

    users = audit_data.get("users", {}).get("users", [])
    policies = audit_data.get("policies", {}).get("policies", [])
    access_keys = audit_data.get("access_keys", {}).get("access_keys", [])
    roles = audit_data.get("roles", {}).get("roles", [])
    password_policy = audit_data.get("password_policy", {})

    analysis_result = run_security_analysis(
        users=users,
        policies=policies,
        access_keys=access_keys,
        roles=roles,
        inactivity_days=args.inactivity_days,
        password_policy=password_policy,
    )

    analysis_result.collection_errors.extend(collection_errors)

    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)

    report_paths = {
        "json": generate_json_report(
            analysis_result=analysis_result,
            output_file=output_dir / "iam_audit.json",
        ),
        "html": generate_html_report(
            analysis_result=analysis_result,
            output_file=output_dir / "iam_audit.html",
        ),
        "csv": generate_csv_report(
            analysis_result=analysis_result,
            output_file=output_dir / "iam_audit.csv",
        ),
    }

    return {
        "identity": identity,
        "analysis_result": analysis_result,
        "report_paths": report_paths,
    }


def main(args=None):
    """Run the CLI and return an appropriate process exit code."""

    parsed_args = parse_arguments(args)

    try:
        audit_result = run_audit(parsed_args)

    except (BotoCoreError, RuntimeError) as exc:
        print(
            f"Audit could not start: {exc}",
            file=sys.stderr,
        )
        return 2

    identity = audit_result["identity"]
    analysis_result = audit_result["analysis_result"]
    report_paths = audit_result["report_paths"]

    status = "SUCCESSFUL" if analysis_result.success else "INCOMPLETE"

    print("\nAWS IAM Security Audit")
    print("----------------------")
    print(f"AWS Account: {identity.get('Account', 'Unknown')}")
    print(f"Identity: {identity.get('Arn', 'Unknown')}")
    print(f"Audit Status: {status}")
    print(f"Total Findings: {len(analysis_result.findings)}")
    print(f"Rule Errors: {len(analysis_result.rule_errors)}")
    print(f"Collection Errors: {len(analysis_result.collection_errors)}")

    print("\nGenerated Reports:")

    for report_type, report_path in report_paths.items():
        print(f"{report_type.upper()}: {report_path}")

    return 0 if analysis_result.success else 1


if __name__ == "__main__":
    raise SystemExit(main())
