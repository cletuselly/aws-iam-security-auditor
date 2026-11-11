
"""CSV report generation for IAM security analysis results."""

import csv
import json
from pathlib import Path

from auditor.models.analysis_result import AnalysisResult
from auditor.models.finding import Finding

CSV_FIELDS = [
    "finding_id",
    "title",
    "severity",
    "resource_type",
    "resource_name",
    "description",
    "evidence",
    "recommendation",
    "detected_at",
    "audit_success",
    "total_rule_errors",
    "total_collection_errors",
    "collection_errors",
]


def generate_csv_report(
    findings: list[Finding] | None = None,
    output_file: str | Path | None = None,
    *,
    analysis_result: AnalysisResult | None = None,
) -> Path:
    """Generate a CSV report from findings or a complete analysis result."""

    if output_file is None:
        raise ValueError("An output file must be specified.")

    if findings is not None and analysis_result is not None:
        raise ValueError(
            "Provide either findings or analysis_result, not both."
        )

    audit_success = True
    total_rule_errors = 0
    total_collection_errors = 0
    collection_errors = []

    if analysis_result is not None:
        findings = analysis_result.findings
        audit_success = analysis_result.success
        total_rule_errors = len(analysis_result.rule_errors)
        total_collection_errors = len(
            analysis_result.collection_errors
        )
        collection_errors = analysis_result.collection_errors
    else:
        findings = findings or []

    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=CSV_FIELDS,
        )

        writer.writeheader()

        for finding in findings:
            finding_data = finding.to_dict()

            finding_data["evidence"] = json.dumps(
                finding.evidence,
                ensure_ascii=False,
                sort_keys=True,
            )

            finding_data["audit_success"] = audit_success
            finding_data["total_rule_errors"] = total_rule_errors
            finding_data["total_collection_errors"] = (
                total_collection_errors
            )
            finding_data["collection_errors"] = json.dumps(
                collection_errors,
                ensure_ascii=False,
            )

            writer.writerow(finding_data)

    return output_path
