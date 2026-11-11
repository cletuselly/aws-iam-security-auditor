
"""JSON report generation for IAM security analysis results."""

import json
from pathlib import Path

from auditor.models.analysis_result import AnalysisResult
from auditor.models.finding import Finding


def generate_json_report(
    findings: list[Finding] | None = None,
    output_file: str | Path | None = None,
    *,
    analysis_result: AnalysisResult | None = None,
) -> Path:
    """Generate a JSON report from findings or a complete analysis result."""

    if output_file is None:
        raise ValueError("An output file must be specified.")

    if findings is not None and analysis_result is not None:
        raise ValueError(
            "Provide either findings or analysis_result, not both."
        )

    if analysis_result is not None:
        report = {
            "success": analysis_result.success,
            "total_findings": len(analysis_result.findings),
            "total_rule_errors": len(analysis_result.rule_errors),
            "total_collection_errors": len(
                analysis_result.collection_errors
            ),
            "findings": [
                finding.to_dict()
                for finding in analysis_result.findings
            ],
            "rule_errors": [
                {
                    "rule_name": error.rule_name,
                    "error_type": error.error_type,
                    "message": error.message,
                }
                for error in analysis_result.rule_errors
            ],
            "collection_errors": analysis_result.collection_errors,
        }

    else:
        findings = findings or []

        report = {
            "total_findings": len(findings),
            "findings": [
                finding.to_dict()
                for finding in findings
            ],
        }

    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)

    return output_path
