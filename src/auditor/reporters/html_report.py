
"""HTML report generation for IAM security analysis results."""

import html
from pathlib import Path

from auditor.models.analysis_result import AnalysisResult
from auditor.models.finding import Finding


def generate_html_report(
    findings: list[Finding] | None = None,
    output_file: str | Path | None = None,
    *,
    analysis_result: AnalysisResult | None = None,
) -> Path:
    """Generate an HTML report from findings or a complete analysis result."""

    if output_file is None:
        raise ValueError("An output file must be specified.")

    if findings is not None and analysis_result is not None:
        raise ValueError(
            "Provide either findings or analysis_result, not both."
        )

    rule_errors = []
    collection_errors = []
    audit_success = True

    if analysis_result is not None:
        findings = analysis_result.findings
        rule_errors = analysis_result.rule_errors
        collection_errors = analysis_result.collection_errors
        audit_success = analysis_result.success
    else:
        findings = findings or []

    severity_colors = {
        "CRITICAL": "#991b1b",
        "HIGH": "#dc2626",
        "MEDIUM": "#d97706",
        "LOW": "#2563eb",
        "INFO": "#475569",
    }

    finding_sections = []

    for finding in findings:
        severity = finding.severity.upper()
        color = severity_colors.get(severity, "#475569")
        evidence = html.escape(str(finding.evidence))

        finding_sections.append(
            f"""
            <section class="finding">
                <h2>{html.escape(finding.title)}</h2>
                <p>
                    <strong>Severity:</strong>
                    <span class="severity"
                          style="background-color: {color}">
                        {html.escape(severity)}
                    </span>
                </p>
                <p><strong>Finding ID:</strong>
                    {html.escape(finding.finding_id)}</p>
                <p><strong>Resource type:</strong>
                    {html.escape(finding.resource_type)}</p>
                <p><strong>Resource name:</strong>
                    {html.escape(finding.resource_name)}</p>
                <p><strong>Description:</strong>
                    {html.escape(finding.description)}</p>
                <h3>Evidence</h3>
                <pre>{evidence}</pre>
                <h3>Recommendation</h3>
                <p>{html.escape(finding.recommendation)}</p>
                <p class="timestamp">
                    Detected at: {html.escape(finding.detected_at)}
                </p>
            </section>
            """
        )

    findings_html = "\n".join(finding_sections)

    if not findings:
        if rule_errors or collection_errors:
            findings_html = (
                "<p>No findings were returned because the audit "
                "encountered errors.</p>"
            )
        else:
            findings_html = "<p>No security findings detected.</p>"

    error_sections = []

    for error in rule_errors:
        error_sections.append(
            f"""
            <section class="error">
                <h3>{html.escape(error.rule_name)}</h3>
                <p><strong>Error type:</strong>
                    {html.escape(error.error_type)}</p>
                <p><strong>Error message:</strong>
                    {html.escape(error.message)}</p>
            </section>
            """
        )

    rule_errors_html = "\n".join(error_sections)

    if not rule_errors:
        rule_errors_html = "<p>No detection-rule errors occurred.</p>"

    collection_error_sections = []

    for error in collection_errors:
        collection_error_sections.append(
            f"""
            <section class="error">
                <p>{html.escape(error)}</p>
            </section>
            """
        )

    collection_errors_html = "\n".join(collection_error_sections)

    if not collection_errors:
        collection_errors_html = "<p>No collection errors occurred.</p>"

    audit_status = "Successful" if audit_success else "Incomplete"
    status_class = "success" if audit_success else "failure"

    report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AWS IAM Security Audit Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            background: #f1f5f9;
            color: #1e293b;
            margin: 0;
            padding: 30px;
        }}
        main {{
            max-width: 1000px;
            margin: auto;
        }}
        h1 {{
            color: #0f172a;
        }}
        .summary, .finding, .error {{
            background: white;
            padding: 24px;
            margin-bottom: 20px;
            border-radius: 8px;
            box-shadow: 0 2px 8px rgba(0, 0, 0, 0.06);
        }}
        .severity {{
            color: white;
            padding: 5px 10px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: bold;
        }}
        .success {{
            color: #15803d;
            font-weight: bold;
        }}
        .failure {{
            color: #b91c1c;
            font-weight: bold;
        }}
        .error {{
            border-left: 5px solid #dc2626;
        }}
        pre {{
            background: #f8fafc;
            padding: 15px;
            border-radius: 5px;
            overflow-x: auto;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }}
        .timestamp {{
            color: #64748b;
            font-size: 12px;
        }}
    </style>
</head>
<body>
    <main>
        <h1>AWS IAM Security Audit Report</h1>

        <section class="summary">
            <h2>Audit Summary</h2>
            <p><strong>Audit status:</strong>
                <span class="{status_class}">{audit_status}</span>
            </p>
            <p><strong>Total findings:</strong> {len(findings)}</p>
            <p><strong>Total rule errors:</strong> {len(rule_errors)}</p>
            <p><strong>Total collection errors:</strong>
                {len(collection_errors)}</p>
        </section>

        <h2>Security Findings</h2>
        {findings_html}

        <h2>Detection Rule Errors</h2>
        {rule_errors_html}

        <h2>Collection Errors</h2>
        {collection_errors_html}
    </main>
</body>
</html>
"""

    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report_html, encoding="utf-8")

    return output_path
