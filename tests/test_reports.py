
"""Tests for JSON and HTML report generation."""
import csv
import json

from auditor.models.analysis_result import AnalysisResult, RuleError
from auditor.models.finding import Finding
from auditor.reporters.csv_report import generate_csv_report
from auditor.reporters.html_report import generate_html_report
from auditor.reporters.json_report import generate_json_report


def create_test_finding():
    """Create a sample security finding for testing."""

    return Finding(
        finding_id="IAM-001",
        title="Administrative Access Detected",
        severity="HIGH",
        resource_type="IAM Policy",
        resource_name="AdministratorAccess",
        description="Unrestricted administrative permissions detected.",
        evidence={
            "action": "*",
            "resource": "*",
        },
        recommendation="Apply least-privilege permissions.",
    )


def test_generate_json_report(tmp_path):
    """Test that findings are exported correctly to JSON."""

    finding = create_test_finding()
    output_file = tmp_path / "report.json"

    result = generate_json_report(
        findings=[finding],
        output_file=output_file,
    )

    assert result == output_file
    assert output_file.exists()

    with output_file.open(encoding="utf-8") as file:
        report = json.load(file)

    assert report["total_findings"] == 1
    assert len(report["findings"]) == 1
    assert report["findings"][0]["finding_id"] == "IAM-001"
    assert report["findings"][0]["severity"] == "HIGH"


def test_generate_empty_json_report(tmp_path):
    """Test that an empty findings list produces a valid report."""

    output_file = tmp_path / "empty_report.json"

    generate_json_report(
        findings=[],
        output_file=output_file,
    )

    with output_file.open(encoding="utf-8") as file:
        report = json.load(file)

    assert report["total_findings"] == 0
    assert report["findings"] == []


def test_generate_json_report_creates_directory(tmp_path):
    """Test that missing output directories are created."""

    output_file = tmp_path / "reports" / "security" / "report.json"

    generate_json_report(
        findings=[create_test_finding()],
        output_file=output_file,
    )

    assert output_file.exists()


def test_generate_html_report(tmp_path):
    """Test that findings are included in the HTML report."""

    finding = create_test_finding()
    output_file = tmp_path / "report.html"

    result = generate_html_report(
        findings=[finding],
        output_file=output_file,
    )

    assert result == output_file
    assert output_file.exists()

    report = output_file.read_text(encoding="utf-8")

    assert "<!DOCTYPE html>" in report
    assert "AWS IAM Security Audit Report" in report
    assert "Administrative Access Detected" in report
    assert "IAM-001" in report
    assert "HIGH" in report
    assert "Apply least-privilege permissions." in report


def test_generate_empty_html_report(tmp_path):
    """Test that an empty findings list produces a valid HTML report."""

    output_file = tmp_path / "empty_report.html"

    generate_html_report(
        findings=[],
        output_file=output_file,
    )

    report = output_file.read_text(encoding="utf-8")

    assert "Total findings:</strong> 0" in report
    assert "No security findings detected." in report


def test_generate_html_report_escapes_untrusted_content(tmp_path):
    """Test that finding content cannot inject HTML into the report."""

    finding = create_test_finding()
    finding.title = "<script>alert('test')</script>"

    output_file = tmp_path / "safe_report.html"

    generate_html_report(
        findings=[finding],
        output_file=output_file,
    )

    report = output_file.read_text(encoding="utf-8")

    assert "<script>alert('test')</script>" not in report
    assert "&lt;script&gt;" in report

def test_generate_csv_report(tmp_path):
    """Test that findings are exported correctly to CSV."""

    finding = create_test_finding()
    output_file = tmp_path / "report.csv"

    result = generate_csv_report(
        findings=[finding],
        output_file=output_file,
    )

    assert result == output_file
    assert output_file.exists()

    with output_file.open(
        encoding="utf-8",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["finding_id"] == "IAM-001"
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["resource_name"] == "AdministratorAccess"


def test_generate_empty_csv_report(tmp_path):
    """Test that an empty findings list produces a CSV with headers."""

    output_file = tmp_path / "empty_report.csv"

    generate_csv_report(
        findings=[],
        output_file=output_file,
    )

    with output_file.open(
        encoding="utf-8",
        newline="",
    ) as file:
        reader = csv.DictReader(file)
        rows = list(reader)

        assert "finding_id" in reader.fieldnames
        assert "severity" in reader.fieldnames
        assert "evidence" in reader.fieldnames
        assert rows == []


def test_generate_csv_report_creates_directory(tmp_path):
    """Test that missing output directories are created."""

    output_file = tmp_path / "reports" / "security" / "report.csv"

    generate_csv_report(
        findings=[create_test_finding()],
        output_file=output_file,
    )

    assert output_file.exists()
def test_generate_json_report_with_analysis_result(tmp_path):
    """Test that a complete analysis result is exported to JSON."""

    finding = create_test_finding()

    analysis_result = AnalysisResult(
        findings=[finding],
        rule_errors=[],
    )

    output_file = tmp_path / "analysis_report.json"

    generate_json_report(
        output_file=output_file,
        analysis_result=analysis_result,
    )

    with output_file.open(encoding="utf-8") as file:
        report = json.load(file)

    assert report["success"] is True
    assert report["total_findings"] == 1
    assert report["total_rule_errors"] == 0
    assert len(report["findings"]) == 1
    assert report["rule_errors"] == []


def test_generate_json_report_includes_rule_errors(tmp_path):
    """Test that detection-rule errors are included in JSON."""

    analysis_result = AnalysisResult(
        findings=[create_test_finding()],
        rule_errors=[
            RuleError(
                rule_name="Administrative access detection",
                error_type="ValueError",
                message="Invalid policy document",
            )
        ],
    )

    output_file = tmp_path / "failed_analysis_report.json"

    generate_json_report(
        output_file=output_file,
        analysis_result=analysis_result,
    )

    with output_file.open(encoding="utf-8") as file:
        report = json.load(file)

    assert report["success"] is False
    assert report["total_findings"] == 1
    assert report["total_rule_errors"] == 1

    assert report["rule_errors"][0]["rule_name"] == (
        "Administrative access detection"
    )
    assert report["rule_errors"][0]["error_type"] == "ValueError"
    assert report["rule_errors"][0]["message"] == (
        "Invalid policy document"
    )
def test_generate_html_report_with_analysis_result(tmp_path):
    """Test that the HTML report displays the complete audit summary."""

    analysis_result = AnalysisResult(
        findings=[create_test_finding()],
        rule_errors=[],
    )

    output_file = tmp_path / "analysis_report.html"

    generate_html_report(
        output_file=output_file,
        analysis_result=analysis_result,
    )

    report = output_file.read_text(encoding="utf-8")

    assert "Audit status:" in report
    assert "Successful" in report
    assert "Total findings:</strong> 1" in report
    assert "Total rule errors:</strong> 0" in report
    assert "Administrative Access Detected" in report
    assert "No detection-rule errors occurred." in report


def test_generate_html_report_displays_rule_errors(tmp_path):
    """Test that failed detection rules appear in the HTML report."""

    analysis_result = AnalysisResult(
        findings=[create_test_finding()],
        rule_errors=[
            RuleError(
                rule_name="Administrative access detection",
                error_type="ValueError",
                message="Invalid policy document",
            )
        ],
    )

    output_file = tmp_path / "failed_analysis_report.html"

    generate_html_report(
        output_file=output_file,
        analysis_result=analysis_result,
    )

    report = output_file.read_text(encoding="utf-8")

    assert "Incomplete" in report
    assert "Total findings:</strong> 1" in report
    assert "Total rule errors:</strong> 1" in report
    assert "Detection Rule Errors" in report
    assert "Administrative access detection" in report
    assert "ValueError" in report
    assert "Invalid policy document" in report
def test_generate_csv_report_with_analysis_result(tmp_path):
    """Test that CSV exports audit metadata with findings."""

    analysis_result = AnalysisResult(
        findings=[create_test_finding()],
        rule_errors=[],
    )

    output_file = tmp_path / "analysis_report.csv"

    generate_csv_report(
        output_file=output_file,
        analysis_result=analysis_result,
    )

    with output_file.open(
        encoding="utf-8",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["finding_id"] == "IAM-001"
    assert rows[0]["audit_success"] == "True"
    assert rows[0]["total_rule_errors"] == "0"


def test_generate_csv_report_with_rule_errors(tmp_path):
    """Test that CSV identifies an incomplete audit."""

    analysis_result = AnalysisResult(
        findings=[create_test_finding()],
        rule_errors=[
            RuleError(
                rule_name="Administrative access detection",
                error_type="ValueError",
                message="Invalid policy document",
            )
        ],
    )

    output_file = tmp_path / "failed_analysis_report.csv"

    generate_csv_report(
        output_file=output_file,
        analysis_result=analysis_result,
    )

    with output_file.open(
        encoding="utf-8",
        newline="",
    ) as file:
        rows = list(csv.DictReader(file))

    assert len(rows) == 1
    assert rows[0]["audit_success"] == "False"
    assert rows[0]["total_rule_errors"] == "1"
