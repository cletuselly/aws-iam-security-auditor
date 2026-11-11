
import csv
import io
from unittest.mock import MagicMock

from auditor.collector.credentials import collect_credential_report


def test_collect_credential_report_returns_credentials():
    """Verify that the credential report is collected and parsed."""

    session = MagicMock()
    iam = session.client.return_value

    csv_content = io.StringIO()
    writer = csv.DictWriter(
        csv_content,
        fieldnames=[
            "user",
            "mfa_active",
            "password_enabled",
        ],
    )

    writer.writeheader()
    writer.writerow({
        "user": "<root_account>",
        "mfa_active": "true",
        "password_enabled": "true",
    })

    writer.writerow({
        "user": "iam-auditor",
        "mfa_active": "true",
        "password_enabled": "true",
    })

    iam.generate_credential_report.return_value = {
        "State": "COMPLETE"
    }

    iam.get_credential_report.return_value = {
        "Content": csv_content.getvalue().encode("utf-8")
    }

    result = collect_credential_report(session)

    assert result["total_credentials"] == 2
    assert result["complete"] is True
    assert result["credentials"][0]["user"] == "<root_account>"
    assert result["credentials"][1]["user"] == "iam-auditor"

    iam.generate_credential_report.assert_called_once()
    iam.get_credential_report.assert_called_once()
