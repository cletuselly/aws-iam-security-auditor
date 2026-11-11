
"""Read-only collector for the AWS IAM credential report."""

import csv
import io
import time
from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError


def collect_credential_report(session, timeout_seconds=60):
    """Generate and collect the AWS account credential report."""

    iam = session.client("iam")

    collection_errors = []

    try:
        response = iam.generate_credential_report()
        status = response["State"]

        start_time = time.monotonic()

        while status != "COMPLETE":
            if time.monotonic() - start_time >= timeout_seconds:
                raise TimeoutError(
                    "Credential report generation timed out."
                )

            time.sleep(2)

            response = iam.generate_credential_report()
            status = response["State"]

        report_response = iam.get_credential_report()

        report_content = report_response["Content"].decode("utf-8")

        reader = csv.DictReader(io.StringIO(report_content))
        credentials = list(reader)

        return {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "credentials": credentials,
            "total_credentials": len(credentials),
            "collection_errors": collection_errors,
            "complete": True,
        }

    except (ClientError, BotoCoreError, TimeoutError) as exc:
        collection_errors.append(
            f"Credential report: {exc!s}"
        )

        return {
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "credentials": [],
            "total_credentials": 0,
            "collection_errors": collection_errors,
            "complete": False,
        }
