
from unittest.mock import MagicMock

from auditor.collector.access_keys import collect_iam_access_keys


def test_collect_iam_access_keys_returns_empty_result():
    """Verify that the collector handles an account with no IAM users."""

    session = MagicMock()
    iam = session.client.return_value

    paginator = MagicMock()
    paginator.paginate.return_value = [
        {"Users": []}
    ]

    iam.get_paginator.return_value = paginator

    result = collect_iam_access_keys(session)

    assert result["total_access_keys"] == 0
    assert result["access_keys"] == []
    assert result["complete"] is True
    assert result["collection_errors"] == []

    session.client.assert_called_once_with("iam")
    iam.get_paginator.assert_called_once_with("list_users")
