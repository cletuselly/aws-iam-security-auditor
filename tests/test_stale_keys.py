
from datetime import datetime, timedelta, timezone

from auditor.analyzer.rules.stale_keys import (
    detect_stale_access_keys,
)


def test_detects_active_access_key_unused_for_120_days():
    last_used = datetime.now(timezone.utc) - timedelta(days=120)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIATEST123456789",
            "status": "Active",
            "created_at": "2025-01-01T00:00:00+00:00",
            "last_used_date": last_used.isoformat(),
        }
    ]

    findings = detect_stale_access_keys(access_keys)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].resource_name == "AKIATEST123456789"


def test_ignores_recently_used_access_key():
    last_used = datetime.now(timezone.utc) - timedelta(days=20)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIARECENT123456",
            "status": "Active",
            "last_used_date": last_used.isoformat(),
        }
    ]

    findings = detect_stale_access_keys(access_keys)

    assert findings == []


def test_ignores_inactive_access_key():
    last_used = datetime.now(timezone.utc) - timedelta(days=120)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIAINACTIVE123",
            "status": "Inactive",
            "last_used_date": last_used.isoformat(),
        }
    ]

    findings = detect_stale_access_keys(access_keys)

    assert findings == []


def test_detects_never_used_access_key_created_120_days_ago():
    created_at = datetime.now(timezone.utc) - timedelta(days=120)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIANEVERUSED123",
            "status": "Active",
            "created_at": created_at.isoformat(),
            "last_used_date": None,
            "collection_errors": [],
        }
    ]

    findings = detect_stale_access_keys(access_keys)

    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].resource_name == "AKIANEVERUSED123"


def test_ignores_never_used_access_key_created_20_days_ago():
    created_at = datetime.now(timezone.utc) - timedelta(days=20)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIANEWKEY123456",
            "status": "Active",
            "created_at": created_at.isoformat(),
            "last_used_date": None,
            "collection_errors": [],
        }
    ]

    findings = detect_stale_access_keys(access_keys)

    assert findings == []


def test_ignores_key_when_last_used_collection_failed():
    created_at = datetime.now(timezone.utc) - timedelta(days=120)

    access_keys = [
        {
            "username": "test-user",
            "access_key_id": "AKIAERRORKEY123",
            "status": "Active",
            "created_at": created_at.isoformat(),
            "last_used_date": None,
            "collection_errors": ["Access denied"],
        }
    ]

    findings = detect_stale_access_keys(access_keys)

    assert findings == []
