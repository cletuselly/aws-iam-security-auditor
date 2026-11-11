
"""Standard data model for IAM security findings."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class Finding:
    """Represent one security finding discovered by the auditor."""

    finding_id: str
    title: str
    severity: str
    resource_type: str
    resource_name: str
    description: str
    evidence: dict[str, Any]
    recommendation: str
    detected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        """Convert the finding into a dictionary for reporting."""
        return asdict(self)
