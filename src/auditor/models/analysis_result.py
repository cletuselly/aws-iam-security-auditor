
"""Data model for the results of a security analysis."""

from dataclasses import asdict, dataclass, field

from auditor.models.finding import Finding


@dataclass
class RuleError:
    """Represent an error encountered while executing a detection rule."""

    rule_name: str
    error_type: str
    message: str


@dataclass
class AnalysisResult:
    """Represent the complete outcome of a security analysis."""

    findings: list[Finding]
    rule_errors: list[RuleError]
    collection_errors: list[str] = field(default_factory=list)

    @property
    def success(self) -> bool:
        """Return True only when collection and analysis complete successfully."""
        return not self.rule_errors and not self.collection_errors

    def to_dict(self) -> dict:
        """Convert the analysis result into a dictionary for reporting."""
        return {
            "success": self.success,
            "findings": [finding.to_dict() for finding in self.findings],
            "rule_errors": [asdict(error) for error in self.rule_errors],
            "collection_errors": self.collection_errors,
        }
