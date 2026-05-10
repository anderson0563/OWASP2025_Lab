from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal


Classification = Literal["VULNERABLE", "NOT_VULNERABLE", "INCONCLUSIVE", "ERROR"]


@dataclass
class Finding:
    endpoint: str
    method: str
    status_code: int | None
    observed_behavior: str
    classification: Classification
    evidence: dict[str, Any] = field(default_factory=dict)
    impact: str = ""
    recommendation: str = ""
    mitigation_expected: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "method": self.method,
            "status_code": self.status_code,
            "observed_behavior": self.observed_behavior,
            "classification": self.classification,
            "evidence": self.evidence,
            "impact": self.impact,
            "recommendation": self.recommendation,
            "mitigation_expected": self.mitigation_expected,
        }


@dataclass
class LabReport:
    owasp_code: str
    vulnerability_name: str
    description: str
    portal_mode: str
    findings: list[Finding]

    @property
    def classification(self) -> Classification:
        classes = [finding.classification for finding in self.findings]
        if "VULNERABLE" in classes:
            return "VULNERABLE"
        if "ERROR" in classes:
            return "ERROR"
        if "INCONCLUSIVE" in classes:
            return "INCONCLUSIVE"
        return "NOT_VULNERABLE"

    def to_dict(self) -> dict[str, Any]:
        return {
            "owasp_code": self.owasp_code,
            "vulnerability_name": self.vulnerability_name,
            "description": self.description,
            "result": self.classification,
            "portal_mode": self.portal_mode,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "findings": [finding.to_dict() for finding in self.findings],
        }

