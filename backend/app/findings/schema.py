"""Tool-agnostic finding shape produced by normalisers and consumed by dedupe/scoring/persist."""

from dataclasses import dataclass, field


@dataclass
class FindingDraft:
    category: str
    title: str
    severity: str
    confidence: str
    cwe: str | None
    owasp: str | None
    file: str | None
    line_start: int | None
    line_end: int | None
    snippet: str
    context: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    remediation: str = ""
    source_tool: str = "analyzer"
    rule_id: str = ""
    severity_static: str | None = None
