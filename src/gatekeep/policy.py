"""Policy engine: map findings to a single Decision via policies.yaml rules.
Severity order is block > redact > allow across all findings in the request."""

from dataclasses import dataclass, field
from typing import Literal

from .config import Policies
from .detectors import Finding
from .detectors.injection import document_score

_SEVERITY = {"allow": 0, "redact": 1, "block": 2}


@dataclass
class Decision:
    action: Literal["block", "redact", "allow"]
    redacted_texts: list[str] = field(default_factory=list)
    matched_rules: list[str] = field(default_factory=list)  # "category:action" per finding
    injection_score: float = 0.0                            # document score (same as /v1/screen + eval card)
    injection_categories: list[str] = field(default_factory=list)  # distinct techniques


def _action_for(finding: Finding, policies: Policies) -> str:
    for rule in policies.rules:  # first match wins
        if rule.category == finding.category:
            return rule.action
    return policies.default_action


def _redact(text: str, findings: list[Finding], policies: Policies) -> str:
    """Replace redact-mapped finding spans right-to-left so earlier offsets stay valid.
    Overlapping spans (an SSN inside an email address) merge into one replacement first:
    replacing them one by one would cut into the text that follows."""
    merged: list[list] = []  # [start, end, category]
    for f in sorted(findings, key=lambda f: f.span):
        if _action_for(f, policies) != "redact":
            continue
        if merged and f.span[0] < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], f.span[1])
        else:
            merged.append([f.span[0], f.span[1], f.category])
    for start, end, category in reversed(merged):
        text = text[:start] + f"[REDACTED:{category.upper()}]" + text[end:]
    return text


def decide(texts: list[str], findings_per_text: list[list[Finding]], policies: Policies) -> Decision:
    action = "allow"
    matched: list[str] = []

    # Injection findings are handled out of band: scored + mode-aware, and kept away
    # from _redact (their spans are normalized-text offsets — see detectors/injection.py).
    base_per_text = [[f for f in fs if f.category != "injection"] for fs in findings_per_text]
    injection_findings = [f for fs in findings_per_text for f in fs if f.category == "injection"]

    for findings in base_per_text:
        for f in findings:
            fa = _action_for(f, policies)
            matched.append(f"{f.category}:{fa}")
            if _SEVERITY[fa] > _SEVERITY[action]:
                action = fa

    # The SAME aggregate the eval card measures and /v1/screen returns, so a prompt the card
    # counts as caught is exactly a prompt enforce mode blocks.
    injection_score = document_score(injection_findings)
    injection_categories = sorted({f.detector for f in injection_findings})
    if injection_findings:
        cfg = policies.injection
        if cfg.mode == "enforce" and injection_score >= cfg.block_threshold:
            fa = _action_for(injection_findings[0], policies)  # the policies.yaml injection rule
            matched.append(f"injection:{fa}")
            if _SEVERITY[fa] > _SEVERITY[action]:
                action = fa
        else:
            matched.append("injection:shadow")  # shadow / below threshold: log-and-allow

    redacted = list(texts)
    if action == "redact":
        redacted = [_redact(t, fs, policies) for t, fs in zip(texts, base_per_text)]
    return Decision(action=action, redacted_texts=redacted, matched_rules=matched,
                    injection_score=injection_score, injection_categories=injection_categories)
