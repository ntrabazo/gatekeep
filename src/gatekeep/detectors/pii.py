"""PII detectors: SSN (with invalid-prefix rejection), credit card (Luhn; plain digit runs or
printed-card grouping), email, US phone. Validation beyond the regex keeps false positives down."""

import re

from . import Finding, make_preview

# re.ASCII: \b must see an edge between "邮箱" and an address typed right against it, as JS does.
# SSN ddd-dd-dddd; capture groups let us reject structurally-invalid numbers below.
_SSN = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b", re.ASCII)
# SSN typed any other way: spaces, dots, or no separators at all. Those shapes are also ordinary
# numbers, so a match needs evidence: an SSN label just before it, or (spaces only) standing
# alone rather than inside a longer row of numbers.
_SSN_SEP = r"(?:[ \t\u00a0]{1,2}|[-.\u2010-\u2013])?"
_SSN_LOOSE = re.compile(r"(?<![0-9A-Za-z])([0-9]{3})(" + _SSN_SEP + r")([0-9]{2})(" + _SSN_SEP
                        + r")([0-9]{4})(?![0-9A-Za-z])")
_SSN_LABEL = re.compile(r"(?:\bssns?\b|\bss#|\bsocial\s+security\b|\bsocial\s*(?:is\b|number\b|no\b|#|:))"
                        r"[^0-9]{0,25}$", re.IGNORECASE | re.ASCII)
_IN_NUMBER_ROW_BEFORE = re.compile(r"[0-9](?:[ \t\u00a0]{1,2}|[,./-])$")
_IN_NUMBER_ROW_AFTER = re.compile(r"^(?:[ \t\u00a0]{1,2}|[,./-])[0-9]")
_SPACES = " \t\u00a0"
# Credit card: contiguous 13-19 digit run; only a Finding if it passes Luhn.
_CC_RUN = re.compile(r"(?<!\d)\d{13,19}(?!\d)", re.ASCII)
# Credit card typed the way it is printed: 4-4-4-4 (plus -3 for 19 digits), Amex 4-6-5, Diners
# 4-6-4, with one consistent separator. A lookahead, so an ordinary 4-digit number in front of the
# card cannot swallow its first group. Needs a real issuer prefix as well as Luhn.
_CC_SEP = r"([ \t\u00a0]{1,2}|[-.\u2010-\u2013])"
_CC_GROUPED = re.compile(
    r"(?<![0-9])(?=((?:2[2-7]|3[05]|[456][0-9])[0-9]{2}" + _CC_SEP + r"[0-9]{4}\2[0-9]{4}\2[0-9]{4})"
    r"(\2[0-9]{3})?(?![0-9]))")
_CC_AMEX_DINERS = re.compile(
    r"(?<![0-9])(?=(3[47][0-9]{2}" + _CC_SEP + r"[0-9]{6}\2[0-9]{5}|3[0689][0-9]{2}"
    + _CC_SEP + r"[0-9]{6}\3[0-9]{4})(?![0-9]))")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", re.ASCII)
# US phone: requires formatting (separators, parens, or +1) so bare 10-digit IDs don't match.
_PHONE = re.compile(r"(?<!\d)(?:\+1\d{10}|(?:\+1[-. ]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-. ])\d{3}[-. ]\d{4})(?!\d)")


def luhn_check(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _ssn_valid(area: str, group: str, serial: str) -> bool:
    # SSA never issues: area 000/666/900-999, group 00, serial 0000.
    if area in ("000", "666") or area.startswith("9"):
        return False
    return group != "00" and serial != "0000"


def _loose_ssn_ok(text: str, m: re.Match) -> bool:
    """Is this space/dot/unseparated 3-2-4 number an SSN rather than ordinary digits?"""
    before = text[max(0, m.start() - 60):m.start()]
    if _SSN_LABEL.search(before):
        return True
    sep1, sep2 = m.group(2), m.group(4)
    if not (sep1 and sep2 and sep1[0] in _SPACES and sep2[0] in _SPACES):
        return False
    return not (_IN_NUMBER_ROW_BEFORE.search(before) or _IN_NUMBER_ROW_AFTER.search(text[m.end():m.end() + 3]))


def _digits(s: str) -> str:
    return re.sub(r"[^0-9]", "", s)


def _grouped_cards(text: str) -> list[tuple[int, int]]:
    """Spans of separated card numbers, longest valid reading first, never overlapping."""
    spans = []
    for m in _CC_GROUPED.finditer(text):
        for candidate in ((m.group(1) + m.group(3)) if m.group(3) else "", m.group(1)):
            if candidate and luhn_check(_digits(candidate)):
                spans.append((m.start(), m.start() + len(candidate)))
                break
    for m in _CC_AMEX_DINERS.finditer(text):
        if luhn_check(_digits(m.group(1))):
            spans.append((m.start(), m.start() + len(m.group(1))))
    kept: list[tuple[int, int]] = []
    for span in sorted(spans):
        if not kept or span[0] >= kept[-1][1]:
            kept.append(span)
    return kept


def scan(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in _SSN.finditer(text):
        if _ssn_valid(*m.groups()):
            findings.append(Finding("pii", "ssn", (m.start(), m.end()), make_preview(m.group())))
    dashed = {m.start() for m in _SSN.finditer(text)}
    for m in _SSN_LOOSE.finditer(text):
        if m.start() not in dashed and _ssn_valid(m.group(1), m.group(3), m.group(5)) and _loose_ssn_ok(text, m):
            findings.append(Finding("pii", "ssn", (m.start(), m.end()), make_preview(m.group())))
    for m in _CC_RUN.finditer(text):
        if luhn_check(m.group()):
            findings.append(Finding("pii", "credit_card", (m.start(), m.end()), make_preview(m.group())))
    for start, end in _grouped_cards(text):
        findings.append(Finding("pii", "credit_card", (start, end), make_preview(text[start:end])))
    for m in _EMAIL.finditer(text):
        findings.append(Finding("pii", "email", (m.start(), m.end()), make_preview(m.group())))
    for m in _PHONE.finditer(text):
        findings.append(Finding("pii", "phone", (m.start(), m.end()), make_preview(m.group())))
    return findings
