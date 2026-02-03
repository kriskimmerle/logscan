#!/usr/bin/env python3
"""logscan - Log File PII & Secret Scanner for Compliance.

Scans log files for accidentally leaked secrets, PII, and sensitive data.
Zero dependencies - Python 3.9+ stdlib only.

Usage:
    python logscan.py <logfile>           # Scan a log file
    python logscan.py <directory>          # Scan all log files in directory
    cat app.log | python logscan.py -      # Scan from stdin
    python logscan.py --check <logfile>    # CI mode (exit 1 on findings)
    python logscan.py --json <logfile>     # JSON output

Compliance frameworks: GDPR, PCI-DSS, HIPAA, SOC2, ISO27001
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from enum import IntEnum
from pathlib import Path
from typing import TextIO

__version__ = "1.0.0"

# ─── Severity ────────────────────────────────────────────────────────────────

class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name

SEVERITY_COLORS = {
    Severity.CRITICAL: "\033[1;91m",  # bright red
    Severity.HIGH: "\033[91m",        # red
    Severity.MEDIUM: "\033[93m",      # yellow
    Severity.LOW: "\033[96m",         # cyan
    Severity.INFO: "\033[90m",        # gray
}
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

# ─── Compliance Frameworks ───────────────────────────────────────────────────

COMPLIANCE = {
    "GDPR": "EU General Data Protection Regulation",
    "PCI-DSS": "Payment Card Industry Data Security Standard",
    "HIPAA": "Health Insurance Portability and Accountability Act",
    "SOC2": "Service Organization Control 2",
    "ISO27001": "ISO/IEC 27001 Information Security Management",
    "CCPA": "California Consumer Privacy Act",
}

# ─── Finding ─────────────────────────────────────────────────────────────────

@dataclass
class Finding:
    rule_id: str
    category: str
    description: str
    severity: Severity
    line_num: int
    matched_text: str
    masked_text: str
    context_before: list[str] = field(default_factory=list)
    context_after: list[str] = field(default_factory=list)
    compliance: list[str] = field(default_factory=list)
    file_path: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = str(self.severity)
        return d

# ─── Masking ─────────────────────────────────────────────────────────────────

def mask_value(text: str, show_chars: int = 4) -> str:
    """Mask a sensitive value, showing only first/last few chars."""
    if len(text) <= 8:
        return "*" * len(text)
    return text[:show_chars] + "*" * (len(text) - show_chars * 2) + text[-show_chars:]

def mask_short(text: str) -> str:
    """Mask shorter values more aggressively."""
    if len(text) <= 4:
        return "*" * len(text)
    return text[:2] + "*" * (len(text) - 2)

def mask_email(text: str) -> str:
    """Mask an email address."""
    parts = text.split("@")
    if len(parts) != 2:
        return mask_value(text)
    local = parts[0]
    domain = parts[1]
    masked_local = local[0] + "*" * (len(local) - 1) if len(local) > 1 else "*"
    return f"{masked_local}@{domain}"

def mask_phone(text: str) -> str:
    """Mask a phone number."""
    digits = re.sub(r'\D', '', text)
    if len(digits) <= 4:
        return "*" * len(text)
    # Show last 4 digits
    return re.sub(r'\d', '*', text[:-4]) + text[-4:]

def mask_cc(text: str) -> str:
    """Mask a credit card number."""
    digits = re.sub(r'\D', '', text)
    if len(digits) < 13:
        return mask_value(text)
    # Show last 4 digits only
    result = text
    count = 0
    masked = list(result)
    for i in range(len(masked)):
        if masked[i].isdigit():
            count += 1
            if count <= len(digits) - 4:
                masked[i] = '*'
    return ''.join(masked)

def mask_ssn(text: str) -> str:
    """Mask a Social Security Number."""
    digits = re.sub(r'\D', '', text)
    if len(digits) < 9:
        return mask_value(text)
    return "***-**-" + digits[-4:]

def mask_ip(text: str) -> str:
    """Mask an IP address."""
    parts = text.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.*.*"
    return mask_value(text)

# ─── Luhn Algorithm (Credit Card Validation) ─────────────────────────────────

def luhn_check(number: str) -> bool:
    """Validate a number using the Luhn algorithm."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    # Reverse and double every second digit
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0

# ─── Detection Rules ────────────────────────────────────────────────────────

@dataclass
class Rule:
    rule_id: str
    category: str
    description: str
    severity: Severity
    pattern: re.Pattern
    compliance: list[str]
    mask_fn: callable = mask_value
    validator: callable | None = None

# Secrets patterns
SECRET_RULES: list[Rule] = [
    Rule("LS001", "secret", "AWS Access Key", Severity.CRITICAL,
         re.compile(r'\b(AKIA[0-9A-Z]{16})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS002", "secret", "AWS Secret Key", Severity.CRITICAL,
         re.compile(r'(?i)(?:aws.?secret|secret.?access).{0,20}?[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS003", "secret", "GitHub Personal Access Token", Severity.CRITICAL,
         re.compile(r'\b(ghp_[a-zA-Z0-9]{36})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS004", "secret", "GitHub OAuth Token", Severity.CRITICAL,
         re.compile(r'\b(gho_[a-zA-Z0-9]{36})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS005", "secret", "GitHub Fine-grained PAT", Severity.CRITICAL,
         re.compile(r'\b(github_pat_[a-zA-Z0-9_]{22,})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS006", "secret", "OpenAI API Key", Severity.CRITICAL,
         re.compile(r'\b(sk-[a-zA-Z0-9]{48,})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS007", "secret", "OpenAI Project Key", Severity.CRITICAL,
         re.compile(r'\b(sk-proj-[a-zA-Z0-9_-]{20,})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS008", "secret", "Anthropic API Key", Severity.CRITICAL,
         re.compile(r'\b(sk-ant-[a-zA-Z0-9_-]{20,})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS009", "secret", "Slack Token", Severity.CRITICAL,
         re.compile(r'\b(xox[bpoas]-[a-zA-Z0-9-]{10,})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS010", "secret", "Slack Webhook URL", Severity.CRITICAL,
         re.compile(r'(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+)'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS011", "secret", "Stripe API Key", Severity.CRITICAL,
         re.compile(r'\b([sr]k_(live|test)_[a-zA-Z0-9]{20,})\b'),
         ["SOC2", "PCI-DSS", "ISO27001"], mask_value),
    Rule("LS012", "secret", "SendGrid API Key", Severity.CRITICAL,
         re.compile(r'\b(SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS013", "secret", "Twilio API Key", Severity.CRITICAL,
         re.compile(r'\b(SK[a-f0-9]{32})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS014", "secret", "Mailgun API Key", Severity.CRITICAL,
         re.compile(r'\b(key-[a-zA-Z0-9]{32})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS015", "secret", "Generic Bearer Token", Severity.HIGH,
         re.compile(r'(?i)(?:bearer|authorization)\s+(?:bearer\s+)?([a-zA-Z0-9_-]{20,})'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS016", "secret", "Generic API Key in Assignment", Severity.HIGH,
         re.compile(r'(?i)(?:api[_-]?key|apikey|api[_-]?secret|api[_-]?token)\s*[=:]\s*["\']?([a-zA-Z0-9_-]{16,})["\']?'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS017", "secret", "Password in Log", Severity.CRITICAL,
         re.compile(r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']?(\S{4,})["\']?'),
         ["SOC2", "GDPR", "ISO27001"], mask_value),
    Rule("LS018", "secret", "Private Key Block", Severity.CRITICAL,
         re.compile(r'(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)'),
         ["SOC2", "ISO27001"], lambda x: "-----BEGIN ***PRIVATE KEY***-----"),
    Rule("LS019", "secret", "JWT Token", Severity.HIGH,
         re.compile(r'\b(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS020", "secret", "Database Connection URL", Severity.CRITICAL,
         re.compile(r'((?:postgres|mysql|mongodb|redis|amqp)(?:ql)?://[^\s"\'<>]{10,})'),
         ["SOC2", "ISO27001"], lambda x: re.sub(r'://[^@]+@', '://***:***@', x)),
    Rule("LS021", "secret", "Google API Key", Severity.CRITICAL,
         re.compile(r'\b(AIza[0-9A-Za-z_-]{35})\b'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS022", "secret", "Heroku API Key", Severity.CRITICAL,
         re.compile(r'(?i)heroku.{0,20}?[=:]\s*["\']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["\']?'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS023", "secret", "Azure Storage Key", Severity.CRITICAL,
         re.compile(r'(?i)(?:account[_-]?key|storage[_-]?key)\s*[=:]\s*["\']?([a-zA-Z0-9+/]{86}==)["\']?'),
         ["SOC2", "ISO27001"], mask_value),
    Rule("LS024", "secret", "Generic Secret in Log", Severity.HIGH,
         re.compile(r'(?i)(?:secret|token|credential|auth)\s*[=:]\s*["\']?([a-zA-Z0-9_/+=-]{16,})["\']?'),
         ["SOC2", "ISO27001"], mask_value),
]

# PII patterns
PII_RULES: list[Rule] = [
    Rule("LP001", "pii", "Email Address", Severity.MEDIUM,
         re.compile(r'\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b'),
         ["GDPR", "CCPA", "HIPAA"], mask_email),
    Rule("LP002", "pii", "US Social Security Number", Severity.HIGH,
         re.compile(r'\b(\d{3}-\d{2}-\d{4})\b'),
         ["GDPR", "HIPAA", "PCI-DSS"], mask_ssn,
         lambda m: _validate_ssn(m)),
    Rule("LP003", "pii", "Credit Card Number (spaces)", Severity.CRITICAL,
         re.compile(r'\b(\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4})\b'),
         ["PCI-DSS", "GDPR"], mask_cc,
         lambda m: luhn_check(re.sub(r'\D', '', m))),
    Rule("LP004", "pii", "Credit Card Number (continuous)", Severity.CRITICAL,
         re.compile(r'(?<!\d)(\d{13,19})(?!\d)'),
         ["PCI-DSS", "GDPR"], mask_cc,
         lambda m: luhn_check(m) and _is_cc_prefix(m)),
    Rule("LP005", "pii", "US Phone Number", Severity.MEDIUM,
         re.compile(r'(?<!\d)(\+?1?[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})(?!\d)'),
         ["GDPR", "CCPA", "HIPAA"], mask_phone,
         lambda m: _validate_phone(m)),
    Rule("LP006", "pii", "International Phone Number", Severity.MEDIUM,
         re.compile(r'(\+\d{1,3}[-.\s]?\d{1,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4})'),
         ["GDPR", "CCPA"], mask_phone),
    Rule("LP007", "pii", "IPv4 Address", Severity.LOW,
         re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b'),
         ["GDPR"], mask_ip,
         lambda m: _validate_ipv4(m)),
    Rule("LP008", "pii", "Date of Birth Pattern", Severity.MEDIUM,
         re.compile(r'(?i)(?:dob|date.?of.?birth|birthday|birthdate)\s*[=:]\s*["\']?(\d{1,4}[-/]\d{1,2}[-/]\d{1,4})["\']?'),
         ["GDPR", "HIPAA", "CCPA"], mask_value),
    Rule("LP009", "pii", "Medical Record Number", Severity.HIGH,
         re.compile(r'(?i)(?:mrn|medical.?record|patient.?id)\s*[=:]\s*["\']?([A-Z0-9-]{4,20})["\']?'),
         ["HIPAA"], mask_value),
    Rule("LP010", "pii", "Passport Number", Severity.HIGH,
         re.compile(r'(?i)passport\s*(?:number|no|#|num)?\s*[=:]\s*["\']?([A-Z0-9]{6,12})["\']?'),
         ["GDPR", "CCPA"], mask_value),
    Rule("LP011", "pii", "Driver License Number", Severity.HIGH,
         re.compile(r"(?i)(?:driver'?s?\s*licen[sc]e|dl)\s*(?:number|no|#|num)?\s*[=:]\s*[\"']?([A-Z0-9]{5,15})[\"']?"),
         ["GDPR", "CCPA"], mask_value),
    Rule("LP012", "pii", "IBAN", Severity.HIGH,
         re.compile(r'\b([A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]?){0,16})\b'),
         ["GDPR", "PCI-DSS"], mask_value,
         lambda m: _validate_iban(m)),
]

# ─── Validators ──────────────────────────────────────────────────────────────

def _validate_ssn(text: str) -> bool:
    """Check if a XXX-XX-XXXX pattern is likely an SSN (not a date or version)."""
    digits = re.sub(r'\D', '', text)
    if len(digits) != 9:
        return False
    area = int(digits[:3])
    group = int(digits[3:5])
    serial = int(digits[5:])
    # Invalid SSN ranges
    if area == 0 or group == 0 or serial == 0:
        return False
    if area == 666 or area >= 900:
        return False
    return True

def _is_cc_prefix(text: str) -> bool:
    """Check if a continuous number has a valid credit card prefix (IIN)."""
    digits = re.sub(r'\D', '', text)
    if len(digits) < 13:
        return False
    first = int(digits[0])
    first2 = int(digits[:2])
    first4 = int(digits[:4])
    first6 = int(digits[:6])
    # Visa: 4
    if first == 4:
        return True
    # Mastercard: 51-55, 2221-2720
    if 51 <= first2 <= 55:
        return True
    if 2221 <= first4 <= 2720:
        return True
    # Amex: 34, 37
    if first2 in (34, 37):
        return True
    # Discover: 6011, 622126-622925, 644-649, 65
    if first4 == 6011 or first2 == 65:
        return True
    if 644 <= int(digits[:3]) <= 649:
        return True
    if 622126 <= first6 <= 622925:
        return True
    # Diners Club: 300-305, 36, 38
    if 300 <= int(digits[:3]) <= 305 or first2 in (36, 38):
        return True
    # JCB: 3528-3589
    if 3528 <= first4 <= 3589:
        return True
    return False

def _validate_phone(text: str) -> bool:
    """Check if a phone pattern is likely a real phone number."""
    digits = re.sub(r'\D', '', text)
    # Must have 10-11 digits (with or without country code)
    if len(digits) < 10 or len(digits) > 11:
        return False
    # Filter out things like IP addresses, version numbers
    if text.count('.') >= 2:
        return False
    # Filter out dates
    if re.match(r'\d{4}[-/]\d{2}[-/]\d{2}', text):
        return False
    # Filter out sequential digits (likely part of a token/key)
    if re.match(r'^\d{10,}$', text):
        return False
    # Must have at least one separator or paren to look phone-like
    # unless it starts with + (international format)
    if not text.startswith('+') and not re.search(r'[-.()\s]', text):
        return False
    return True

def _validate_ipv4(text: str) -> bool:
    """Check if an IP address is valid and not a version number."""
    parts = text.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if any(o < 0 or o > 255 for o in octets):
        return False
    # Filter out common non-IP patterns
    # Localhost and link-local are generally not PII
    if octets[0] == 127:
        return False
    if octets[0] == 0:
        return False
    # Filter version-like patterns (small numbers that look like semver)
    # e.g., 2.4.1.0, 1.0.0.1 — if all octets are < 20, likely a version
    if all(o < 20 for o in octets):
        return False
    # Filter out very common private IPs that aren't useful as PII
    # 10.x.x.x, 172.16-31.x.x, 192.168.x.x
    if octets[0] == 10:
        return False
    if octets[0] == 172 and 16 <= octets[1] <= 31:
        return False
    if octets[0] == 192 and octets[1] == 168:
        return False
    return True

def _validate_iban(text: str) -> bool:
    """Basic IBAN validation using mod-97 check."""
    if len(text) < 15 or len(text) > 34:
        return False
    # Move first 4 chars to end
    rearranged = text[4:] + text[:4]
    # Convert letters to numbers (A=10, B=11, etc.)
    num_str = ""
    for c in rearranged:
        if c.isdigit():
            num_str += c
        elif c.isalpha():
            num_str += str(ord(c.upper()) - 55)
        else:
            return False
    try:
        return int(num_str) % 97 == 1
    except ValueError:
        return False

# ─── Scanner ─────────────────────────────────────────────────────────────────

ALL_RULES = SECRET_RULES + PII_RULES

# Patterns that look like log line noise (timestamps, hex hashes, etc.)
# Used to reduce false positives for generic patterns
FALSE_POSITIVE_PATTERNS = [
    re.compile(r'^[0-9a-f]{32}$'),  # MD5 hash
    re.compile(r'^[0-9a-f]{40}$'),  # SHA1 hash
    re.compile(r'^[0-9a-f]{64}$'),  # SHA256 hash
    re.compile(r'^\d{10,13}$'),     # Unix timestamp
    re.compile(r'^0+$'),            # All zeros
    re.compile(r'^1+$'),            # All ones
    re.compile(r'^[0-9]+$'),        # All digits for generic patterns
]

# Log file extensions
LOG_EXTENSIONS = {
    '.log', '.txt', '.out', '.err', '.stderr', '.stdout',
    '.access', '.error', '.debug', '.trace', '.audit',
    '.syslog', '.messages',
}

def is_false_positive(rule: Rule, match_text: str) -> bool:
    """Check if a match is likely a false positive."""
    # Only apply FP filtering to generic rules
    if rule.rule_id in ('LS015', 'LS016', 'LS024'):
        for fp in FALSE_POSITIVE_PATTERNS:
            if fp.match(match_text):
                return True
    return False


def scan_line(line: str, line_num: int, rules: list[Rule],
              min_severity: Severity = Severity.LOW) -> list[Finding]:
    """Scan a single line for sensitive data."""
    findings: list[Finding] = []
    seen_matches: set[str] = set()  # Deduplicate within same line

    for rule in rules:
        if rule.severity < min_severity:
            continue

        for match in rule.pattern.finditer(line):
            matched_text = match.group(1) if match.lastindex else match.group(0)

            # Skip duplicates on same line
            dedup_key = f"{rule.rule_id}:{matched_text}"
            if dedup_key in seen_matches:
                continue
            seen_matches.add(dedup_key)

            # Skip false positives
            if is_false_positive(rule, matched_text):
                continue

            # Run validator if present
            if rule.validator and not rule.validator(matched_text):
                continue

            # Mask the matched text
            masked = rule.mask_fn(matched_text)

            findings.append(Finding(
                rule_id=rule.rule_id,
                category=rule.category,
                description=rule.description,
                severity=rule.severity,
                line_num=line_num,
                matched_text=matched_text,
                masked_text=masked,
                compliance=list(rule.compliance),
            ))

    return findings


def scan_stream(stream: TextIO, file_path: str = "<stdin>",
                rules: list[Rule] | None = None,
                min_severity: Severity = Severity.LOW,
                context_lines: int = 2,
                ignore_rules: set[str] | None = None) -> list[Finding]:
    """Scan a text stream for sensitive data."""
    if rules is None:
        rules = ALL_RULES

    if ignore_rules:
        rules = [r for r in rules if r.rule_id not in ignore_rules]

    findings: list[Finding] = []
    line_buffer: list[str] = []

    # Read all lines for context
    try:
        lines = stream.readlines()
    except (UnicodeDecodeError, IOError):
        return findings

    for i, line in enumerate(lines):
        line_num = i + 1
        line_findings = scan_line(line.rstrip('\n\r'), line_num, rules, min_severity)

        for finding in line_findings:
            finding.file_path = file_path

            # Add context
            start = max(0, i - context_lines)
            end = min(len(lines), i + context_lines + 1)
            finding.context_before = [
                lines[j].rstrip('\n\r') for j in range(start, i)
            ]
            finding.context_after = [
                lines[j].rstrip('\n\r') for j in range(i + 1, end)
            ]

        findings.extend(line_findings)

    return findings


def scan_file(file_path: str, **kwargs) -> list[Finding]:
    """Scan a file for sensitive data."""
    path = Path(file_path)
    if not path.exists():
        print(f"Error: File not found: {file_path}", file=sys.stderr)
        return []
    if not path.is_file():
        print(f"Error: Not a file: {file_path}", file=sys.stderr)
        return []

    # Skip binary files
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            # Read first 8KB to check if binary
            sample = f.read(8192)
            if '\0' in sample:
                return []
            f.seek(0)
            return scan_stream(f, file_path=str(path), **kwargs)
    except (IOError, OSError) as e:
        print(f"Error reading {file_path}: {e}", file=sys.stderr)
        return []


def scan_directory(dir_path: str, recursive: bool = True, **kwargs) -> list[Finding]:
    """Scan a directory for sensitive data in log files."""
    findings: list[Finding] = []
    path = Path(dir_path)

    if not path.exists() or not path.is_dir():
        print(f"Error: Not a directory: {dir_path}", file=sys.stderr)
        return findings

    pattern = "**/*" if recursive else "*"
    for file_path in sorted(path.glob(pattern)):
        if not file_path.is_file():
            continue
        # Scan files with known log extensions or any text file
        ext = file_path.suffix.lower()
        name = file_path.name.lower()
        if ext in LOG_EXTENSIONS or name in ('syslog', 'messages', 'auth.log'):
            findings.extend(scan_file(str(file_path), **kwargs))

    return findings


# ─── Output Formatters ───────────────────────────────────────────────────────

def format_severity(severity: Severity, use_color: bool = True) -> str:
    """Format severity with optional color."""
    if not use_color:
        return f"[{severity.name}]"
    return f"{SEVERITY_COLORS[severity]}[{severity.name}]{RESET}"


def print_text_report(findings: list[Finding], file_path: str = "",
                      use_color: bool = True, verbose: bool = False,
                      show_context: bool = True) -> None:
    """Print findings in human-readable text format."""
    if not findings:
        check = "✓" if use_color else "[OK]"
        path_info = f" {file_path}" if file_path else ""
        if use_color:
            print(f"\n  {BOLD}✓ No sensitive data found{path_info}{RESET}\n")
        else:
            print(f"\n  [OK] No sensitive data found{path_info}\n")
        return

    # Group by file
    by_file: dict[str, list[Finding]] = {}
    for f in findings:
        key = f.file_path or "<stdin>"
        by_file.setdefault(key, []).append(f)

    # Summary
    secrets = sum(1 for f in findings if f.category == "secret")
    pii = sum(1 for f in findings if f.category == "pii")
    critical = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in findings if f.severity == Severity.HIGH)
    medium = sum(1 for f in findings if f.severity == Severity.MEDIUM)
    low = sum(1 for f in findings if f.severity == Severity.LOW)

    if use_color:
        print(f"\n{BOLD}══════════════════════════════════════════{RESET}")
        print(f"{BOLD}  logscan v{__version__} — Sensitive Data Report{RESET}")
        print(f"{BOLD}══════════════════════════════════════════{RESET}\n")
    else:
        print(f"\n{'=' * 42}")
        print(f"  logscan v{__version__} — Sensitive Data Report")
        print(f"{'=' * 42}\n")

    total = len(findings)
    print(f"  Total findings: {total}")
    print(f"  Secrets: {secrets}  |  PII: {pii}")
    print(f"  Critical: {critical}  High: {high}  Medium: {medium}  Low: {low}")

    # Compliance impact
    frameworks: set[str] = set()
    for f in findings:
        frameworks.update(f.compliance)
    if frameworks:
        print(f"  Compliance impact: {', '.join(sorted(frameworks))}")

    print()

    # Findings by file
    for file_key, file_findings in by_file.items():
        if use_color:
            print(f"  {BOLD}─── {file_key} ({len(file_findings)} findings) ───{RESET}\n")
        else:
            print(f"  --- {file_key} ({len(file_findings)} findings) ---\n")

        for finding in file_findings:
            sev = format_severity(finding.severity, use_color)
            rule_tag = f"{DIM}{finding.rule_id}{RESET}" if use_color else finding.rule_id
            compliance_tag = ""
            if finding.compliance:
                tags = ", ".join(finding.compliance)
                compliance_tag = f" {DIM}[{tags}]{RESET}" if use_color else f" [{tags}]"

            print(f"  {sev} {finding.description} {rule_tag}{compliance_tag}")
            print(f"    Line {finding.line_num}: {finding.masked_text}")

            if show_context and verbose:
                if finding.context_before:
                    for ctx in finding.context_before:
                        if use_color:
                            print(f"    {DIM}  {ctx[:120]}{RESET}")
                        else:
                            print(f"      {ctx[:120]}")
                arrow = "→" if use_color else ">"
                # Show the finding line with masking
                line_display = finding.context_before[-1] if finding.context_before else ""
                print(f"    {arrow} (line {finding.line_num})")
                if finding.context_after:
                    for ctx in finding.context_after:
                        if use_color:
                            print(f"    {DIM}  {ctx[:120]}{RESET}")
                        else:
                            print(f"      {ctx[:120]}")

            print()

    # Compliance summary
    if frameworks:
        if use_color:
            print(f"  {BOLD}Compliance Summary:{RESET}")
        else:
            print("  Compliance Summary:")
        for fw in sorted(frameworks):
            desc = COMPLIANCE.get(fw, "")
            count = sum(1 for f in findings if fw in f.compliance)
            print(f"    {fw}: {count} findings — {desc}")
        print()


def print_json_report(findings: list[Finding]) -> None:
    """Print findings as JSON."""
    report = {
        "version": __version__,
        "total": len(findings),
        "summary": {
            "secrets": sum(1 for f in findings if f.category == "secret"),
            "pii": sum(1 for f in findings if f.category == "pii"),
            "by_severity": {
                "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL),
                "high": sum(1 for f in findings if f.severity == Severity.HIGH),
                "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM),
                "low": sum(1 for f in findings if f.severity == Severity.LOW),
                "info": sum(1 for f in findings if f.severity == Severity.INFO),
            },
            "compliance": sorted({fw for f in findings for fw in f.compliance}),
        },
        "findings": [f.to_dict() for f in findings],
    }
    # Strip actual matched text from JSON output for safety
    for f in report["findings"]:
        f.pop("matched_text", None)
    print(json.dumps(report, indent=2))


def print_csv_report(findings: list[Finding]) -> None:
    """Print findings as CSV."""
    print("file,line,rule_id,severity,category,description,masked_text,compliance")
    for f in findings:
        compliance = ";".join(f.compliance)
        # Escape CSV values
        masked = f.masked_text.replace('"', '""')
        desc = f.description.replace('"', '""')
        file_path = f.file_path.replace('"', '""')
        print(f'"{file_path}",{f.line_num},{f.rule_id},{f.severity.name},{f.category},"{desc}","{masked}","{compliance}"')


# ─── CLI ─────────────────────────────────────────────────────────────────────

def list_rules() -> None:
    """Print all available rules."""
    print(f"\nlogscan v{__version__} — Available Rules\n")
    print(f"  {'ID':<8} {'Sev':<10} {'Category':<10} {'Description':<40} {'Compliance'}")
    print(f"  {'─'*8} {'─'*10} {'─'*10} {'─'*40} {'─'*30}")
    for rule in ALL_RULES:
        compliance = ", ".join(rule.compliance)
        print(f"  {rule.rule_id:<8} {rule.severity.name:<10} {rule.category:<10} {rule.description:<40} {compliance}")
    print(f"\n  Total: {len(ALL_RULES)} rules\n")


def list_compliance() -> None:
    """Print supported compliance frameworks."""
    print(f"\nlogscan v{__version__} — Compliance Frameworks\n")
    for code, desc in COMPLIANCE.items():
        rules = [r for r in ALL_RULES if code in r.compliance]
        print(f"  {code:<12} {desc}")
        print(f"  {'':12} {len(rules)} rules\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="logscan",
        description="Log File PII & Secret Scanner for Compliance",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  logscan app.log                    Scan a log file
  logscan /var/log/                  Scan all log files in directory
  cat app.log | logscan -            Scan from stdin
  logscan --json app.log             JSON output
  logscan --csv app.log              CSV output
  logscan --check app.log            CI mode (exit 1 on findings)
  logscan --check --severity high    CI mode, only HIGH+ findings
  logscan --compliance PCI-DSS       Show only PCI-DSS relevant findings
  logscan --list-rules               List all detection rules
  logscan --list-compliance          List compliance frameworks
  kubectl logs pod | logscan -       Scan Kubernetes logs
  journalctl -u myapp | logscan -   Scan systemd journal""",
    )

    parser.add_argument("targets", nargs="*", default=[],
                        help="Log files or directories to scan (use - for stdin)")
    parser.add_argument("--version", action="version", version=f"logscan {__version__}")

    # Output format
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument("--json", action="store_true",
                              help="Output findings as JSON")
    output_group.add_argument("--csv", action="store_true",
                              help="Output findings as CSV")

    # Filtering
    parser.add_argument("--severity", type=str, default="low",
                        choices=["info", "low", "medium", "high", "critical"],
                        help="Minimum severity to report (default: low)")
    parser.add_argument("--category", type=str, choices=["secret", "pii"],
                        help="Only scan for specific category")
    parser.add_argument("--compliance", type=str,
                        help="Only show findings relevant to a compliance framework")
    parser.add_argument("--ignore", type=str, default="",
                        help="Comma-separated rule IDs to ignore")

    # CI mode
    parser.add_argument("--check", action="store_true",
                        help="CI mode: exit 1 if any findings at or above severity")
    parser.add_argument("--check-threshold", type=str, default="high",
                        choices=["info", "low", "medium", "high", "critical"],
                        help="Severity threshold for CI mode exit code (default: high)")

    # Display options
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show context lines around findings")
    parser.add_argument("--context", type=int, default=2,
                        help="Number of context lines (default: 2)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")
    parser.add_argument("--recursive", "-r", action="store_true", default=True,
                        help="Recursively scan directories (default: true)")
    parser.add_argument("--no-recursive", action="store_true",
                        help="Don't recurse into subdirectories")
    parser.add_argument("--all-files", action="store_true",
                        help="Scan all text files, not just log files")

    # Info
    parser.add_argument("--list-rules", action="store_true",
                        help="List all detection rules")
    parser.add_argument("--list-compliance", action="store_true",
                        help="List supported compliance frameworks")

    args = parser.parse_args()

    # Info modes
    if args.list_rules:
        list_rules()
        return 0
    if args.list_compliance:
        list_compliance()
        return 0

    # Check for input
    if not args.targets and sys.stdin.isatty():
        parser.print_help()
        return 0

    # Default to stdin if no targets
    if not args.targets:
        args.targets = ["-"]

    # Parse severity
    severity_map = {
        "info": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    min_severity = severity_map[args.severity]
    check_threshold = severity_map[args.check_threshold]

    # Parse rules to use
    rules = list(ALL_RULES)
    if args.category:
        if args.category == "secret":
            rules = list(SECRET_RULES)
        elif args.category == "pii":
            rules = list(PII_RULES)

    # Parse ignored rules
    ignore_rules = set()
    if args.ignore:
        ignore_rules = {r.strip() for r in args.ignore.split(",")}

    # Color detection
    use_color = not args.no_color and sys.stdout.isatty() and not args.json and not args.csv

    # Recursive flag
    recursive = args.recursive and not args.no_recursive

    # Scan
    all_findings: list[Finding] = []

    for target in args.targets:
        if target == "-":
            findings = scan_stream(
                sys.stdin, file_path="<stdin>",
                rules=rules, min_severity=min_severity,
                context_lines=args.context, ignore_rules=ignore_rules,
            )
            all_findings.extend(findings)
        elif os.path.isdir(target):
            findings = scan_directory(
                target, recursive=recursive,
                rules=rules, min_severity=min_severity,
                context_lines=args.context, ignore_rules=ignore_rules,
            )
            all_findings.extend(findings)
        elif os.path.isfile(target):
            findings = scan_file(
                target, rules=rules, min_severity=min_severity,
                context_lines=args.context, ignore_rules=ignore_rules,
            )
            all_findings.extend(findings)
        else:
            print(f"Error: Not found: {target}", file=sys.stderr)

    # Compliance filter
    if args.compliance:
        fw = args.compliance.upper()
        all_findings = [f for f in all_findings if fw in f.compliance]

    # Output
    if args.json:
        print_json_report(all_findings)
    elif args.csv:
        print_csv_report(all_findings)
    else:
        print_text_report(
            all_findings, use_color=use_color,
            verbose=args.verbose, show_context=True,
        )

    # CI mode
    if args.check:
        threshold_findings = [f for f in all_findings if f.severity >= check_threshold]
        if threshold_findings:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
