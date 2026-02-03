# logscan

**Log File PII & Secret Scanner for Compliance**

Scan log files for accidentally leaked secrets, PII, and sensitive data. Zero dependencies — Python 3.9+ stdlib only.

```
$ logscan app.log

══════════════════════════════════════════
  logscan v1.0.0 — Sensitive Data Report
══════════════════════════════════════════

  Total findings: 18
  Secrets: 10  |  PII: 8
  Critical: 9  High: 4  Medium: 4  Low: 1
  Compliance impact: CCPA, GDPR, HIPAA, ISO27001, PCI-DSS, SOC2

  [CRITICAL] AWS Access Key LS001 [SOC2, ISO27001]
    Line 9: AKIA************MPLE

  [CRITICAL] Credit Card Number (spaces) LP003 [PCI-DSS, GDPR]
    Line 6: ****-****-****-6789

  [HIGH] US Social Security Number LP002 [GDPR, HIPAA, PCI-DSS]
    Line 11: ***-**-6789

  [MEDIUM] Email Address LP001 [GDPR, CCPA, HIPAA]
    Line 3: j*******@example.com
  ...
```

## Why

Log files are a compliance blind spot. Developers accidentally log:
- API keys and tokens in debug output
- Credit card numbers in payment request logs
- Social Security Numbers in verification flows
- Email addresses and phone numbers in user action logs
- Database connection strings with credentials

GDPR requires no PII in logs. PCI-DSS prohibits credit card numbers. HIPAA restricts medical record data. Yet existing tools either scan source code (detect-secrets), require heavy ML dependencies (Presidio/spaCy), or are commercial SaaS.

**logscan** fills this gap: a fast, zero-dependency CLI scanner that audits log files for compliance violations.

## Installation

```bash
# Just download and run — no installation needed
curl -O https://raw.githubusercontent.com/kriskimmerle/logscan/main/logscan.py
python3 logscan.py --help
```

Or clone the repo:

```bash
git clone https://github.com/kriskimmerle/logscan.git
cd logscan
python3 logscan.py --help
```

## Usage

### Basic Scanning

```bash
# Scan a log file
logscan app.log

# Scan multiple files
logscan app.log error.log access.log

# Scan a directory (recursively finds .log, .txt, .out, .err, etc.)
logscan /var/log/myapp/

# Scan from stdin (pipe from Docker, kubectl, journalctl)
kubectl logs my-pod | logscan -
docker logs mycontainer 2>&1 | logscan -
journalctl -u myapp --since today | logscan -
```

### CI/CD Integration

```bash
# Exit 1 if any HIGH+ findings (great for CI gates)
logscan --check app.log

# Custom threshold
logscan --check --check-threshold critical app.log

# JSON output for automation
logscan --json app.log

# CSV output for spreadsheets/reporting
logscan --csv app.log
```

### Compliance Filtering

```bash
# Only show PCI-DSS relevant findings
logscan --compliance PCI-DSS app.log

# Only show HIPAA relevant findings
logscan --compliance HIPAA app.log

# Only show GDPR relevant findings
logscan --compliance GDPR app.log
```

### Category & Severity Filtering

```bash
# Only scan for secrets (API keys, tokens, passwords)
logscan --category secret app.log

# Only scan for PII (emails, SSNs, credit cards, phones)
logscan --category pii app.log

# Only show CRITICAL findings
logscan --severity critical app.log

# Ignore specific rules
logscan --ignore LP007,LP001 app.log
```

### Display Options

```bash
# Verbose mode (show context lines around findings)
logscan -v app.log

# Disable colored output
logscan --no-color app.log

# Scan all text files, not just log files
logscan --all-files /path/to/dir/
```

## Rules

logscan includes 36 detection rules across two categories:

### Secrets (24 rules)

| ID | Description | Severity |
|------|-------------------------------|----------|
| LS001 | AWS Access Key | CRITICAL |
| LS002 | AWS Secret Key | CRITICAL |
| LS003 | GitHub Personal Access Token | CRITICAL |
| LS004 | GitHub OAuth Token | CRITICAL |
| LS005 | GitHub Fine-grained PAT | CRITICAL |
| LS006 | OpenAI API Key | CRITICAL |
| LS007 | OpenAI Project Key | CRITICAL |
| LS008 | Anthropic API Key | CRITICAL |
| LS009 | Slack Token | CRITICAL |
| LS010 | Slack Webhook URL | CRITICAL |
| LS011 | Stripe API Key | CRITICAL |
| LS012 | SendGrid API Key | CRITICAL |
| LS013 | Twilio API Key | CRITICAL |
| LS014 | Mailgun API Key | CRITICAL |
| LS015 | Generic Bearer Token | HIGH |
| LS016 | Generic API Key in Assignment | HIGH |
| LS017 | Password in Log | CRITICAL |
| LS018 | Private Key Block | CRITICAL |
| LS019 | JWT Token | HIGH |
| LS020 | Database Connection URL | CRITICAL |
| LS021 | Google API Key | CRITICAL |
| LS022 | Heroku API Key | CRITICAL |
| LS023 | Azure Storage Key | CRITICAL |
| LS024 | Generic Secret in Log | HIGH |

### PII (12 rules)

| ID | Description | Severity |
|------|-------------------------------|----------|
| LP001 | Email Address | MEDIUM |
| LP002 | US Social Security Number | HIGH |
| LP003 | Credit Card Number (spaces) | CRITICAL |
| LP004 | Credit Card Number (continuous) | CRITICAL |
| LP005 | US Phone Number | MEDIUM |
| LP006 | International Phone Number | MEDIUM |
| LP007 | IPv4 Address | LOW |
| LP008 | Date of Birth Pattern | MEDIUM |
| LP009 | Medical Record Number | HIGH |
| LP010 | Passport Number | HIGH |
| LP011 | Driver License Number | HIGH |
| LP012 | IBAN | HIGH |

## Compliance Mapping

Every finding is tagged with relevant compliance frameworks:

| Framework | Description | Rules |
|-----------|-------------|-------|
| **GDPR** | EU General Data Protection Regulation | Emails, phones, SSNs, IPs, DOB, passwords, credit cards |
| **PCI-DSS** | Payment Card Industry Data Security Standard | Credit cards, SSNs, Stripe keys |
| **HIPAA** | Health Insurance Portability and Accountability Act | Emails, SSNs, phones, DOB, medical records |
| **SOC2** | Service Organization Control 2 | All secrets, API keys, tokens |
| **ISO27001** | ISO Information Security Management | All secrets, API keys, tokens |
| **CCPA** | California Consumer Privacy Act | Emails, phones, DOB, passports, driver licenses |

## Smart Features

- **Luhn validation** for credit card numbers — won't flag random 16-digit numbers
- **SSN validation** — filters out invalid ranges (000, 666, 900+)
- **IP filtering** — ignores localhost, private IPs, and version-like strings (1.2.3.4)
- **Phone validation** — requires separator characters, filters sequential digits
- **IBAN validation** — mod-97 check digit verification
- **Auto-masking** — findings are masked in output so the report itself doesn't leak data
- **Line dedup** — same pattern on same line is counted once
- **Binary detection** — skips binary files automatically
- **False positive filtering** — ignores hashes, timestamps, and common non-secret patterns

## GitHub Actions

```yaml
- name: Scan logs for sensitive data
  run: |
    python3 logscan.py --check --json test-output.log > logscan-report.json
    
- name: Upload scan report
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: logscan-report
    path: logscan-report.json
```

## JSON Output Schema

```json
{
  "version": "1.0.0",
  "total": 18,
  "summary": {
    "secrets": 10,
    "pii": 8,
    "by_severity": {
      "critical": 9,
      "high": 4,
      "medium": 4,
      "low": 1,
      "info": 0
    },
    "compliance": ["CCPA", "GDPR", "HIPAA", "ISO27001", "PCI-DSS", "SOC2"]
  },
  "findings": [
    {
      "rule_id": "LS001",
      "category": "secret",
      "description": "AWS Access Key",
      "severity": "CRITICAL",
      "line_num": 9,
      "masked_text": "AKIA************MPLE",
      "compliance": ["SOC2", "ISO27001"],
      "file_path": "app.log"
    }
  ]
}
```

Note: `matched_text` is stripped from JSON output to prevent the report itself from leaking secrets.

## Requirements

- Python 3.9+
- No external dependencies (stdlib only)

## License

MIT
