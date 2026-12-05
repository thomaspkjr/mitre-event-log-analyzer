# Automated Windows Event Log Analyzer with MITRE ATT&CK Mapping

## Overview

The Automated Windows attack analyzer parses Windows event log data and maps detected events to the MITRE ATT&CK framework to help identify potentially malicious activity and create a report as both a text file and a HTML link that can be viewed in the browser. 

---

## Features 

- Parses Windows event log csv exports
- Parses Windows EVTX log files
- Maps Windows event IDs to MITRE ATT&CK tactics
- Detects supsicious activity
- Generates security reports as a text file
- Generates color-coded HTML security reports

---

## Supported Event IDs

| Event ID | Description | MITRE Technique |
|-----------|------------|------------|
| 4624 | Successful Logon | T1078 |
| 4625 | Failed Logon | T1110 |
| 4688 | Process Creation | T1059 |
| 4689 | Process Termination | T1059 |
| 4720 | User Account Created | T1136 |
| 4722 | User Account Enabled | T1078 |
| 4723 | Password Change Attempt | T1078 |
| 4724 | Password Reset | T1078 |
| 4725 | User Account Disabled | T1078 |
| 4726 | User Account Deleted | T1078 |
| 4728 | Added to Privileged Group | T1098 |
| 4729 | Removed from Privileged Group | T1098 |
| 4732 | Added to Local Group | T1098 |
| 4733 | Removed from Local Group | T1098 |
| 4740 | Account Lockout | T1078 |
| 7045 | Service Installation | T1050 |

---

## Installation

Clone the repository:

```bash
git clone https://github.com/thomaspkjr/mitre-event-log-analyzer.git
```

Install the required dependency:

```bash
pip install -r requirements.txt
```

---

## Usage

Run against CSV input:

```bash
python main.py
```

Run against EVTX input:

Modify the file path in `main.py`:

```python
file_path = "../sample.logs/test_security.evtx"
```

Then run:

```bash
python main.py
```

---

## Sample Output

Generated reports are stored in:

```text
reports/
```

Including:

- security_report.txt
- security_report.html

The HTML report provides color-coded security findings based on detected activity.

---

## Future Improvements

- Command-line argument support
- Additional MITRE ATT&CK mappings
- Expanded detection rules
- Export to JSON
- Improved severity scoring

---

## Author

T. P. Kellaher 