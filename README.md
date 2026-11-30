# SOC Security Log Triage & Static Forensics Toolkit

A defensive Security Operations Center (SOC) toolkit aligned to **NIST SP 800-61** that combines:
1. **Log Triage (`src/soc_triage.py`)**: Correlates Linux SSH `auth.log` brute-force bursts, detects successful logins immediately after brute-force attempts (suspected credential compromise), and flags SQLi / path-traversal probes in web access logs.
2. **Safe Static File Forensics (`src/static_artifact_triage.py`)**: Computes SHA-256/MD5 hashes, calculates Shannon entropy to flag obfuscated or packed artifacts, extracts suspicious ASCII strings, and matches hashes against a local IOC list—without ever executing the inspected file.

## Quick Start

```bash
python3 src/soc_triage.py --auth-log data/sample_auth.log --web-log data/sample_web_access.log --out reports/soc_incident_ticket.md
python3 src/static_artifact_triage.py --file data/sample_suspicious_script.txt --iocs data/sample_iocs.json
```

Run unit tests:

```bash
python3 -m unittest discover -s tests -v
```

## Author

**Spandan Thorat** · MIT ADT University (2023–2027) · [spandanthorat10@gmail.com](mailto:spandanthorat10@gmail.com)
