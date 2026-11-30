#!/usr/bin/env python3
"""SOC Log Analyzer for SSH Auth Logs and Web Access Logs."""

import argparse
from collections import defaultdict
from pathlib import Path
import re
from typing import Any

SSH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)")
SSH_OK_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\d+\.\d+\.\d+\.\d+)")
WEB_LINE_RE = re.compile(r'^(\d+\.\d+\.\d+\.\d+)\s+.*?"(GET|POST|PUT|DELETE)\s+(\S+)\s+HTTP')


def analyze_auth_log(path: Path, brute_threshold: int = 5) -> list[dict[str, Any]]:
    fails_by_ip: dict[str, int] = defaultdict(int)
    incidents: list[dict[str, Any]] = []

    for line in path.read_text(encoding="utf-8").splitlines():
        m_fail = SSH_FAIL_RE.search(line)
        if m_fail:
            ip = m_fail.group(2)
            fails_by_ip[ip] += 1
            continue

        m_ok = SSH_OK_RE.search(line)
        if m_ok:
            user, ip = m_ok.group(1), m_ok.group(2)
            if fails_by_ip[ip] >= brute_threshold:
                incidents.append({
                    "severity": "CRITICAL",
                    "category": "SSH_COMPROMISE_AFTER_BRUTE_FORCE",
                    "src_ip": ip,
                    "detail": f"User '{user}' logged in after {fails_by_ip[ip]} failed attempts from {ip}",
                    "nist_action": "Contain: revoke session, reset credentials for user, block source IP.",
                })

    for ip, count in fails_by_ip.items():
        if count >= brute_threshold:
            incidents.append({
                "severity": "HIGH",
                "category": "SSH_BRUTE_FORCE",
                "src_ip": ip,
                "detail": f"{count} failed SSH login attempts observed from {ip}",
                "nist_action": "Detect/Respond: apply fail2ban or firewall block on source IP.",
            })
    return incidents


def analyze_web_log(path: Path) -> list[dict[str, Any]]:
    incidents: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = WEB_LINE_RE.search(line)
        if not m:
            continue
        ip, method, uri = m.group(1), m.group(2), m.group(3)
        low_uri = uri.lower()
        if "union%20select" in low_uri or "union+select" in low_uri or "' or 1=1" in low_uri:
            incidents.append({
                "severity": "HIGH",
                "category": "WEB_SQL_INJECTION_PROBE",
                "src_ip": ip,
                "detail": f"{method} {uri}",
                "nist_action": "Verify WAF blocking and audit parameterized queries on target endpoint.",
            })
        if "../" in low_uri or "%2e%2e%2f" in low_uri:
            incidents.append({
                "severity": "HIGH",
                "category": "WEB_PATH_TRAVERSAL_PROBE",
                "src_ip": ip,
                "detail": f"{method} {uri}",
                "nist_action": "Confirm server rejected traversal request and enforce strict path normalization.",
            })
    return incidents


def render_ticket(incidents: list[dict[str, Any]]) -> str:
    lines = [
        "# SOC Incident Triage Report (NIST SP 800-61 Aligned)",
        "",
        f"- **Total Correlated Alerts:** {len(incidents)}",
        "",
        "| Severity | Category | Source IP | Observation | Recommended Response |",
        "|---|---|---|---|---|",
    ]
    for inc in incidents:
        lines.append(
            f"| **{inc['severity']}** | `{inc['category']}` | `{inc['src_ip']}` | {inc['detail']} | {inc['nist_action']} |"
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Correlate SSH auth logs and web logs into a SOC ticket.")
    parser.add_argument("--auth-log", required=True, type=Path)
    parser.add_argument("--web-log", required=True, type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()

    incidents = analyze_auth_log(args.auth_log) + analyze_web_log(args.web_log)
    ticket = render_ticket(incidents)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(ticket, encoding="utf-8")
        print(f"Wrote SOC ticket to {args.out} ({len(incidents)} alerts).")
    else:
        print(ticket)


if __name__ == "__main__":
    main()
