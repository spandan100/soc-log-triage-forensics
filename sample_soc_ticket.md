# SOC Incident Triage Report (NIST SP 800-61 Aligned)

- **Total Correlated Alerts:** 4

| Severity | Category | Source IP | Observation | Recommended Response |
|---|---|---|---|---|
| **CRITICAL** | `SSH_COMPROMISE_AFTER_BRUTE_FORCE` | `203.0.113.45` | User 'deploy' logged in after 5 failed attempts from 203.0.113.45 | Contain: revoke session, reset credentials for user, block source IP. |
| **HIGH** | `SSH_BRUTE_FORCE` | `203.0.113.45` | 5 failed SSH login attempts observed from 203.0.113.45 | Detect/Respond: apply fail2ban or firewall block on source IP. |
| **HIGH** | `WEB_SQL_INJECTION_PROBE` | `198.51.100.88` | GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users | Verify WAF blocking and audit parameterized queries on target endpoint. |
| **HIGH** | `WEB_PATH_TRAVERSAL_PROBE` | `198.51.100.88` | GET /download?file=../../../../etc/passwd | Confirm server rejected traversal request and enforce strict path normalization. |
