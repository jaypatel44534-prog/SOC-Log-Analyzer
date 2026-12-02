# Example SOC triage findings

**Dataset:** `data/sample_auth.log` (synthetic)

| Finding | Severity | Evidence | Suggested triage |
|---|---|---|---|
| Repeated SSH authentication failures | High | Five failures from `203.0.113.44`, lines 1–5 | Check source legitimacy, targeted accounts, MFA, lockout policy, and any later success |
| Sensitive-path web probe | Medium | Request for `/.env` from `198.51.100.23`, line 7; response 404 | Confirm the file is absent and inaccessible; review neighboring requests and server configuration |

**Interpretation:** The log lines support suspicious activity patterns, not proof of compromise.
The IP ranges are documentation ranges reserved for examples and do not identify real attackers.
