# Q4.1 Security Test Plan

**Method mix:** SAST (Bandit, plus SonarQube where available), DAST (OWASP ZAP API scan against the OpenAPI definition), and automated plus manual abuse-case testing (pytest and curl).

**Traceability.** The risk IDs below (R1 to R10) are illustrative. **Align them to the risk register from your Q1 threat model before submission.** Every test row must reference a Q1 risk ID.

| Risk ID | Risk (short form) | Example Q1 STRIDE category |
| :--- | :--- | :--- |
| R1 | Credential guessing and brute force | Spoofing |
| R2 | SQL injection through login or profile input | Tampering |
| R3 | Cross-customer data access (IDOR / BOLA) | Information disclosure, Elevation |
| R4 | Customer reaches admin functions | Elevation of privilege |
| R5 | Forged or unsigned JWT accepted | Spoofing, Tampering |
| R6 | Replay of a logged-out access token | Repudiation, Spoofing |
| R7 | Stolen refresh token replayed | Spoofing |
| R8 | Credentials or tokens written to logs | Information disclosure |
| R9 | Account enumeration through login responses | Information disclosure |
| R10 | API schema or stack details exposed | Information disclosure |

## Test register

| Test ID | Method | Case | Risk | Expected result | Evidence location |
| :--- | :--- | :--- | :--- | :--- | :--- |
| TP-01 | SAST | Bandit over `app/` and `scripts/` | R2, R8 | Zero issues | `reports/bandit.txt`, `reports/bandit.json` |
| TP-02 | SAST | SonarQube analysis (`sonar-project.properties`) | All | Quality gate passes; hotspots reviewed | SonarQube export (team to produce) |
| TP-03 | DAST | ZAP API scan against `/openapi.json` (with `ENABLE_API_DOCS=true`) | R5, R10 | Every High alert fixed or justified | `reports/zap-api-report.html` (team to produce) |
| TC-01 | Automated (negative) | `test_injection_and_mass_assignment_rejected`: SQLi payload and role injection | R2, R4 | 422, no echo, no database contact | `reports/pytest.log` |
| TC-02 | Automated (negative) | `test_brute_force_triggers_429_and_lockout` | R1 | Five 401s, then 429 with `Retry-After`; correct password refused | `reports/pytest.log` |
| TC-03 | Automated (negative) | `test_mfa_brute_force_is_throttled` | R1 | Five 401s, then 429 | `reports/pytest.log` |
| TC-04 | Automated (negative) | `test_idor_and_privilege_escalation_denied` | R3, R4 | 403 for another user's profile and for the admin route | `reports/pytest.log` |
| TC-05 | Automated | `test_forged_tokens_rejected` (alg none and HS256 key confusion) | R5 | 401 for both | `reports/pytest.log` |
| TC-06 | Automated | `test_logout_blocklists_access_token` | R6 | 401 on replay after logout | `reports/pytest.log` |
| TC-07 | Automated | `test_full_session_and_refresh_reuse_detection` | R7 | Reuse returns 401 and kills the family | `reports/pytest.log` |
| TC-08 | Automated | `test_mfa_pre_auth_token_is_single_use` | R5, R6 | 401 on replayed pre-auth token | `reports/pytest.log` |
| TC-09 | Automated | `test_generic_login_error_and_security_headers` | R9 | Identical 401 bodies; headers present | `reports/pytest.log` |
| TC-10 | Automated | `test_api_docs_disabled_by_default` | R10 | 404 for `/openapi.json` and `/docs` | `reports/pytest.log` |
| MC-01 | Manual | Timing comparison: unknown user vs wrong password (20 samples each, same host) | R9 | Similar medians (Argon2 runs on both paths) | Team's timing sheet |
| MC-02 | Manual | Passwords of 11, 12 and 129 characters on `/api/auth/register` | R1 | 422, 201 (if unique), 422 | Team's curl transcript |
| MC-03 | Manual | Reuse the same TOTP code twice within one 30-second window | R1, R6 | Second use rejected (`auth.mfa_failed` audit event) | `GET /api/admin/audit-logs` output |
| MC-04 | Manual | Inspect `Set-Cookie` headers after login | R6, R7 | `HttpOnly; Secure; SameSite=Strict` on both cookies | Team's header capture |
| MC-05 | Manual | Read `reports/server.log` and the audit log after a failed login with a known password | R8 | Password and tokens absent | Team's grep output |

**Pass criteria.** Automated tests: all pass. Bandit: zero issues. ZAP: every High or Medium alert is either fixed or listed in the remediation log with a justification. Manual cases: each has an observed result recorded.

**Q4.2 coverage.** The register holds ten automated cases (TC-01 to TC-10), of which at least four are negative (TC-01 to TC-04), and five manual cases. The requirement is at least five distinct cases with at least two negative.
