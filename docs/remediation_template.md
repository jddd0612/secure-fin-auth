# Q4.3 Defect Summary and Remediation Log

## Template (copy one row per finding)

| Finding ID | Tool source | Severity | Vulnerable pattern / location | Root cause | Remediation (code or recommendation) | Commit / diff | Re-scan verification | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| F-NN | Bandit / Sonar / ZAP / manual review / pytest | High, Medium, Low, Info | File, line, function | Why it happened | What was changed, or what is recommended | Commit hash and `git show` reference | Command run and result after the fix | Fixed, Accepted, or Open |

**Severity scale used in this project.** High: exploitable without authentication and leads to data loss or account takeover. Medium: exploitable with some preconditions, or leaks internal detail. Low: weakens defence in depth or affects privacy. Info: hardening note.

## Findings register (Q4.3 summary)

Source for all five: manual code review of this release, performed after the first Bandit and pytest pass. Bandit reported zero issues. ZAP results are to be added when the DAST run is complete.

| Finding ID | Tool source | Severity | Vulnerable pattern / location | Root cause | Remediation | Commit / diff | Re-scan verification | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| F-01 | Manual review | Medium | `app/main.py` (FastAPI construction): OpenAPI schema and Swagger UI served to anyone | FastAPI default behaviour; the schema disclosed every route and parameter | Schema and docs served only when `ENABLE_API_DOCS=true` (`app/core/config.py` 37, 61; `app/main.py` 19, 34–35). Default is off. | `fix(http): gate API docs behind ENABLE_API_DOCS` (team to record hash) | `TC-10` passes; `GET /openapi.json` returns 404 with defaults | **Fixed** |
| F-02 | Manual review | Medium | Account lockout in `app/api/auth.py` 120–121: anyone who knows a username can lock out that user for 15 minutes | Per-account counter is keyed on username alone | Recommended: add a per-IP key alongside the account key, a progressive delay, and a user notification path. Accepted for this prototype because the control still blocks guessing. | None | None | **Accepted** (README section 11) |
| F-03 | Manual review | Low | `app/api/auth.py` `register()`: 409 response reveals that a username exists | Response differs for taken and free names, which is a user-enumeration signal | Recommended: uniform `202` response with email verification. Not implemented; needs an email service. | None | None | **Accepted** (README section 11) |
| F-04 | Manual review | Low | `app/core/audit.py`: client IP addresses stored in plaintext in `audit_events` and logs | IP addresses are needed for forensics but are personal data | Recommended: store `HMAC-SHA256(key, ip)` with a retention limit (for example 90 days) and a documented lawful basis. | None | None | **Open** |
| F-05 | Manual review | Medium | `app/core/security.py` 129: TOTP encryption key and JWT private key are plain files | Prototype has no KMS | File permissions restricted on POSIX (`scripts/generate_keys.py`). Production should use a KMS or secret manager. | None | None | **Accepted** for prototype (README section 5) |

## Verification commands used for F-01

```bash
python -m pytest -v tests -k api_docs_disabled        # expect 1 passed
python scripts/run_https.py &                          # with ENABLE_API_DOCS unset
curl -sk -o /dev/null -w "%{http_code}\n" https://127.0.0.1:8443/openapi.json   # expect 404
```
