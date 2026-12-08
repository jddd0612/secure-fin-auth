# SecureFin Auth Module

Q3 prototype for ITS68504 Assessment 2 (SecureFin Sdn. Bhd. customer portal). The component is the **User Authentication & Authorisation Module**: Argon2id passwords, TOTP MFA, RS256 access tokens in hardened cookies, refresh-token rotation with reuse detection, logout revocation, RBAC with object-level ownership checks, rate limiting, redacted audit logging, and local HTTPS.

## 1. Architecture

```
Browser ──HTTPS (TLS 1.2+)──► FastAPI app ──► SQLite (parameterised SQL only)
                                 │
                                 └──► local key files (RSA-2048 signing key, Fernet TOTP key)
```

| Layer | Path | Responsibility |
| :--- | :--- | :--- |
| API | `app/api/` | Endpoints, identity and RBAC dependencies |
| Core | `app/core/` | Crypto, config, rate limiting, audit and redaction |
| Data | `app/db/` | Schema and bound-parameter queries |
| Models | `app/models/` | Strict request and response schemas |

## 2. Security controls

| Control | Where | ASVS v4.0.3 (see `docs/ASVS_traceability.md`) |
| :--- | :--- | :--- |
| Argon2id password hashing, per-hash salt | `app/core/security.py` | V2.4.1, V2.4.2 |
| Password length policy (12 to 128) | `app/models/schemas.py`, `app/core/security.py` | V2.1.1, V2.1.2 |
| TOTP MFA with encrypted secrets and replay protection | `app/api/auth.py`, `app/core/security.py` | V2.8.1 |
| Brute-force throttling (per IP and per account), HTTP 429 | `app/core/rate_limit.py`, `app/api/auth.py` | V2.2.1 |
| RS256 JWTs, algorithm pinned, claims required | `app/core/security.py` | V3.5.3 |
| Cookies: HttpOnly, Secure, SameSite=Strict | `app/api/auth.py` | V3.4.1, V3.4.2, V3.4.3 |
| Refresh rotation with family revocation on reuse | `app/api/auth.py`, `app/db/database.py` | V3.3.1 |
| Logout revokes access token (JTI blocklist) | `app/api/auth.py`, `app/api/deps.py` | V3.3.1 |
| RBAC and ownership check (anti-IDOR) | `app/api/deps.py`, `app/api/users.py` | V4.1.3, V4.2.1 |
| Parameterised SQL, strict input schemas, no input echo | `app/db/database.py`, `app/models/schemas.py` | V5.3.4 |
| Redacted structured audit log | `app/core/logging_utils.py`, `app/core/audit.py` | V7.1.1, V7.2.1 |
| Generic error responses, no stack traces | `app/main.py` | V7.4.1 |
| Security headers (HSTS, CSP, nosniff, frame deny) | `app/main.py` | V14.4.3, V14.4.4, V14.4.5 |
| Local TLS, no server banner | `scripts/run_https.py` | V9.1.1 |

## 3. Prerequisites

- Python 3.11 or newer (tested on 3.12)
- Git
- mkcert (local TLS certificates)
- An authenticator app for TOTP (Google Authenticator, Microsoft Authenticator, Authy)

## 4. Setup

**Bash (Linux and macOS)**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python scripts/generate_keys.py
```

**PowerShell (Windows)**
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts\generate_keys.py
```

Copy `.env.example` to `.env` and adjust values if needed. Defaults are safe for local use.

## 5. Keys and secret management

`generate_keys.py` writes three files into `certs/`:

- `jwt_private.pem` and `jwt_public.pem`: the RS256 keypair. Only the private key signs tokens.
- `totp_enc.key`: a Fernet key that encrypts TOTP secrets in the database.

Rules for the team:

1. Never commit `.env`, `certs/`, `*.pem`, `*.key` or `*.db`. The `.gitignore` covers these. Run `git status --ignored` before each commit.
2. Rotate the JWT keypair with `python scripts/generate_keys.py --force`. This signs out every user.
3. Do not replace `totp_enc.key` after users have enrolled MFA. Their secrets will become unreadable.
4. On POSIX systems the private key is created with owner-only permissions (0600). On Windows, keep the `certs/` folder inside your user profile and do not share it.
5. Production deployments must move keys to a secret manager or KMS. File-based keys are a documented limitation (see section 11).

## 6. Local HTTPS (mkcert)

mkcert creates a local certificate authority that your browser and curl trust, so no security warnings appear.

1. Install mkcert.
   - Windows: `winget install FiloSottile.mkcert`
   - macOS: `brew install mkcert`
   - Linux: install from the mkcert releases page or your package manager.
2. Install the local CA into the system trust store (development machine only):
   ```bash
   mkcert -install
   ```
3. Generate the server certificate into `certs/`:
   ```bash
   mkcert -cert-file certs/localhost.pem -key-file certs/localhost-key.pem localhost 127.0.0.1
   ```
4. Run the server over HTTPS (section 7). Open `https://127.0.0.1:8443/healthz` and confirm the padlock shows no warning.

The server binds to `127.0.0.1` by default. Do not change `BIND_HOST` to `0.0.0.0` unless you understand the exposure.

## 7. Initialise, seed and run

Run every command from the project root with the virtualenv active.

```bash
python scripts/seed_users.py          # prompts for an admin and a customer password
python scripts/run_https.py           # serves https://127.0.0.1:8443
```

`seed_users.py` creates the database schema, `admin_seed` (role `admin`) and `customer_seed` (role `customer`). Passwords are typed at the prompt and are never written to disk. Admin rights are granted directly in the database, because no HTTP endpoint can change a role.

To browse the API schema for development, set `ENABLE_API_DOCS=true` in `.env` and open `https://127.0.0.1:8443/docs`. Keep it `false` otherwise.

## 8. First login and MFA enrolment

Accounts must enrol TOTP on first login. Use `curl.exe` on Windows.

```bash
BASE=https://127.0.0.1:8443
CA="$(mkcert -CAROOT)/rootCA.pem"

# 1. Password step. Returns status "mfa_setup_required" and a 5-minute pre-auth token.
curl -s --cacert "$CA" -X POST $BASE/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"customer_seed","password":"<your password>"}'

# 2. Enrolment. Returns an otpauth URI. Add it to your authenticator app.
curl -s --cacert "$CA" -X POST $BASE/api/auth/mfa/setup \
  -H 'Content-Type: application/json' -d '{"mfa_token":"<token from step 1>"}'

# 3. Verify the 6-digit code. Session cookies are saved to jar.txt.
curl -s --cacert "$CA" -c jar.txt -X POST $BASE/api/auth/mfa/verify \
  -H 'Content-Type: application/json' -d '{"mfa_token":"<token from step 1>","code":"123456"}'

# 4. Authenticated request using the cookie jar.
curl -s --cacert "$CA" -b jar.txt $BASE/api/users/<your user id>/profile
```

Each step is a single use. The pre-auth token is consumed by step 3 and cannot be reused.

## 9. Testing and security validation

```bash
python -m pytest -v tests                     # 10 security regression tests
bash scripts/security_scan.sh                 # Bandit SAST plus the test suite, writes reports/
```
```powershell
.\scripts\security_scan.ps1
```

Bandit must report zero issues across `app/` and `scripts/`. The script fails if it finds any.

**DAST (OWASP ZAP).** Run the server with `ENABLE_API_DOCS=true`, then scan the OpenAPI definition:
```bash
docker run --rm -t -v "$(pwd)/reports:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap-api-scan.py -t https://host.docker.internal:8443/openapi.json -f openapi \
  -r zap-api-report.html -I
```
The container must trust the mkcert root and must reach the server. On a laptop, the simpler route is to run ZAP Desktop against `https://127.0.0.1:8443` with the mkcert root installed. Document whichever route you use in the Q4 evidence.

## 10. Packaging the submission

From the repository root, after the final commit:

```bash
git log --stat --decorate --graph > git_log.txt        # Bash
git log --stat --decorate --graph > git_log.txt        # PowerShell: same command
python scripts/package_submission.py code G03          # source archive
python scripts/package_submission.py evidence G03      # test evidence pack
```

The packager uses only the standard library and checks each archive for forbidden files and for JWT-shaped strings before it writes the file. It refuses to finish if it finds either.

## 11. Known limitations

- **Rate limiting is in-process.** Counters reset on restart and do not apply across workers. Use Redis in production.
- **Account lockout can be abused.** Anyone who knows a username can lock out that account for 15 minutes.
- **Registration reveals existing usernames** (409 response). Acceptable for this prototype. Production should use a uniform response with email verification.
- **MFA enrolment happens at first login.** Whoever knows a fresh account's password can enrol their own authenticator first. Production should bind enrolment to email verification.
- **CSRF protection relies on `SameSite=Strict`.** There is no separate anti-CSRF token. Acceptable for a same-site API, but not a substitute for tokens in a multi-origin deployment.
- **Keys are stored as files.** Production should use a KMS or secret manager.
- **IP addresses are written to the audit log.** They are personal data. Retention and pseudonymisation are recommended (see `docs/remediation_template.md`).
- **Reuse detection revokes one session family** (one login chain), not every session the user has.

## 12. Configuration reference

All settings are documented in `.env.example`. The code fails at startup if the key files are missing or malformed.
