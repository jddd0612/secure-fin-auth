"""Generate the RS256 signing keypair and the TOTP encryption key into ./certs (git-ignored).

Usage:  python scripts/generate_keys.py [--force]

--force rotates the JWT keypair only (invalidates all existing sessions).
The TOTP key is created once and never overwritten, because rotating it would make
every enrolled MFA secret undecryptable. Local TLS certificates come from mkcert (see README).
"""
import os
import stat
import sys
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

CERT_DIR = Path(__file__).resolve().parent.parent / "certs"


def _write_private(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)  # owner read/write only


def main() -> int:
    force = "--force" in sys.argv
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    priv_path = CERT_DIR / "jwt_private.pem"
    pub_path = CERT_DIR / "jwt_public.pem"
    totp_key_path = CERT_DIR / "totp_enc.key"

    if priv_path.exists() and not force:
        print("JWT keys already exist. Re-run with --force to rotate (invalidates all sessions).", file=sys.stderr)
        return 1

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _write_private(
        priv_path,
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    pub_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    if not totp_key_path.exists():
        _write_private(totp_key_path, Fernet.generate_key())

    print(f"Wrote {priv_path}, {pub_path} and {totp_key_path} (keep these out of version control)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
