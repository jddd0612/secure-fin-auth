"""Run the API over local HTTPS. Reads TLS paths from .env and refuses to start if they are missing."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import uvicorn  # noqa: E402
from dotenv import load_dotenv  # noqa: E402

load_dotenv(ROOT / ".env")


def main() -> int:
    cert = Path(os.getenv("TLS_CERT_FILE", "./certs/localhost.pem"))
    key = Path(os.getenv("TLS_KEY_FILE", "./certs/localhost-key.pem"))
    for path in (cert, key):
        if not path.exists():
            print(f"Missing TLS file: {path}. See README, section 'Local HTTPS'.", file=sys.stderr)
            return 1
    uvicorn.run(
        "app.main:app",
        host=os.getenv("BIND_HOST", "127.0.0.1"),
        port=int(os.getenv("BIND_PORT", "8443")),
        ssl_keyfile=str(key),
        ssl_certfile=str(cert),
        server_header=False,  # do not advertise the server stack
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
