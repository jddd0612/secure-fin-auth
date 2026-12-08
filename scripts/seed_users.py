"""Create one admin and one customer for local testing.

Passwords are typed at the prompt (or read from stdin when piped). They are never stored in code or in .env.
The admin role is set here, directly in the database. No HTTP endpoint can grant a role.
"""
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core import security as sec  # noqa: E402
from app.db import database as db  # noqa: E402

ACCOUNTS = [("admin_seed", "admin"), ("customer_seed", "customer")]


def main() -> int:
    db.init_db()
    for username, role in ACCOUNTS:
        if db.get_user_by_username(username):
            print(f"{username}: already exists, skipped")
            continue
        password = getpass.getpass(f"Password for {username}: ")
        problem = sec.check_password_policy(password, username)
        if problem:
            print(f"{username}: {problem}", file=sys.stderr)
            return 1
        user_id = db.create_user(username, sec.hash_password(password))
        if role == "admin":
            db.set_role(user_id, "admin")
        print(f"{username}: created as {role} (id={user_id}). MFA is enrolled on first login.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
