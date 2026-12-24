#!/usr/bin/env python3
"""Create the first administrator account for NetShield AI.

The settings AUTH_DEFAULT_ADMIN_USERNAME / AUTH_DEFAULT_ADMIN_PASSWORD exist in
backend/app/config.py, but nothing in the code base creates that user, so a
fresh database has no account to log in with. Run this once after setup_db.py:

    python scripts/create_admin.py
    python scripts/create_admin.py --username admin --password "ChangeMe123!"
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from backend.app.config import get_settings  # noqa: E402
from backend.app.core.permissions import Role  # noqa: E402
from backend.app.database.repositories.user_repository import UserRepository  # noqa: E402
from backend.app.database.session import SessionLocal, init_db  # noqa: E402
from backend.app.domain.users.models import User  # noqa: E402
from backend.app.services.auth_service import pwd_context  # noqa: E402


def main() -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Create a NetShield AI administrator")
    parser.add_argument("--username", default=settings.AUTH_DEFAULT_ADMIN_USERNAME)
    parser.add_argument("--password", default=settings.AUTH_DEFAULT_ADMIN_PASSWORD)
    parser.add_argument("--email", default="admin@netshield.local")
    args = parser.parse_args()

    init_db()
    session = SessionLocal()
    try:
        repo = UserRepository(session)
        if repo.get_by_username(args.username):
            print(f"User '{args.username}' already exists; nothing to do.")
            return 0
        user = User(
            username=args.username,
            email=args.email,
            password_hash=pwd_context.hash(args.password),
            role=Role.ADMINISTRATOR,
        )
        repo.save(user)
        session.commit()
        print(f"Created administrator '{args.username}'.")
        return 0
    finally:
        session.close()


if __name__ == "__main__":
    sys.exit(main())
