from __future__ import annotations

import math
import os
import sys
import time

import bcrypt
from neo4j import GraphDatabase

MAX_ATTEMPTS = 5
LOCK_SECONDS = 15 * 60   # 15-minute lockout after 5 failed attempts (NFR05)

# In-memory lockout only for non-existent admin_ids (avoids creating fake nodes in Neo4j)
_UNKNOWN_LOCKOUTS: dict[str, dict[str, float | int]] = {}


def _config() -> tuple[str, str, str, str]:
    uri = os.getenv("NEO4J_URI", "").strip()
    user = (os.getenv("NEO4J_USER") or os.getenv("NEO4J_USERNAME") or "neo4j").strip()
    password = os.getenv("NEO4J_PASSWORD", "").strip()
    database = os.getenv("NEO4J_DATABASE", "").strip() or "neo4j"
    if not uri or not password:
        raise ValueError("NEO4J_URI and NEO4J_PASSWORD must be set in .env")
    return uri, user, password, database


def _driver():
    uri, user, password, _ = _config()
    return GraphDatabase.driver(uri, auth=(user, password))


def _db() -> str:
    return _config()[3]


def verify_login(admin_id: str, password: str) -> bool:
    """verifyLogin(admin_id, password) from Figure 4.2."""
    with _driver() as driver:
        records, _, _ = driver.execute_query(
            "MATCH (a:Administrator {admin_id: $id}) "
            "RETURN coalesce(a.hashed_password, a.password_hash) AS hash",
            id=admin_id,
            database_=_db(),
        )
    if not records or not records[0]["hash"]:
        return False
    return bcrypt.checkpw(password.encode("utf-8"), records[0]["hash"].encode("utf-8"))


def authenticate(admin_id: str, password: str) -> dict:
    """Authenticate an administrator against Neo4j with 5-attempt / 15-minute lockout (NFR05)."""
    now = time.time()
    db = _db()

    with _driver() as driver:
        records, _, _ = driver.execute_query(
            "MATCH (a:Administrator {admin_id: $id}) "
            "RETURN coalesce(a.hashed_password, a.password_hash) AS hash, "
            "coalesce(a.failed_attempts, 0) AS failed, "
            "coalesce(a.lock_until, 0.0) AS lock_until",
            id=admin_id,
            database_=db,
        )

        # If admin_id does not exist in Neo4j, track lockout in memory
        if not records or not records[0]["hash"]:
            rec = _UNKNOWN_LOCKOUTS.setdefault(admin_id, {"failed": 0, "lock_until": 0.0})
            if float(rec["lock_until"]) > now:
                mins = math.ceil((float(rec["lock_until"]) - now) / 60)
                return {
                    "ok": False,
                    "locked": True,
                    "message": f"Account locked after {MAX_ATTEMPTS} failed attempts. Try again in {mins} minute(s).",
                }
            rec["failed"] = int(rec["failed"]) + 1
            if rec["failed"] >= MAX_ATTEMPTS:
                rec["lock_until"] = now + LOCK_SECONDS
                rec["failed"] = 0
                return {
                    "ok": False,
                    "locked": True,
                    "message": f"Account locked for 15 minutes after {MAX_ATTEMPTS} failed login attempts.",
                }
            left = MAX_ATTEMPTS - int(rec["failed"])
            return {
                "ok": False,
                "locked": False,
                "message": f"Invalid Administrator ID or password. ({left} attempt(s) remaining)",
            }

        row = records[0]
        if float(row["lock_until"]) > now:
            mins = math.ceil((float(row["lock_until"]) - now) / 60)
            return {
                "ok": False,
                "locked": True,
                "message": f"Account locked after {MAX_ATTEMPTS} failed attempts. Try again in {mins} minute(s).",
            }

        if bcrypt.checkpw(password.encode("utf-8"), row["hash"].encode("utf-8")):
            driver.execute_query(
                "MATCH (a:Administrator {admin_id: $id}) "
                "SET a.failed_attempts = 0, a.lock_until = 0.0",
                id=admin_id,
                database_=db,
            )
            return {"ok": True, "locked": False, "message": ""}

        failed = int(row["failed"]) + 1
        if failed >= MAX_ATTEMPTS:
            driver.execute_query(
                "MATCH (a:Administrator {admin_id: $id}) "
                "SET a.failed_attempts = 0, a.lock_until = $until",
                id=admin_id,
                until=now + LOCK_SECONDS,
                database_=db,
            )
            return {
                "ok": False,
                "locked": True,
                "message": f"Account locked for 15 minutes after {MAX_ATTEMPTS} failed login attempts.",
            }

        driver.execute_query(
            "MATCH (a:Administrator {admin_id: $id}) SET a.failed_attempts = $failed",
            id=admin_id,
            failed=failed,
            database_=db,
        )
        left = MAX_ATTEMPTS - failed
        return {
            "ok": False,
            "locked": False,
            "message": f"Invalid Administrator ID or password. ({left} attempt(s) remaining)",
        }


def create_admin(admin_id: str, password: str) -> None:
    """Create or update an Administrator node in Neo4j with a bcrypt-hashed password."""
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    db = _db()
    with _driver() as driver:
        driver.verify_connectivity()
        driver.execute_query(
            "CREATE CONSTRAINT admin_id IF NOT EXISTS FOR (a:Administrator) REQUIRE a.admin_id IS UNIQUE",
            database_=db,
        )
        driver.execute_query(
            "MERGE (a:Administrator {admin_id: $id}) "
            "SET a.hashed_password = $hash, a.failed_attempts = 0, a.lock_until = 0.0 "
            "REMOVE a.password_hash",
            id=admin_id,
            hash=hashed,
            database_=db,
        )


if __name__ == "__main__":
    from dotenv import load_dotenv

    load_dotenv()
    if len(sys.argv) != 3:
        print("Usage: python -m backend.auth <admin_id> <password>")
        sys.exit(1)
    create_admin(sys.argv[1], sys.argv[2])
    print(f"Success: Administrator '{sys.argv[1]}' saved in Neo4j with bcrypt hash.")