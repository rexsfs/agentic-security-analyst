from __future__ import annotations

import os

import bcrypt

_DEMO_ID = "admin"
_DEMO_HASH = bcrypt.hashpw(b"admin123", bcrypt.gensalt())


def neo4j_enabled() -> bool:
    return bool(os.getenv("NEO4J_URI"))


def _driver():
    from neo4j import GraphDatabase
    return GraphDatabase.driver(os.getenv("NEO4J_URI"),
                                auth=(os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "")))


def verify_login(admin_id: str, password: str) -> bool:
    """verifyLogin(admin_id, password) from the class diagram."""
    if not neo4j_enabled():
        return admin_id == _DEMO_ID and bcrypt.checkpw(password.encode(), _DEMO_HASH)

    with _driver() as driver:
        records, _, _ = driver.execute_query(
            "MATCH (a:Administrator {admin_id: $id}) RETURN a.password_hash AS hash", id=admin_id)
    if not records:
        return False
    return bcrypt.checkpw(password.encode(), records[0]["hash"].encode())


def create_admin(admin_id: str, password: str) -> None:
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    with _driver() as driver:
        driver.execute_query("CREATE CONSTRAINT admin_id IF NOT EXISTS FOR (a:Administrator) REQUIRE a.admin_id IS UNIQUE")
        driver.execute_query("MERGE (a:Administrator {admin_id: $id}) SET a.password_hash = $hash",
                             id=admin_id, hash=hashed)