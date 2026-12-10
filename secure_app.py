"""Student Login System (FIXED version of vulnerable_app.py)."""
import sqlite3
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

DB = "users.db"
REPORT_DIR = Path("reports").resolve()
ITERATIONS = 200_000


def hash_password(password: str, salt: bytes) -> str:
    # salted, slow hash instead of plain MD5
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS).hex()


def init_db():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS users (username TEXT, salt BLOB, password TEXT, role TEXT)")
    salt = secrets.token_bytes(16)
    # initial admin password comes from the environment, not from source code
    initial = os.environ.get("ADMIN_PASSWORD")
    if initial:
        conn.execute("INSERT INTO users VALUES (?, ?, ?, ?)", ("admin", salt, hash_password(initial, salt), "admin"))
    conn.commit()
    conn.close()


def login(username: str, password: str) -> bool:
    conn = sqlite3.connect(DB)
    # parameterized query prevents SQL injection
    row = conn.execute("SELECT salt, password FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    if row is None:
        return False
    salt, stored = row
    # constant-time comparison
    return hmac.compare_digest(stored, hash_password(password, salt))


def ping_host(host: str) -> None:
    # validate input and avoid the shell
    if not re.fullmatch(r"[A-Za-z0-9.\-]{1,253}", host):
        raise ValueError("Invalid host name")
    subprocess.run(["ping", "-c", "1", host], check=False, timeout=10)


def calculate(expression: str) -> float:
    # allow only digits, spaces and basic operators, then evaluate safely
    import ast, operator
    ops = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv}

    def ev(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in ops:
            return ops[type(node.op)](ev(node.left), ev(node.right))
        raise ValueError("Unsupported expression")

    return ev(ast.parse(expression, mode="eval").body)


def load_profile(path: str) -> dict:
    # JSON cannot execute code, unlike pickle
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def read_report(filename: str) -> str:
    target = (REPORT_DIR / filename).resolve()
    if REPORT_DIR not in target.parents:     # blocks ../ path traversal
        raise PermissionError("Access denied")
    return target.read_text(encoding="utf-8")


if __name__ == "__main__":
    init_db()
    user = input("Username: ")
    pwd = input("Password: ")
    print("Login OK" if login(user, pwd) else "Login failed")
