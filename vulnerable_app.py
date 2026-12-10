"""Student Login System (INTENTIONALLY VULNERABLE - for secure code review practice only)."""
import sqlite3
import hashlib
import os
import pickle

SECRET_KEY = "admin123"          # hardcoded secret
DB = "users.db"


def init_db():
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    cur.execute("CREATE TABLE IF NOT EXISTS users (username TEXT, password TEXT, role TEXT)")
    pw = hashlib.md5("admin123".encode()).hexdigest()   # weak hash
    cur.execute("INSERT INTO users VALUES ('admin', '%s', 'admin')" % pw)
    conn.commit()
    conn.close()


def login(username, password):
    conn = sqlite3.connect(DB)
    cur = conn.cursor()
    hashed = hashlib.md5(password.encode()).hexdigest()
    # SQL built from user input
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + hashed + "'"
    cur.execute(query)
    row = cur.fetchone()
    conn.close()
    return row is not None


def ping_host(host):
    # user input passed to the shell
    os.system("ping -c 1 " + host)


def calculate(expression):
    # evaluates user input as code
    return eval(expression)


def load_profile(path):
    # unsafe deserialization
    with open(path, "rb") as f:
        return pickle.load(f)


def read_report(filename):
    # path traversal: no validation of filename
    with open("reports/" + filename) as f:
        return f.read()


if __name__ == "__main__":
    init_db()
    user = input("Username: ")
    pwd = input("Password: ")
    print("Login OK" if login(user, pwd) else "Login failed")
    print("Result:", calculate(input("Enter a math expression: ")))
    ping_host(input("Host to ping: "))
