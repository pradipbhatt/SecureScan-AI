"""
test_vulnerable.py
------------------
Intentionally insecure code used to test SecureScan AI.

DO NOT RUN THIS FILE. It only exists so the scanner has something to find.
Each block below contains a known vulnerability, marked with a comment.
"""

import hashlib
import os
import pickle
import sqlite3

from flask import Flask, request, send_file

app = Flask(__name__)

# 1. Hardcoded password and API key
DB_PASSWORD = "admin123"
API_KEY = "sk-live-1234567890abcdef"


def get_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # 2. SQL injection: user input inside an f-string query
    cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")
    return cursor.fetchall()


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # 3. Command injection: user input passed to the shell
    os.system("ping -c 1 " + host)
    return "pinged"


@app.route("/download")
def download():
    # 4. Path traversal: the file name comes straight from the user
    return send_file(os.path.join("/srv/files", request.args.get("file")))


def hash_password(password):
    # 5. Weak crypto: MD5 is broken
    return hashlib.md5(password.encode()).hexdigest()


def load_session(data):
    # 6. Insecure deserialization: pickle can execute code
    return pickle.loads(data)


@app.route("/admin")
def admin_panel():
    # 7. Missing authentication: no login check on this route
    return "secret admin panel"


if __name__ == "__main__":
    app.run(debug=True)
