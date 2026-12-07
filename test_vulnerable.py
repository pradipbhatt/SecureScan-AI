"""
test_vulnerable.py
------------------
Deliberately insecure code used to test SecureScan AI.

Every problem in this file is on purpose. Never use this code for
anything real - it exists only so the scanner has something to find.
"""

import hashlib
import os
import pickle
import sqlite3

from flask import Flask, render_template_string, request

app = Flask(__name__)


# 1. SQL injection: user input is pasted into the query with an f-string.
@app.route("/user")
def get_user():
    username = request.args.get("username")
    connection = sqlite3.connect("app.db")
    cursor = connection.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")
    return str(cursor.fetchone())


# 2. Hardcoded password: the admin password is written in the source code.
ADMIN_PASSWORD = "admin123"


# 3. Command injection: user input goes straight into a shell command.
@app.route("/ping")
def ping_host():
    host = request.args.get("host")
    os.system(f"ping -c 1 {host}")
    return "done"


# 4. Weak cryptography: MD5 is broken and must not be used for passwords.
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


# 5. Insecure deserialization: pickle can execute arbitrary code.
def load_session(raw_data):
    return pickle.loads(raw_data)


# 6. Path traversal: the file path comes straight from the user.
@app.route("/file")
def read_file():
    with open(request.args.get("path")) as handle:
        return handle.read()


# 7. XSS: user input is rendered as raw HTML instead of being escaped.
@app.route("/hello")
def hello():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")
