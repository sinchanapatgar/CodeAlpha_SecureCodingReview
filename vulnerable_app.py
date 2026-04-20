"""
vulnerable_app.py — Sample Intentionally Vulnerable Application
Used to DEMONSTRATE the CodeAlpha Secure Code Review Tool (Task 3).
DO NOT deploy this code — it contains intentional security flaws.
"""

import os
import sqlite3
import subprocess
import pickle
import hashlib
import random
import requests
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.secret_key = "hardcoded_super_secret_key_1234"     # AUTH-001

# ── Vulnerability 1: Hardcoded credentials ─────────────────────────────────────
DB_PASSWORD = "admin123"                                 # AUTH-001
API_KEY     = "sk-abcdefghijklmnopqrstuvwxyz123456"     # AUTH-002

# ── Vulnerability 2: Weak hashing ─────────────────────────────────────────────
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()    # AUTH-003

# ── Vulnerability 3: SQL Injection ────────────────────────────────────────────
def get_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # DANGEROUS: string formatting in SQL
    cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")  # INJ-001
    return cursor.fetchone()

# ── Vulnerability 4: OS Command Injection ─────────────────────────────────────
def ping_host(host):
    result = os.system("ping -c 1 " + host)             # INJ-002
    return result

# ── Vulnerability 5: eval() usage ─────────────────────────────────────────────
def calculate(expr):
    return eval(expr)                                    # INJ-003

# ── Vulnerability 6: Pickle deserialization ────────────────────────────────────
def load_session(data):
    return pickle.loads(data)                            # INJ-005

# ── Vulnerability 7: Disabled SSL verification ────────────────────────────────
def fetch_data(url):
    response = requests.get(url, verify=False)           # CRYPTO-001
    return response.json()

# ── Vulnerability 8: Non-cryptographic random for token ───────────────────────
def generate_token():
    return str(random.randint(100000, 999999))           # AUTH-004

# ── Vulnerability 9: Path traversal ──────────────────────────────────────────
@app.route("/read")
def read_file():
    filename = request.args.get("file")
    with open("/var/www/" + filename) as f:             # PATH-001
        return f.read()

# ── Vulnerability 10: XSS — unescaped user input ─────────────────────────────
@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return render_template_string(f"<h1>Hello, {name}!</h1>")  # XSS — template injection

# ── Vulnerability 11: SSRF ────────────────────────────────────────────────────
@app.route("/fetch")
def ssrf_endpoint():
    url = request.args.get("url")
    return requests.get(url).text                        # SSRF-001

# ── Vulnerability 12: Logging sensitive data ──────────────────────────────────
import logging
def login(username, password):
    logging.info(f"Login attempt: username={username} password={password}")  # LOG-001
    return hash_password(password) == get_user(username)[1]

# ── Vulnerability 13: shell=True in subprocess ────────────────────────────────
def run_command(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True)  # MISC-003

# ── Vulnerability 14: Flask debug mode in production ─────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)      # XSS-002
