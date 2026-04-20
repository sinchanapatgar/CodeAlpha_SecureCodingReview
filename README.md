🔒 Task 3: Secure Coding Review Tool — CodeAlpha Cybersecurity Internship
Overview
A Python static analysis tool that audits source code for 20+ security vulnerabilities.
It detects common issues, maps them to CWE IDs and OWASP Top 10, and generates
a professional HTML report with remediation guidance.
📦 Installation
# No external dependencies required for the core tool
pip install flask requests   # only needed to run vulnerable_app.py demo
▶️ Usage
# Scan a single file
python3 secure_code_review.py -f vulnerable_app.py

# Scan an entire project directory
python3 secure_code_review.py -d ./myproject

# Custom output report path
python3 secure_code_review.py -f app.py -o my_report.html
🐛 Vulnerability Categories Detected
Category
Rules
Severity
SQL Injection
String-formatted queries
CRITICAL
Command Injection
os.system, subprocess with user input
CRITICAL
Code Injection
eval(), exec(), pickle.loads()
CRITICAL
Hardcoded Secrets
Passwords, API keys, tokens
CRITICAL
Weak Cryptography
MD5, SHA1, DES, RC4, insecure random
HIGH
SSL/TLS Issues
verify=False, disabled cert checks
HIGH
Path Traversal
Concatenated file paths
HIGH
XSS
Unescaped HTML output, Flask debug
HIGH/MEDIUM
SSRF
User-controlled HTTP requests
HIGH
Sensitive Logging
Passwords/tokens in log statements
MEDIUM
XXE
Unsafe XML parsers
MEDIUM
Insecure Temp Files
/tmp usage
LOW
Silent Exceptions
Bare except clauses
LOW
📊 Sample Output
╔══════════════════════════════════════════════════╗
║   🔒  CodeAlpha — Secure Coding Review Tool     ║
║   Task 3 | Cybersecurity Internship             ║
╚══════════════════════════════════════════════════╝

[CRITICAL] AUTH-001 — Hardcoded password
  File  : vulnerable_app.py:12
  CWE   : CWE-259  |  OWASP: A07:2021
  Line  : DB_PASSWORD = "admin123"
  Issue : Hardcoded credentials in source code can be exposed via version control.
  Fix   : Use environment variables: os.environ.get('DB_PASSWORD')

[CRITICAL] INJ-001 — SQL Injection via string formatting
  File  : vulnerable_app.py:28
  CWE   : CWE-89  |  OWASP: A03:2021
  Line  : cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")
  Fix   : Use parameterized queries: cursor.execute('SELECT ...', (value,))
🗂️ Files
File
Purpose
secure_code_review.py
Main scanner tool
vulnerable_app.py
Demo app with 14 intentional vulnerabilities
secure_code_report.html
Auto-generated HTML report
⚙️ How It Works
Loads regex-based rules for each vulnerability pattern
Reads source files line by line (skipping comments)
Matches each line against all rules
Collects findings with file path, line number, and context
Sorts by severity and prints a terminal report
Generates a dark-themed HTML report with full detail
⚠️ Disclaimer
vulnerable_app.py is intentionally insecure for demonstration purposes only.
Never deploy it. The scanner is for educational/authorized auditing only.
