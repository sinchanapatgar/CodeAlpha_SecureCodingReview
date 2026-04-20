"""
╔══════════════════════════════════════════════════════════════╗
║       TASK 3: Secure Coding Review Tool — CodeAlpha          ║
║       Audits Python source code for security vulnerabilities ║
╚══════════════════════════════════════════════════════════════╝

Features:
  - Detects 20+ common vulnerability patterns via regex rules
  - Categorizes issues by severity: CRITICAL / HIGH / MEDIUM / LOW
  - Maps findings to CWE IDs and OWASP Top 10
  - Provides remediation advice for every finding
  - Generates a full HTML report
  - Works on a single file or an entire directory

Usage:
  python3 secure_code_review.py -f app.py
  python3 secure_code_review.py -d ./myproject
  python3 secure_code_review.py -f app.py -o report.html
"""

import re
import os
import sys
import argparse
import datetime
import html

# ─── Vulnerability Rules ───────────────────────────────────────────────────────
# Each rule: (id, name, regex, severity, cwe, owasp, description, remediation)

RULES = [
    # ── Injection ──────────────────────────────────────────────────────────────
    (
        "INJ-001", "SQL Injection via string formatting",
        r'(execute|cursor\.execute)\s*\(\s*[f"\'].*%.*["\']|f".*SELECT|f\'.*SELECT',
        "CRITICAL", "CWE-89", "A03:2021",
        "String-formatted SQL queries allow attackers to inject malicious SQL.",
        "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE id=%s', (user_id,))"
    ),
    (
        "INJ-002", "OS Command Injection",
        r'(os\.system|subprocess\.call|subprocess\.run|popen)\s*\(.*[\+\%].*\)',
        "CRITICAL", "CWE-78", "A03:2021",
        "Concatenating user input into shell commands allows command injection.",
        "Use subprocess with a list of args and shell=False: subprocess.run(['ls', path], shell=False)"
    ),
    (
        "INJ-003", "Use of eval()",
        r'\beval\s*\(',
        "CRITICAL", "CWE-95", "A03:2021",
        "eval() executes arbitrary code. If user-controlled, it's a critical injection point.",
        "Avoid eval(). Use ast.literal_eval() for safe literal parsing, or restructure logic."
    ),
    (
        "INJ-004", "Use of exec()",
        r'\bexec\s*\(',
        "HIGH", "CWE-95", "A03:2021",
        "exec() can execute arbitrary Python code dynamically.",
        "Avoid exec(). Refactor code to use explicit function calls or mappings."
    ),
    (
        "INJ-005", "Pickle deserialization",
        r'pickle\.(loads|load)\s*\(',
        "CRITICAL", "CWE-502", "A08:2021",
        "Deserializing untrusted pickle data can execute arbitrary code.",
        "Use JSON or other safe serialization formats. Never deserialize untrusted data with pickle."
    ),

    # ── Authentication & Secrets ───────────────────────────────────────────────
    (
        "AUTH-001", "Hardcoded password",
        r'(password|passwd|pwd|secret|api_key|token)\s*=\s*["\'][^"\']{4,}["\']',
        "CRITICAL", "CWE-259", "A07:2021",
        "Hardcoded credentials in source code can be exposed via version control.",
        "Use environment variables: os.environ.get('DB_PASSWORD') or a secrets manager."
    ),
    (
        "AUTH-002", "Hardcoded private key / token pattern",
        r'(sk-|ghp_|eyJ)[A-Za-z0-9_\-]{10,}',
        "CRITICAL", "CWE-321", "A07:2021",
        "An API key or private token is hardcoded in the source code.",
        "Rotate the key immediately and store it in environment variables or a vault."
    ),
    (
        "AUTH-003", "Weak hashing algorithm (MD5/SHA1)",
        r'(hashlib\.(md5|sha1)|MD5|SHA1)\s*\(',
        "HIGH", "CWE-327", "A02:2021",
        "MD5 and SHA-1 are cryptographically broken and should not be used for passwords.",
        "Use bcrypt, argon2, or at minimum hashlib.sha256 with salt for password hashing."
    ),
    (
        "AUTH-004", "Random used for security-sensitive context",
        r'\brandom\.(random|randint|choice|seed)\b',
        "MEDIUM", "CWE-330", "A02:2021",
        "Python's random module is not cryptographically secure.",
        "Use secrets module: secrets.token_hex(32) or secrets.choice() for security contexts."
    ),

    # ── Cryptography ───────────────────────────────────────────────────────────
    (
        "CRYPTO-001", "Disabled SSL certificate verification",
        r'verify\s*=\s*False',
        "HIGH", "CWE-295", "A02:2021",
        "Disabling SSL verification makes the connection vulnerable to MITM attacks.",
        "Never set verify=False in production. Use proper CA certificates."
    ),
    (
        "CRYPTO-002", "Use of DES or RC4 cipher",
        r'(DES|RC4|Blowfish)\b',
        "HIGH", "CWE-327", "A02:2021",
        "DES and RC4 are deprecated ciphers with known weaknesses.",
        "Use AES-256-GCM or ChaCha20-Poly1305 from the cryptography library."
    ),
    (
        "CRYPTO-003", "Hardcoded IV or static salt",
        r'iv\s*=\s*b["\'][^"\']+["\']|salt\s*=\s*b["\'][^"\']+["\']',
        "HIGH", "CWE-329", "A02:2021",
        "A hardcoded IV or static salt breaks the security of encryption/hashing.",
        "Generate a random IV/salt for each operation: os.urandom(16)"
    ),

    # ── Path & File ────────────────────────────────────────────────────────────
    (
        "PATH-001", "Path traversal risk",
        r'open\s*\(.*[\+\%].*\)',
        "HIGH", "CWE-22", "A01:2021",
        "Concatenating user input into file paths may allow directory traversal.",
        "Use os.path.abspath() and verify the resolved path starts with the intended base directory."
    ),
    (
        "PATH-002", "Use of /tmp directory",
        r'["\']\/tmp\/',
        "LOW", "CWE-377", "A01:2021",
        "Using /tmp for sensitive data can expose it to other processes.",
        "Use tempfile.mkstemp() or tempfile.TemporaryDirectory() with restricted permissions."
    ),

    # ── Web / XSS ──────────────────────────────────────────────────────────────
    (
        "XSS-001", "Potential XSS — unescaped HTML output",
        r'(render|HttpResponse|make_response)\(.*\+.*request\.(form|args|GET|POST)',
        "HIGH", "CWE-79", "A03:2021",
        "Rendering user-supplied input directly into HTML responses enables XSS attacks.",
        "Always escape user input: html.escape(user_input) or use template auto-escaping."
    ),
    (
        "XSS-002", "Flask debug mode enabled",
        r'app\.run\(.*debug\s*=\s*True',
        "MEDIUM", "CWE-94", "A05:2021",
        "Flask debug mode exposes an interactive debugger and should never run in production.",
        "Set debug=False in production. Use environment variables: app.run(debug=os.getenv('DEBUG'))"
    ),

    # ── Logging & Error Handling ───────────────────────────────────────────────
    (
        "LOG-001", "Sensitive data in log statements",
        r'(log|print|logger)\s*\(.*\b(password|token|secret|credit_card|ssn)\b',
        "MEDIUM", "CWE-532", "A09:2021",
        "Logging sensitive data can expose it in log files or monitoring systems.",
        "Mask or omit sensitive fields from logs. Never log passwords, tokens, or PII."
    ),
    (
        "LOG-002", "Bare except clause",
        r'except\s*:',
        "LOW", "CWE-390", "A09:2021",
        "Catching all exceptions silently can hide security-relevant errors.",
        "Catch specific exceptions and log them properly: except ValueError as e: logger.error(e)"
    ),

    # ── SSRF / Open Redirect ───────────────────────────────────────────────────
    (
        "SSRF-001", "Potential SSRF — requests with user-controlled URL",
        r'requests\.(get|post|put)\s*\(.*request\.(form|args|GET|POST)',
        "HIGH", "CWE-918", "A10:2021",
        "Making HTTP requests to user-supplied URLs enables Server-Side Request Forgery.",
        "Validate and allowlist URLs. Block private IP ranges (10.x, 192.168.x, 127.x)."
    ),

    # ── Miscellaneous ──────────────────────────────────────────────────────────
    (
        "MISC-001", "XML External Entity (XXE) risk",
        r'etree\.parse|parseString|fromstring',
        "MEDIUM", "CWE-611", "A05:2021",
        "Default XML parsers may be vulnerable to XXE injection.",
        "Use defusedxml library: import defusedxml.ElementTree as ET"
    ),
    (
        "MISC-002", "assert used for security check",
        r'\bassert\b.*(?:user|auth|admin|permission|role)',
        "MEDIUM", "CWE-617", "A07:2021",
        "assert statements are removed with Python optimization (-O flag).",
        "Use explicit if/raise statements for security checks instead of assert."
    ),
    (
        "MISC-003", "Use of shell=True in subprocess",
        r'subprocess\.(run|call|Popen).*shell\s*=\s*True',
        "HIGH", "CWE-78", "A03:2021",
        "shell=True passes the command to the shell, enabling injection if input is user-controlled.",
        "Use shell=False (default) and pass arguments as a list."
    ),
]

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_COLOR_HTML = {
    "CRITICAL": "#c0392b",
    "HIGH":     "#e67e22",
    "MEDIUM":   "#f39c12",
    "LOW":      "#27ae60"
}

# ─── Scanner ───────────────────────────────────────────────────────────────────
class Finding:
    def __init__(self, rule_id, name, severity, cwe, owasp, description,
                 remediation, file_path, line_no, line_content):
        self.rule_id      = rule_id
        self.name         = name
        self.severity     = severity
        self.cwe          = cwe
        self.owasp        = owasp
        self.description  = description
        self.remediation  = remediation
        self.file_path    = file_path
        self.line_no      = line_no
        self.line_content = line_content.strip()


def scan_file(file_path):
    findings = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except Exception as e:
        print(f"[!] Cannot read {file_path}: {e}")
        return findings

    for line_no, line in enumerate(lines, start=1):
        # Skip comment lines
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        for (rid, name, pattern, severity, cwe, owasp, desc, fix) in RULES:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    rid, name, severity, cwe, owasp,
                    desc, fix, file_path, line_no, line
                ))
    return findings


def scan_directory(directory, extensions=(".py",)):
    all_findings = []
    files_scanned = []
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "venv", "node_modules")]
        for fname in files:
            if fname.endswith(extensions):
                fpath = os.path.join(root, fname)
                files_scanned.append(fpath)
                all_findings.extend(scan_file(fpath))
    return all_findings, files_scanned

# ─── Terminal Report ───────────────────────────────────────────────────────────
ANSI = {
    "CRITICAL": "\033[91m\033[1m",
    "HIGH":     "\033[93m\033[1m",
    "MEDIUM":   "\033[94m",
    "LOW":      "\033[92m",
    "RESET":    "\033[0m",
    "BOLD":     "\033[1m",
    "CYAN":     "\033[96m"
}

def print_terminal_report(findings, files_scanned):
    print(f"\n{ANSI['BOLD']}{ANSI['CYAN']}{'═'*70}")
    print("  CodeAlpha — Secure Code Review Report")
    print(f"  Scanned: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'═'*70}{ANSI['RESET']}")
    print(f"  Files scanned : {len(files_scanned)}")
    print(f"  Total findings: {len(findings)}\n")

    if not findings:
        print(f"{ANSI['LOW']}[✔] No vulnerabilities detected.{ANSI['RESET']}")
        return

    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity])

    for f in sorted_findings:
        color = ANSI.get(f.severity, "")
        print(f"{color}[{f.severity}] {f.rule_id} — {f.name}{ANSI['RESET']}")
        print(f"  File  : {f.file_path}:{f.line_no}")
        print(f"  CWE   : {f.cwe}  |  OWASP: {f.owasp}")
        print(f"  Line  : {f.line_content[:120]}")
        print(f"  Issue : {f.description}")
        print(f"  Fix   : {f.remediation}")
        print()

    # Severity breakdown
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = sum(1 for x in findings if x.severity == sev)
        if count:
            print(f"  {ANSI[sev]}{sev:<10}{ANSI['RESET']}: {count}")

# ─── HTML Report ──────────────────────────────────────────────────────────────
def generate_html_report(findings, files_scanned, output_path):
    sorted_findings = sorted(findings, key=lambda f: SEVERITY_ORDER[f.severity])
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    rows = ""
    for i, f in enumerate(sorted_findings, 1):
        color = SEVERITY_COLOR_HTML[f.severity]
        rows += f"""
        <tr>
          <td>{i}</td>
          <td><span class="badge" style="background:{color}">{f.severity}</span></td>
          <td><b>{f.rule_id}</b><br><small>{f.name}</small></td>
          <td>{html.escape(f.file_path)}<br><code>Line {f.line_no}: {html.escape(f.line_content[:100])}</code></td>
          <td>{f.cwe}</td>
          <td>{f.owasp}</td>
          <td>{html.escape(f.description)}</td>
          <td class="fix">{html.escape(f.remediation)}</td>
        </tr>"""

    file_list = "".join(f"<li>{html.escape(p)}</li>" for p in files_scanned)

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Secure Code Review Report — CodeAlpha</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', sans-serif; background: #0f1117; color: #e0e0e0; padding: 2rem; }}
  h1 {{ color: #00d4ff; margin-bottom: 0.3rem; }}
  h2 {{ color: #aaa; font-weight: 400; margin-bottom: 1.5rem; }}
  .meta {{ color: #888; margin-bottom: 2rem; font-size: 0.9rem; }}
  .cards {{ display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }}
  .card {{ background: #1a1d27; border-radius: 10px; padding: 1.2rem 2rem; text-align: center; flex: 1; min-width: 120px; }}
  .card .num {{ font-size: 2.5rem; font-weight: 700; }}
  .card .lbl {{ font-size: 0.8rem; color: #888; text-transform: uppercase; }}
  table {{ width: 100%; border-collapse: collapse; background: #1a1d27; border-radius: 10px; overflow: hidden; }}
  th {{ background: #00d4ff22; color: #00d4ff; padding: 0.75rem 1rem; text-align: left; font-size: 0.85rem; }}
  td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #2a2d3a; font-size: 0.85rem; vertical-align: top; }}
  tr:hover td {{ background: #23263a; }}
  .badge {{ color: white; border-radius: 4px; padding: 2px 8px; font-size: 0.75rem; font-weight: 700; white-space: nowrap; }}
  code {{ background: #0d0f1a; padding: 2px 6px; border-radius: 4px; font-size: 0.8rem; color: #f8c555; word-break: break-all; }}
  .fix {{ color: #7defa1; font-size: 0.8rem; }}
  ul {{ color: #888; font-size: 0.85rem; padding-left: 1.5rem; margin-top: 1rem; }}
  footer {{ color: #555; margin-top: 2rem; font-size: 0.8rem; text-align: center; }}
</style>
</head>
<body>
  <h1>🔒 Secure Code Review Report</h1>
  <h2>CodeAlpha Cybersecurity Internship — Task 3</h2>
  <div class="meta">Generated: {ts} &nbsp;|&nbsp; Files scanned: {len(files_scanned)} &nbsp;|&nbsp; Total findings: {len(findings)}</div>

  <div class="cards">
    <div class="card"><div class="num" style="color:#c0392b">{counts['CRITICAL']}</div><div class="lbl">Critical</div></div>
    <div class="card"><div class="num" style="color:#e67e22">{counts['HIGH']}</div><div class="lbl">High</div></div>
    <div class="card"><div class="num" style="color:#f39c12">{counts['MEDIUM']}</div><div class="lbl">Medium</div></div>
    <div class="card"><div class="num" style="color:#27ae60">{counts['LOW']}</div><div class="lbl">Low</div></div>
    <div class="card"><div class="num" style="color:#00d4ff">{len(findings)}</div><div class="lbl">Total</div></div>
  </div>

  <table>
    <thead>
      <tr>
        <th>#</th><th>Severity</th><th>Rule</th><th>Location</th>
        <th>CWE</th><th>OWASP</th><th>Description</th><th>Remediation</th>
      </tr>
    </thead>
    <tbody>{rows if rows else '<tr><td colspan="8" style="text-align:center;color:#27ae60;padding:2rem">✔ No vulnerabilities found!</td></tr>'}</tbody>
  </table>

  <h3 style="margin-top:2rem;color:#aaa">Files Scanned</h3>
  <ul>{file_list}</ul>

  <footer>CodeAlpha Internship — Secure Coding Review Tool &copy; {datetime.datetime.now().year}</footer>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"\n[\033[92m✔\033[0m] HTML report saved: {output_path}")

# ─── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 3 — Secure Coding Review Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-f", "--file",      help="Single Python file to audit")
    group.add_argument("-d", "--directory", help="Directory to scan recursively")
    parser.add_argument("-o", "--output",   default="secure_code_report.html",
                        help="Output HTML report path (default: secure_code_report.html)")
    args = parser.parse_args()

    print("\033[96m\033[1m")
    print("╔══════════════════════════════════════════════════╗")
    print("║   🔒  CodeAlpha — Secure Coding Review Tool     ║")
    print("║   Task 3 | Cybersecurity Internship             ║")
    print("╚══════════════════════════════════════════════════╝\033[0m\n")

    if args.file:
        if not os.path.isfile(args.file):
            print(f"[!] File not found: {args.file}")
            sys.exit(1)
        findings    = scan_file(args.file)
        files_scanned = [args.file]
    else:
        if not os.path.isdir(args.directory):
            print(f"[!] Directory not found: {args.directory}")
            sys.exit(1)
        findings, files_scanned = scan_directory(args.directory)

    print_terminal_report(findings, files_scanned)
    generate_html_report(findings, files_scanned, args.output)


if __name__ == "__main__":
    main()
