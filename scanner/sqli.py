"""
SQL Injection Detection Module
--------------------------------
Approach: append common SQLi payloads to any query parameters found in the URL.
Then look for database error signatures in the response body.
This detects ERROR-BASED SQLi — the simplest and most common type.

Why this works:
  A vulnerable backend passes user input directly into a SQL query like:
    SELECT * FROM users WHERE id = ' <-- broken by our quote = DB throws error
  A safe backend uses parameterized queries → no error leaked.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# Payloads that break SQL syntax → trigger error messages in vulnerable apps
SQLI_PAYLOADS = ["'", '"', "' OR '1'='1", "1; DROP TABLE users--", "' AND 1=1--"]

# Error strings that common databases print when SQL breaks
DB_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "pg_query()",
    "sqlite3.operationalerror",
    "ora-01756",
    "microsoft ole db provider for sql server",
    "syntax error",
    "unexpected end of sql command",
]

def check_sqli(base_url: str) -> list[dict]:
    findings = []
    parsed = urlparse(base_url)
    params = parse_qs(parsed.query)

    if not params:
        # No query params → inject a dummy one to test
        params = {"id": ["1"]}

    for param_name, values in params.items():
        for payload in SQLI_PAYLOADS:
            # Build a new URL replacing this param's value with the payload
            test_params = {k: v for k, v in params.items()}
            test_params[param_name] = [payload]
            new_query = urlencode(test_params, doseq=True)
            test_url = urlunparse(parsed._replace(query=new_query))

            try:
                resp = requests.get(test_url, timeout=6, allow_redirects=True,
                                    headers={"User-Agent": "WebGuard-Scanner/1.0"})
                body = resp.text.lower()

                for err in DB_ERRORS:
                    if err in body:
                        findings.append({
                            "type": "SQL Injection",
                            "severity": "Critical",
                            "severity_score": 30,
                            "parameter": param_name,
                            "payload": payload,
                            "evidence": f"Database error string found: '{err}'",
                            "fix": (
                                "Use parameterized queries (prepared statements). "
                                "Never concatenate user input into SQL strings. "
                                "Example (Python): cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))"
                            ),
                        })
                        break  # One finding per param is enough

            except requests.RequestException:
                pass  # Network error — not a vulnerability

    return findings
