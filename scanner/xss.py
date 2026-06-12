"""
Cross-Site Scripting (XSS) Detection Module
----------------------------------------------
Approach: inject a harmless XSS payload into query parameters.
If the payload appears UNESCAPED in the HTML response, the site is vulnerable.

Why this matters:
  A vulnerable page does something like:
    echo "Hello " . $_GET['name'];   ← PHP example
  If we send name=<script>alert(1)</script>, it renders as real HTML → XSS.
  A safe page escapes it → &lt;script&gt;alert(1)&lt;/script&gt; (harmless text).

We use a non-executable probe first (no alert()) to avoid actually
triggering JavaScript in the browser during scanning.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# Probe payload — unique enough to find in source, won't actually execute
XSS_PROBE = "<webguard-xss-test>"

# Reflection without escaping means vulnerable
VULNERABLE_REFLECTION = "<webguard-xss-test>"
SAFE_REFLECTION       = "&lt;webguard-xss-test&gt;"   # HTML-escaped = safe

def check_xss(base_url: str) -> list[dict]:
    findings = []
    parsed = urlparse(base_url)
    params = parse_qs(parsed.query)

    if not params:
        params = {"q": ["test"]}

    for param_name in params:
        test_params = {k: v for k, v in params.items()}
        test_params[param_name] = [XSS_PROBE]
        new_query = urlencode(test_params, doseq=True)
        test_url  = urlunparse(parsed._replace(query=new_query))

        try:
            resp = requests.get(test_url, timeout=6,
                                headers={"User-Agent": "WebGuard-Scanner/1.0"})

            # Check raw text (NOT lowercased — tags are case-sensitive)
            if VULNERABLE_REFLECTION in resp.text and SAFE_REFLECTION not in resp.text:
                findings.append({
                    "type": "Reflected XSS",
                    "severity": "High",
                    "severity_score": 25,
                    "parameter": param_name,
                    "payload": XSS_PROBE,
                    "evidence": f"Payload reflected unescaped in response body via parameter '{param_name}'",
                    "fix": (
                        "Always HTML-encode user input before rendering it. "
                        "In PHP: htmlspecialchars($input, ENT_QUOTES, 'UTF-8'). "
                        "In Python/Jinja2: use {{ variable }} (auto-escaped), not {{ variable|safe }}. "
                        "Also set Content-Security-Policy headers."
                    ),
                })

        except requests.RequestException:
            pass

    return findings
