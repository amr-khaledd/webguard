"""
Security Headers Detection Module
------------------------------------
Approach: fetch the URL and inspect HTTP response headers.
Missing security headers are a real vulnerability class (OWASP A05).

Headers we check and WHY each matters:

  Content-Security-Policy (CSP)
    → Tells browsers which scripts/styles/resources are allowed.
      Without it, XSS attacks have full power.

  X-Frame-Options
    → Prevents your page from being embedded in an iframe.
      Without it: Clickjacking attacks possible.

  X-Content-Type-Options: nosniff
    → Stops browsers from "sniffing" file types.
      Without it: uploading a .jpg with JS inside can execute as script.

  Strict-Transport-Security (HSTS)
    → Forces HTTPS even if user types http://.
      Without it: SSL stripping attacks possible.

  Referrer-Policy
    → Controls how much URL info is sent to other sites.
      Without it: sensitive URLs in query params leak to third parties.

  Permissions-Policy
    → Restricts browser features (camera, mic, geolocation).
      Without it: malicious scripts can access device features.
"""

import requests

HEADERS_TO_CHECK = [
    {
        "header": "Content-Security-Policy",
        "severity": "High",
        "severity_score": 15,
        "why": "Without CSP, browsers execute any inline script. Enables XSS attacks.",
        "fix": "Add: Content-Security-Policy: default-src 'self'; script-src 'self'",
    },
    {
        "header": "X-Frame-Options",
        "severity": "Medium",
        "severity_score": 10,
        "why": "Without this, attackers can embed your page in an iframe for clickjacking.",
        "fix": "Add: X-Frame-Options: DENY  (or SAMEORIGIN)",
    },
    {
        "header": "X-Content-Type-Options",
        "severity": "Medium",
        "severity_score": 8,
        "why": "Browsers may misinterpret file types, allowing script execution from uploads.",
        "fix": "Add: X-Content-Type-Options: nosniff",
    },
    {
        "header": "Strict-Transport-Security",
        "severity": "High",
        "severity_score": 15,
        "why": "Without HSTS, users connecting via HTTP can be stripped of their SSL.",
        "fix": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    {
        "header": "Referrer-Policy",
        "severity": "Low",
        "severity_score": 5,
        "why": "Full referrer URLs may leak sensitive data (tokens, IDs) to third parties.",
        "fix": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    {
        "header": "Permissions-Policy",
        "severity": "Low",
        "severity_score": 5,
        "why": "Without it, scripts may access camera/mic/geolocation without restriction.",
        "fix": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
    },
]

def check_headers(url: str) -> list[dict]:
    findings = []

    try:
        resp = requests.get(url, timeout=6,
                            headers={"User-Agent": "WebGuard-Scanner/1.0"},
                            allow_redirects=True)
        present = {h.lower() for h in resp.headers.keys()}

        for check in HEADERS_TO_CHECK:
            if check["header"].lower() not in present:
                findings.append({
                    "type": f"Missing Header: {check['header']}",
                    "severity": check["severity"],
                    "severity_score": check["severity_score"],
                    "parameter": "HTTP Response Header",
                    "payload": "N/A",
                    "evidence": f"Header '{check['header']}' not present in server response.",
                    "fix": f"{check['why']}\n→ {check['fix']}",
                })

    except requests.RequestException as e:
        findings.append({
            "type": "Connection Error",
            "severity": "Info",
            "severity_score": 0,
            "parameter": "N/A",
            "payload": "N/A",
            "evidence": str(e),
            "fix": "Check that the URL is reachable and returns a valid HTTP response.",
        })

    return findings
