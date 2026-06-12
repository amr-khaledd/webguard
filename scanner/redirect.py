"""
Open Redirect Detection Module
---------------------------------
Approach: look for redirect-like parameters (url, next, redirect, return...)
and inject an external domain. If the app redirects us there → vulnerable.

Why this is dangerous:
  Attacker sends: https://legit-bank.com/login?next=https://evil.com
  Victim sees a trusted domain in the URL → clicks → lands on evil.com.
  Used heavily in phishing + OAuth token theft.

We test by injecting our own "canary" domain and checking if the
Location header points to it after a redirect.
"""

import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# Common parameter names that devs use for redirect destinations
REDIRECT_PARAMS = ["next", "url", "redirect", "return", "returnUrl",
                   "redirect_uri", "goto", "destination", "target", "redir"]

CANARY_DOMAIN = "https://evil-webguard-test.example.com"

def check_open_redirect(base_url: str) -> list[dict]:
    findings = []
    parsed = urlparse(base_url)
    params = parse_qs(parsed.query)

    # Check existing params for redirect-like names
    suspects = [p for p in params if p.lower() in [r.lower() for r in REDIRECT_PARAMS]]

    # Also inject common redirect param names even if not in original URL
    for rp in REDIRECT_PARAMS:
        if rp not in suspects:
            suspects.append(rp)

    for param in suspects:
        test_params = {k: v for k, v in params.items()}
        test_params[param] = [CANARY_DOMAIN]
        new_query = urlencode(test_params, doseq=True)
        test_url = urlunparse(parsed._replace(query=new_query))

        try:
            resp = requests.get(test_url, timeout=6, allow_redirects=False,
                                headers={"User-Agent": "WebGuard-Scanner/1.0"})

            # 301/302/303/307/308 = redirect response
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("Location", "")
                if "evil-webguard-test.example.com" in location:
                    findings.append({
                        "type": "Open Redirect",
                        "severity": "Medium",
                        "severity_score": 15,
                        "parameter": param,
                        "payload": CANARY_DOMAIN,
                        "evidence": f"Server redirected to injected domain: {location}",
                        "fix": (
                            "Validate redirect destinations against a whitelist of allowed URLs. "
                            "Never trust user-supplied redirect targets directly. "
                            "Example fix: only allow redirects to paths within your own domain."
                        ),
                    })
                    break  # One finding is enough

        except requests.RequestException:
            pass

    return findings
