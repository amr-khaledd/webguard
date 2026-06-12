"""
Sensitive File Exposure Detection Module
------------------------------------------
Approach: probe common paths that developers accidentally leave public.
If we get HTTP 200 with recognizable content → exposed.

Why this is critical:
  .env files contain DB passwords, API keys, secret keys.
  .git/ exposes full source code history.
  Backup files expose the entire application logic.
  Admin panels exposed to internet = account takeover.
  phpinfo() reveals server config, PHP version, enabled modules.
"""

import requests
from urllib.parse import urlparse, urljoin

SENSITIVE_PATHS = [
    {
        "path": "/.env",
        "name": ".env file",
        "severity": "Critical",
        "severity_score": 30,
        "signatures": ["APP_KEY=", "DB_PASSWORD=", "SECRET_KEY=", "DATABASE_URL="],
        "why": "Contains database passwords, API keys, and secret tokens in plaintext.",
    },
    {
        "path": "/.git/config",
        "name": ".git directory",
        "severity": "Critical",
        "severity_score": 28,
        "signatures": ["[core]", "[remote", "repositoryformatversion"],
        "why": "Exposes full source code history, credentials committed to git.",
    },
    {
        "path": "/phpinfo.php",
        "name": "phpinfo() page",
        "severity": "High",
        "severity_score": 18,
        "signatures": ["PHP Version", "phpinfo()", "php.ini"],
        "why": "Reveals server configuration, PHP version, loaded modules — useful for attackers.",
    },
    {
        "path": "/admin",
        "name": "Admin panel",
        "severity": "Medium",
        "severity_score": 10,
        "signatures": ["admin", "dashboard", "login", "panel"],
        "why": "Admin panels should be IP-restricted or hidden, not publicly accessible.",
    },
    {
        "path": "/backup.sql",
        "name": "Database backup",
        "severity": "Critical",
        "severity_score": 30,
        "signatures": ["CREATE TABLE", "INSERT INTO", "-- MySQL dump"],
        "why": "Direct database dump exposure — full data breach.",
    },
    {
        "path": "/backup.zip",
        "name": "Site backup archive",
        "severity": "Critical",
        "severity_score": 30,
        "signatures": [],  # Any 200 on .zip is suspicious
        "why": "Compressed backup may contain full source code and config files.",
    },
    {
        "path": "/config.php",
        "name": "Config file",
        "severity": "High",
        "severity_score": 20,
        "signatures": ["<?php", "define(", "DB_HOST", "password"],
        "why": "Configuration files often contain database credentials.",
    },
    {
        "path": "/robots.txt",
        "name": "robots.txt (info leak)",
        "severity": "Info",
        "severity_score": 2,
        "signatures": ["Disallow:"],
        "why": "robots.txt Disallow entries often reveal hidden paths attackers can target.",
    },
    {
        "path": "/.DS_Store",
        "name": ".DS_Store file",
        "severity": "Low",
        "severity_score": 5,
        "signatures": [],
        "why": "macOS metadata file that reveals directory structure of the web root.",
    },
    {
        "path": "/server-status",
        "name": "Apache server-status",
        "severity": "Medium",
        "severity_score": 10,
        "signatures": ["Apache Server Status", "Server Version"],
        "why": "Reveals active connections, server version, and request logs.",
    },
]

def check_sensitive_files(base_url: str) -> list[dict]:
    findings = []
    parsed  = urlparse(base_url)
    base    = f"{parsed.scheme}://{parsed.netloc}"

    for item in SENSITIVE_PATHS:
        target = urljoin(base, item["path"])
        try:
            resp = requests.get(target, timeout=6, allow_redirects=False,
                                headers={"User-Agent": "WebGuard-Scanner/1.0"})

            if resp.status_code != 200:
                continue

            body = resp.text.lower()

            # If we have signatures, at least one must match
            if item["signatures"]:
                matched = [s for s in item["signatures"] if s.lower() in body]
                if not matched:
                    continue
                evidence = f"HTTP 200 at {target} — matched signatures: {', '.join(matched)}"
            else:
                # No signatures = any 200 response is a finding
                evidence = f"HTTP 200 at {target} — file publicly accessible"

            findings.append({
                "type": f"Sensitive File Exposed: {item['name']}",
                "severity": item["severity"],
                "severity_score": item["severity_score"],
                "parameter": item["path"],
                "payload": "GET request (no payload needed)",
                "evidence": evidence,
                "fix": (
                    f"{item['why']}\n"
                    f"→ Remove this file from the web root, or block access via server config. "
                    f"Nginx: location ~ /{item['path'].strip('/')} {{ deny all; }}"
                ),
            })

        except requests.RequestException:
            pass

    return findings
