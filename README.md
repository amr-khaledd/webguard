<div align="center">

# 🛡️ WebGuard

### Web Vulnerability Scanner

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org)
[![REST API](https://img.shields.io/badge/REST-API-FF6C37?style=for-the-badge&logo=postman&logoColor=white)](https://restfulapi.net)
[![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)

A full-stack **web security scanning tool** that automatically detects common vulnerabilities in web applications.
Built as a backend-focused project demonstrating REST API design, database architecture, session auth, and offensive security fundamentals.

[Features](#-features) · [Tech Stack](#-tech-stack) · [API Reference](#-rest-api-reference) · [Setup](#-setup) · [Project Structure](#-project-structure)

</div>

---

## 🔍 What It Scans For

| Module | Vulnerability | Severity | Detection Method |
|--------|--------------|----------|-----------------|
| `sqli.py` | **SQL Injection** | 🔴 Critical | Error-based payload injection into URL parameters |
| `xss.py` | **Reflected XSS** | 🟠 High | Probe reflection check without HTML encoding |
| `headers.py` | **Missing Security Headers** | 🟡 Medium | HTTP response header audit (CSP, HSTS, X-Frame-Options...) |
| `redirect.py` | **Open Redirect** | 🟡 Medium | External domain injection into redirect parameters |
| `sensitive.py` | **Sensitive File Exposure** | 🔴 Critical | Probing common paths: `.env`, `.git`, `phpinfo.php`, `backup.sql` |

Each finding includes:
- **Severity level** (Critical / High / Medium / Low / Info)
- **Evidence** — what was found and where
- **Fix guidance** — exact code-level remediation steps
- **Severity score** — contributes to the overall 0–100 security score

---

## ✨ Features

- 🔐 **User Authentication** — register/login with SHA-256 hashed passwords + Flask session management
- 📡 **REST API Backend** — JSON-based `/scan` endpoint, clean route structure following REST principles
- 🗄️ **SQLite Database** — persistent scan history per user, no external DB setup needed
- 📊 **Security Scoring** — 0–100 score calculated by deducting points per severity level
- 📋 **Scan History** — every scan stored and viewable with full report detail
- 🛡️ **5 Scanner Modules** — modular architecture, each module independently detectable and extendable
- 🌐 **CORS Support** — cross-origin requests handled via `flask-cors`
- ⚡ **Async UX** — progress bar + live status while scan runs in background

---

## 🖥️ Tech Stack

### Backend
| Technology | Usage |
|------------|-------|
| **Python 3** | Core language |
| **Flask** | Web framework, routing, Jinja2 templating |
| **SQLite** | Relational database — users + scan history |
| **requests** | HTTP client for sending attack payloads |
| **flask-cors** | Cross-Origin Resource Sharing middleware |

### API Design
| Concept | Implementation |
|---------|---------------|
| **REST API** | JSON request/response, proper HTTP status codes (200, 400, 401, 409) |
| **Session Auth** | Flask server-side sessions with secret key |
| **Input Validation** | URL format checks, required field validation |
| **Error Handling** | Structured JSON error responses |

### Frontend
| Technology | Usage |
|------------|-------|
| **HTML5 + CSS3** | UI structure and dark-themed styling |
| **Vanilla JavaScript** | Fetch API, DOM manipulation, async/await |
| **Jinja2** | Server-side templating |

> **Why not FastAPI?** This project uses Flask for simplicity, but the REST API design follows the same principles as FastAPI — JSON body parsing, status codes, structured responses, and route separation. A FastAPI version would use `@app.get`, `@app.post`, Pydantic models for validation, and async handlers.

---

## 📡 REST API Reference

### `POST /scan`
Run a vulnerability scan against a target URL.

**Request**
```http
POST /scan
Content-Type: application/json
Cookie: session=<your_session>

{
  "url": "https://target-website.com"
}
```

**Response `200 OK`**
```json
{
  "scan_id": "3f2a1b4c-...",
  "url": "https://target-website.com",
  "score": 42,
  "results": {
    "sqli": [],
    "xss": [],
    "headers": [
      {
        "type": "Missing Header: Content-Security-Policy",
        "severity": "High",
        "severity_score": 15,
        "parameter": "HTTP Response Header",
        "payload": "N/A",
        "evidence": "Header 'Content-Security-Policy' not present in server response.",
        "fix": "Add: Content-Security-Policy: default-src 'self'; script-src 'self'"
      }
    ],
    "redirect": [],
    "sensitive": []
  }
}
```

**Error Responses**
```json
{ "error": "Login required" }           // 401 — not authenticated
{ "error": "URL is required" }          // 400 — missing body field
{ "error": "URL must start with http" } // 400 — invalid URL format
```

---

### `POST /register`
Create a new user account.

```http
POST /register
Content-Type: application/json

{ "username": "amr", "password": "mypassword" }
```

| Status | Meaning |
|--------|---------|
| `200` | Account created |
| `400` | Missing fields or password too short |
| `409` | Username already taken |

---

### `POST /login`
Authenticate and start a session.

```http
POST /login
Content-Type: application/json

{ "username": "amr", "password": "mypassword" }
```

---

### `GET /api/history`
Get last 10 scans for the logged-in user.

```http
GET /api/history
Cookie: session=<your_session>
```

**Response**
```json
[
  {
    "id": "3f2a1b4c-...",
    "target_url": "https://example.com",
    "score": 42,
    "created_at": "2025-06-12T14:30:00"
  }
]
```

---

## ⚙️ Setup

### Requirements
- Python 3.8+
- pip

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/webguard.git
cd webguard
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate:
```bash
# Windows
venv\Scripts\activate

# Mac / Linux
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the app

```bash
python app.py
```

Open **http://localhost:5000** in your browser.

### 5. First steps

1. Click **Register** → create your account
2. Log in
3. Enter any URL you own or have permission to test
4. Click **▶ SCAN**
5. View findings by module with severity, evidence, and fix guidance
6. Click **History** to revisit past scans

---

## 📁 Project Structure

```
webguard/
│
├── app.py                  ← Flask app: routes, auth, DB init, scan orchestration
├── requirements.txt        ← Python dependencies
├── webguard.db             ← SQLite DB (auto-created on first run)
│
├── scanner/                ← Vulnerability detection modules
│   ├── __init__.py
│   ├── sqli.py             ← SQL Injection: error-based payload injection
│   ├── xss.py              ← XSS: reflected probe detection
│   ├── headers.py          ← Security headers: HTTP response audit
│   ├── redirect.py         ← Open Redirect: external domain injection
│   └── sensitive.py        ← Sensitive files: path probing
│
└── templates/              ← Jinja2 HTML templates
    ├── auth.html           ← Login / Register
    ├── index.html          ← Main scanner UI
    ├── history.html        ← Scan history table
    └── detail.html         ← Full scan report
```

---

## 🏗️ Architecture Overview

```
Browser (JS fetch)
       │
       ▼
Flask Routes (app.py)
  ├── /register  POST → validate → hash pw → INSERT users
  ├── /login     POST → verify hash → set session
  ├── /scan      POST → run 5 scanners → compute score → INSERT scans
  ├── /history   GET  → SELECT scans WHERE user_id = session
  └── /scan/:id  GET  → SELECT scan + render report
       │
       ▼
Scanner Modules (scanner/)
  Each module:  URL → HTTP request(s) → analyze response → return findings[]
       │
       ▼
SQLite Database
  ├── users  (id, username, password_hash, created_at)
  └── scans  (id, user_id, target_url, results_json, score, created_at)
```

---

## 🔒 Security Notes on the Scanner Itself

| Concern | How it's handled |
|---------|-----------------|
| Password storage | SHA-256 hash — never stored in plaintext |
| SQL injection in the app itself | Parameterized queries (`?` placeholders) used throughout |
| Session security | Flask secret key; sessions expire on logout |
| Scan authorization | Scans are tied to `user_id` — users can only view their own scans |

---

## 🚀 Future Improvements

- [ ] Migrate to **FastAPI** with Pydantic request validation and async scanning
- [ ] Add **JWT authentication** instead of session cookies
- [ ] **PostgreSQL** support for production deployments
- [ ] Async concurrent scanning with `asyncio` + `httpx`
- [ ] PDF export for scan reports
- [ ] Rate limiting per user (prevent abuse)
- [ ] Docker support for easy deployment

---

## 📚 What I Learned Building This

- Designing a **REST API** from scratch — routes, status codes, JSON responses
- How **SQL injection**, **XSS**, and **open redirect** attacks actually work at the HTTP level
- **Session-based authentication** flow — login, session storage, protected routes
- **SQLite** schema design and parameterized queries
- Modular Python backend architecture — separation of concerns between routes and scanner logic
- How real vulnerability scanners (Nikto, OWASP ZAP) detect issues programmatically

---

## ⚠️ Legal Disclaimer

> Only scan websites you **own** or have **explicit written permission** to test.
> Unauthorized scanning is illegal under computer crime laws in most countries (e.g. CFAA in the US, Computer Misuse Act in the UK).
> This tool is for **educational and authorized security testing purposes only**.
> The author takes no responsibility for misuse.

---

## 👤 Author

**AMR** — Computer Science Student, Sinai University
Passionate about web application security, bug bounty hunting, and backend development.

---

<div align="center">
⭐ If this project helped you, consider starring it on GitHub!
</div>
