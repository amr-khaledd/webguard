from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_cors import CORS
import sqlite3, hashlib, os, uuid
from datetime import datetime
from scanner.sqli import check_sqli
from scanner.xss import check_xss
from scanner.headers import check_headers
from scanner.redirect import check_open_redirect
from scanner.sensitive import check_sensitive_files

app = Flask(__name__)
app.secret_key = os.urandom(24)
CORS(app)

DB = "webguard.db"

# ─── DB SETUP ───────────────────────────────────────────────────────────────

def init_db():
    con = sqlite3.connect(DB)
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            target_url TEXT NOT NULL,
            results TEXT NOT NULL,
            score INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)
    con.commit()
    con.close()

def get_db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con

# ─── AUTH ────────────────────────────────────────────────────────────────────

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        data = request.get_json()
        username = data.get("username","").strip()
        password = data.get("password","")
        if not username or not password:
            return jsonify({"error": "Username and password required"}), 400
        if len(password) < 6:
            return jsonify({"error": "Password must be at least 6 characters"}), 400
        try:
            con = get_db()
            con.execute("INSERT INTO users (username,password,created_at) VALUES (?,?,?)",
                        (username, hash_pw(password), datetime.now().isoformat()))
            con.commit()
            con.close()
            return jsonify({"message": "Account created successfully"})
        except sqlite3.IntegrityError:
            return jsonify({"error": "Username already taken"}), 409
    return render_template("auth.html", mode="register")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        data = request.get_json()
        username = data.get("username","").strip()
        password = data.get("password","")
        con = get_db()
        user = con.execute("SELECT * FROM users WHERE username=? AND password=?",
                           (username, hash_pw(password))).fetchone()
        con.close()
        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return jsonify({"message": "Login successful"})
        return jsonify({"error": "Invalid credentials"}), 401
    return render_template("auth.html", mode="login")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ─── SCAN ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template("index.html", username=session.get("username"))

@app.route("/scan", methods=["POST"])
def scan():
    if "user_id" not in session:
        return jsonify({"error": "Login required"}), 401

    data = request.get_json()
    url = data.get("url", "").strip()

    if not url:
        return jsonify({"error": "URL is required"}), 400
    if not url.startswith(("http://", "https://")):
        return jsonify({"error": "URL must start with http:// or https://"}), 400

    results = {}
    results["sqli"]      = check_sqli(url)
    results["xss"]       = check_xss(url)
    results["headers"]   = check_headers(url)
    results["redirect"]  = check_open_redirect(url)
    results["sensitive"] = check_sensitive_files(url)

    # score: start 100, deduct per finding
    score = 100
    for module, findings in results.items():
        score -= sum(f.get("severity_score", 0) for f in findings)
    score = max(0, score)

    import json
    scan_id = str(uuid.uuid4())
    con = get_db()
    con.execute("INSERT INTO scans (id,user_id,target_url,results,score,created_at) VALUES (?,?,?,?,?,?)",
                (scan_id, session["user_id"], url, json.dumps(results), score, datetime.now().isoformat()))
    con.commit()
    con.close()

    return jsonify({"scan_id": scan_id, "url": url, "results": results, "score": score})

@app.route("/history")
def history():
    if "user_id" not in session:
        return redirect(url_for("login"))
    con = get_db()
    scans = con.execute("SELECT id,target_url,score,created_at FROM scans WHERE user_id=? ORDER BY created_at DESC",
                        (session["user_id"],)).fetchall()
    con.close()
    return render_template("history.html", scans=scans, username=session.get("username"))

@app.route("/scan/<scan_id>")
def scan_detail(scan_id):
    if "user_id" not in session:
        return redirect(url_for("login"))
    import json
    con = get_db()
    scan = con.execute("SELECT * FROM scans WHERE id=? AND user_id=?",
                       (scan_id, session["user_id"])).fetchone()
    con.close()
    if not scan:
        return "Scan not found", 404
    results = json.loads(scan["results"])
    return render_template("detail.html", scan=scan, results=results, username=session.get("username"))

@app.route("/api/history")
def api_history():
    if "user_id" not in session:
        return jsonify({"error": "Login required"}), 401
    con = get_db()
    scans = con.execute("SELECT id,target_url,score,created_at FROM scans WHERE user_id=? ORDER BY created_at DESC LIMIT 10",
                        (session["user_id"],)).fetchall()
    con.close()
    return jsonify([dict(s) for s in scans])

if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
