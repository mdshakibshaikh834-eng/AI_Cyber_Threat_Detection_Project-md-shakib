from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3, os, json
from datetime import datetime
import joblib
import pandas as pd

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "instance", "cyber_monitor.db")
MODEL = os.path.join(BASE, "model", "cyber_threat_model.pkl")
METRICS = os.path.join(BASE, "model", "metrics.json")

app = Flask(__name__)
app.secret_key = "change-this-secret-before-production"
model = joblib.load(MODEL)
with open(METRICS, "r", encoding="utf-8") as f:
    MODEL_METRICS = json.load(f)

FEATURES = MODEL_METRICS["features"]

def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    conn = db()
    conn.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS alerts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        failed_logins REAL, requests_per_min REAL, unique_destinations REAL,
        bytes_out REAL, new_processes REAL, dns_queries REAL,
        port_events REAL, login_hour REAL,
        risk_score REAL, label TEXT, confidence REAL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )""")
    conn.commit()
    conn.close()

init_db()

def classify(values):
    X = pd.DataFrame([values], columns=FEATURES)
    p = model.predict_proba(X)[0]
    y = int(model.predict(X)[0])
    confidence = float(max(p))*100
    if y:
        label = "Potential Threat"
        level = "High"
    else:
        label = "Normal Activity"
        level = "Low"
    # Risk score is a UI indicator, not a security verdict.
    risk = min(100, round(confidence if y else (100-confidence), 1))
    return label, level, confidence, risk

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name","").strip()
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        if not name or not email or len(password) < 6:
            return render_template("register.html", error="Use a valid name/email and a password of at least 6 characters.")
        conn = db()
        try:
            conn.execute("INSERT INTO users(name,email,password_hash,created_at) VALUES(?,?,?,?)",
                         (name,email,generate_password_hash(password),datetime.now().isoformat(timespec="seconds")))
            conn.commit()
        except sqlite3.IntegrityError:
            conn.close()
            return render_template("register.html", error="Email already registered.")
        conn.close()
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email","").strip().lower()
        password = request.form.get("password","")
        conn = db()
        u = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        conn.close()
        if u and check_password_hash(u["password_hash"], password):
            session["user_id"] = u["id"]
            session["user_name"] = u["name"]
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="Invalid email or password.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session: return redirect(url_for("login"))
    conn = db()
    rows = conn.execute("SELECT * FROM alerts WHERE user_id=? ORDER BY id DESC LIMIT 10",
                        (session["user_id"],)).fetchall()
    conn.close()
    return render_template("dashboard.html", rows=rows, metrics=MODEL_METRICS)

@app.route("/detect")
def detect():
    if "user_id" not in session: return redirect(url_for("login"))
    return render_template("detect.html")

@app.route("/api/detect", methods=["POST"])
def api_detect():
    if "user_id" not in session:
        return jsonify({"error":"Login required"}), 401
    data = request.get_json(silent=True) or {}
    try:
        values = [float(data[k]) for k in FEATURES]
    except (KeyError, ValueError, TypeError):
        return jsonify({"error":"Invalid telemetry values"}), 400

    label, level, confidence, risk = classify(values)
    conn = db()
    conn.execute("""INSERT INTO alerts(
        user_id,failed_logins,requests_per_min,unique_destinations,bytes_out,
        new_processes,dns_queries,port_events,login_hour,risk_score,label,confidence,created_at
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
    (session["user_id"], *values, risk, label, confidence,
     datetime.now().isoformat(timespec="seconds")))
    conn.commit(); conn.close()

    if label == "Potential Threat":
        recommendation = "Review the event in your security workflow and verify the source using approved logs and monitoring tools."
    else:
        recommendation = "No elevated signal detected by this educational model. Continue normal monitoring."

    return jsonify({"label":label,"level":level,"confidence":round(confidence,1),
                    "risk_score":risk,"recommendation":recommendation})

@app.route("/history")
def history():
    if "user_id" not in session: return redirect(url_for("login"))
    conn = db()
    rows = conn.execute("SELECT * FROM alerts WHERE user_id=? ORDER BY id DESC",
                        (session["user_id"],)).fetchall()
    conn.close()
    return render_template("history.html", rows=rows)
@app.route("/")
def home():
    return render_template("index.html")

  

if __name__ == "_main_":
    app.run(host="0.0.0.0", port=5000)  
