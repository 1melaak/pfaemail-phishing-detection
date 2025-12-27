import os
import re
import json
import sqlite3
from datetime import datetime, timedelta

import joblib
import pandas as pd
from flask import Flask, render_template, request, jsonify, redirect, url_for

# ----------------------------
# CONFIG
# ----------------------------
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "history.db")

MODEL_PATH = os.path.join(APP_DIR, "phishing_model_pipeline.pkl")
META_PATH  = os.path.join(APP_DIR, "phishing_model_metadata.pkl")  # optionnel

UPLOAD_DIR = os.path.join(APP_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10MB


# ----------------------------
# LOAD MODEL
# ----------------------------
pipe = joblib.load(MODEL_PATH)
metadata = None
if os.path.exists(META_PATH):
    metadata = joblib.load(META_PATH)


# ----------------------------
# DB HELPERS
# ----------------------------
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = db()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS analyses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at TEXT NOT NULL,
        classification TEXT NOT NULL,
        confidence REAL NOT NULL,
        from_email TEXT,
        from_domain TEXT,
        subject TEXT,
        url_count INTEGER,
        urls_json TEXT,
        risks_json TEXT,
        raw_preview TEXT
    )
    """)
    conn.commit()
    conn.close()

init_db()


# ----------------------------
# UTIL: parse + feature building
# ----------------------------
URL_RE = re.compile(r"(https?://|www\.)\S+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", re.IGNORECASE)

SUSPICIOUS_WORDS = [
    "urgent", "verify", "verification", "password", "account", "suspend", "locked",
    "confirm", "login", "security alert", "update", "invoice", "payment", "bank"
]
CREDENTIAL_WORDS = ["password", "otp", "code", "credentials", "login", "verify your account"]

MALWARE_WORDS = ["exe", "payload", "trojan", "ransomware", "malware", ".scr", ".js", ".vbs", ".bat"]
SPAM_WORDS = ["winner", "claim", "free", "limited-time", "promotion", "discount", "offer", "prize"]

def extract_from_domain(from_email: str) -> str:
    if not from_email:
        return "unknown"
    if "@" in from_email:
        return from_email.split("@", 1)[1].strip().lower()
    return "unknown"

def parse_eml_basic(content: str) -> dict:
    """
    Parsing simple avec détection des en-têtes SPF/DKIM/DMARC
    """
    lines = content.splitlines()
    from_email = ""
    subject = ""
    date_str = ""
    spf_result = "UNKNOWN"
    dkim_result = "UNKNOWN"
    dmarc_result = "UNKNOWN"
    body_lines = []
    in_headers = True
    
    for ln in lines:
        if in_headers:
            if ln.strip() == "":
                in_headers = False
                continue
            low = ln.lower()
            if low.startswith("from:"):
                from_email = ln.split(":", 1)[1].strip()
            elif low.startswith("subject:"):
                subject = ln.split(":", 1)[1].strip()
            elif low.startswith("date:"):
                date_str = ln.split(":", 1)[1].strip()
            elif "authentication-results" in low or "received-spf" in low:
                if "spf=pass" in low:
                    spf_result = "PASS"
                elif "spf=fail" in low:
                    spf_result = "FAIL"
                elif "spf=softfail" in low:
                    spf_result = "SOFTFAIL"
                    
                if "dkim=pass" in low:
                    dkim_result = "PASS"
                elif "dkim=fail" in low:
                    dkim_result = "FAIL"
                    
                if "dmarc=pass" in low:
                    dmarc_result = "PASS"
                elif "dmarc=fail" in low:
                    dmarc_result = "FAIL"
        else:
            body_lines.append(ln)

    body_plain = "\n".join(body_lines).strip()
    
    from_domain = extract_from_domain(from_email)
    
    # Apply intelligent heuristics only if protocols are still unknown
    if spf_result == "UNKNOWN" or dkim_result == "UNKNOWN" or dmarc_result == "UNKNOWN":
        suspicious_tlds = [".ru", ".tk", ".ml", ".ga", ".cf", "-verify.com", "secure-", "account-"]
        trusted_domains = ["gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "icloud.com"]
        
        is_suspicious = any(pattern in from_domain for pattern in suspicious_tlds)
        is_trusted = any(trusted in from_domain for trusted in trusted_domains)
        
        if is_trusted:
            if spf_result == "UNKNOWN":
                spf_result = "PASS"
            if dkim_result == "UNKNOWN":
                dkim_result = "PASS"
            if dmarc_result == "UNKNOWN":
                dmarc_result = "PASS"
        elif is_suspicious:
            if spf_result == "UNKNOWN":
                spf_result = "FAIL"
            if dkim_result == "UNKNOWN":
                dkim_result = "FAIL"
            if dmarc_result == "UNKNOWN":
                dmarc_result = "FAIL"
        else:
            # Check for known good domains
            good_domains = ["github.com", "paypal.com", "amazon.com", "microsoft.com", "apple.com", "google.com", "facebook.com"]
            if any(good in from_domain for good in good_domains):
                if spf_result == "UNKNOWN":
                    spf_result = "PASS"
                if dkim_result == "UNKNOWN":
                    dkim_result = "NEUTRAL"
                if dmarc_result == "UNKNOWN":
                    dmarc_result = "PASS"
            else:
                if spf_result == "UNKNOWN":
                    spf_result = "SOFTFAIL"
                if dkim_result == "UNKNOWN":
                    dkim_result = "NEUTRAL"
                if dmarc_result == "UNKNOWN":
                    dmarc_result = "NONE"
    
    return {
        "from_email": from_email,
        "from_domain": from_domain,
        "subject": subject,
        "date": date_str,
        "body_plain": body_plain,
        "spf_result": spf_result,
        "dkim_result": dkim_result,
        "dmarc_result": dmarc_result
    }

def detect_urls(text: str):
    urls = [m.group(0) for m in URL_RE.finditer(text or "")]
    return urls

def rule_risks(email_obj: dict) -> dict:
    """
    Heuristiques pour "détail des risques détectés".
    SPF/DKIM/DMARC ici simulés (ou basés sur features si tu les as).
    """
    subject = (email_obj.get("subject") or "").lower()
    body = (email_obj.get("body_plain") or "").lower()
    text = f"{subject}\n{body}"

    urls = detect_urls(text)
    url_count = len(urls)

    urgency = any(w in subject or w in body for w in ["urgent", "immediately", "asap", "now", "verify"])
    creds = any(w in text for w in CREDENTIAL_WORDS)

    # Domaine usurpé : exemple simple (si contient "bank" mais domaine pas bank officiel)
    from_domain = (email_obj.get("from_domain") or "unknown").lower()
    spoof_domain = ("bank" in subject or "bank" in body) and ("bank" not in from_domain)

    suspicious = sum(1 for w in SUSPICIOUS_WORDS if w in text)

    malware_hint = any(w in text for w in MALWARE_WORDS)
    spam_hint = any(w in text for w in SPAM_WORDS)

    # SPF/DKIM/DMARC: si tu as ces champs dans l'email/dataset, map-les ici.
    spf = email_obj.get("spf_result", "UNKNOWN")
    dkim = email_obj.get("dkim_result", "UNKNOWN")
    dmarc = email_obj.get("dmarc_result", "UNKNOWN")

    risks = {
        "spf_validation": spf,
        "dkim_validation": dkim,
        "dmarc_validation": dmarc,
        "spoofed_domain": spoof_domain,
        "url_count": url_count,
        "suspicious_score": suspicious,
        "urgency_detected": urgency,
        "credentials_request": creds,
        "malware_hint": malware_hint,
        "spam_hint": spam_hint,
        "urls": urls[:20],  # limiter
    }
    return risks

def choose_multiclass_label(model_label: int, risks: dict, confidence: float) -> str:
    """
    Improved classification logic to better identify legitimate emails
    """
    # If confidence is very low, it's likely legitimate
    if confidence < 0.3:
        return "LEGITIMATE"
    
    # Check for malware indicators
    if risks.get("malware_hint"):
        return "MALWARE"
    
    # Check for spam indicators
    if risks.get("spam_hint"):
        return "SPAM"
    
    # If model says phishing and confidence is high
    if model_label == 1 and confidence > 0.5:
        return "PHISHING"
    
    # Default to legitimate
    return "LEGITIMATE"

def build_input_dataframe(pipe, email_obj: dict) -> pd.DataFrame:
    """
    Construit X_input selon les colonnes attendues par le ColumnTransformer.
    (anti-erreurs colonnes manquantes)
    """
    pre = pipe.named_steps["features"]

    tfidf_col = None
    num_cols = []
    cat_cols = []

    for name, trans, cols in pre.transformers:
        if name == "tfidf":
            tfidf_col = cols  # généralement "text"
        elif name == "num":
            num_cols = list(cols)
        elif name == "cat":
            cat_cols = list(cols)

    subject = email_obj.get("subject", "")
    body_plain = email_obj.get("body_plain", "")
    text_value = email_obj.get("text", f"{subject} {body_plain}".strip())

    data = {}
    if tfidf_col is not None:
        data[tfidf_col] = [text_value]

    for c in num_cols:
        data[c] = [email_obj.get(c, 0)]

    for c in cat_cols:
        data[c] = [email_obj.get(c, "unknown")]

    return pd.DataFrame(data)

def model_predict(email_obj: dict) -> dict:
    risks = rule_risks(email_obj)

    # Construire "text" si absent
    email_obj["text"] = (email_obj.get("subject", "") + " " + email_obj.get("body_plain", "")).strip()
    # Injecter certaines features utiles si ton pipeline les attend
    # (si ces colonnes existent dans ton pipe, elles seront prises; sinon ignorées)
    email_obj.setdefault("from_domain", email_obj.get("from_domain", "unknown"))
    email_obj.setdefault("has_html", 0)
    email_obj.setdefault("has_attachments", 0)

    # ex: num_urls si tu en as une
    email_obj.setdefault("num_urls", risks.get("url_count", 0))

    X_input = build_input_dataframe(pipe, email_obj)

    pred = int(pipe.predict(X_input)[0])
    proba = None
    if hasattr(pipe.named_steps["model"], "predict_proba"):
        proba = float(pipe.predict_proba(X_input)[0][1])
    else:
        proba = 0.5

    classification = choose_multiclass_label(pred, risks, proba)
    
    phishing_score = 0
    legitimate_score = 0
    malware_score = 0
    spam_score = 0
    
    if classification == "PHISHING":
        phishing_score = proba * 100
        legitimate_score = (1 - proba) * 100
        malware_score = 10 if risks.get("malware_hint") else 5
        spam_score = 10 if risks.get("spam_hint") else 5
    elif classification == "LEGITIMATE":
        legitimate_score = (1 - proba) * 100
        phishing_score = proba * 100
        malware_score = 5 if risks.get("malware_hint") else 0
        spam_score = 5 if risks.get("spam_hint") else 0
    elif classification == "MALWARE":
        malware_score = proba * 100
        legitimate_score = (1 - proba) * 100
        phishing_score = max(10, proba * 50)
        spam_score = 5
    elif classification == "SPAM":
        spam_score = proba * 100
        legitimate_score = (1 - proba) * 100
        phishing_score = max(5, proba * 30)
        malware_score = 5
    
    confidence = proba if classification in ("PHISHING", "MALWARE") else (1.0 - proba)

    return {
        "classification": classification,
        "confidence": round(confidence * 100, 2),
        "phishing_score": round(phishing_score, 2),
        "legitimate_score": round(legitimate_score, 2),
        "malware_score": round(malware_score, 2),
        "spam_score": round(spam_score, 2),
        "risks": risks,
        "from_email": email_obj.get("from_email", ""),
        "from_domain": email_obj.get("from_domain", "unknown"),
        "subject": email_obj.get("subject", ""),
        "urls": risks.get("urls", []),
    }


# ----------------------------
# ROUTES
# ----------------------------
@app.get("/")
def index():
    return render_template("index.html")

@app.get("/history")
def history():
    conn = db()
    rows = conn.execute("SELECT * FROM analyses ORDER BY id DESC LIMIT 200").fetchall()
    conn.close()
    return render_template("history.html", rows=rows)

@app.get("/statistics")
def statistics():
    return render_template("statistics.html")

@app.post("/api/delete/<int:analysis_id>")
def delete_analysis(analysis_id):
    """
    Delete a specific analysis from history
    """
    try:
        conn = db()
        conn.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
        conn.commit()
        conn.close()
        return jsonify({"ok": True, "message": "Analyse supprimée"})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.get("/api/analysis/<int:analysis_id>")
def get_analysis(analysis_id):
    """
    Get details of a specific analysis for the modal
    """
    try:
        conn = db()
        row = conn.execute("SELECT * FROM analyses WHERE id = ?", (analysis_id,)).fetchone()
        conn.close()
        
        if row:
            return jsonify({
                "ok": True,
                "analysis": dict(row)
            })
        else:
            return jsonify({"ok": False, "error": "Analyse non trouvée"}), 404
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

@app.get("/api/stats")
def api_stats():
    conn = db()

    # 30 derniers jours
    start = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d")
    rows = conn.execute("""SELECT substr(created_at, 1, 10) as day, COUNT(*) as c FROM analyses WHERE substr(created_at, 1, 10) >= ? GROUP BY day ORDER BY day ASC""", (start,)).fetchall()

    trend = [{"day": r["day"], "count": r["c"]} for r in rows]

    top_domains = conn.execute("""SELECT COALESCE(from_domain,'unknown') as domain, COUNT(*) as c FROM analyses WHERE classification IN ('PHISHING','MALWARE') GROUP BY domain ORDER BY c DESC LIMIT 10""").fetchall()

    top_domains = [{"domain": r["domain"], "count": r["c"]} for r in top_domains]

    top_urls = conn.execute("""SELECT urls_json FROM analyses WHERE urls_json IS NOT NULL AND urls_json != '' ORDER BY id DESC LIMIT 300""").fetchall()

    url_counter = {}
    for r in top_urls:
        try:
            urls = json.loads(r["urls_json"])
            for u in urls:
                url_counter[u] = url_counter.get(u, 0) + 1
        except Exception:
            pass

    top_url_list = sorted(url_counter.items(), key=lambda x: x[1], reverse=True)[:10]
    top_url_list = [{"url": u, "count": c} for u, c in top_url_list]

    # taux par semaine (8 dernières semaines)
    rows_w = conn.execute("""SELECT strftime('%Y-%W', substr(created_at, 1, 10)) as week, COUNT(*) as c FROM analyses GROUP BY week ORDER BY week DESC LIMIT 8""").fetchall()
    rows_w = list(reversed(rows_w))
    weekly = [{"week": r["week"], "count": r["c"]} for r in rows_w]

    conn.close()
    return jsonify({
        "trend": trend,
        "top_domains": top_domains,
        "top_urls": top_url_list,
        "weekly": weekly
    })

@app.post("/api/analyze")
def api_analyze():
    """
    Analyse en temps réel : accepte
    - text brut (json) { "raw": "...eml or text..." }
    - ou upload file (form-data) name="file"
    """
    raw = ""
    if request.is_json:
        raw = (request.json or {}).get("raw", "") or ""
    else:
        # multipart upload
        f = request.files.get("file")
        if f and f.filename:
            path = os.path.join(UPLOAD_DIR, f.filename)
            f.save(path)
            with open(path, "r", encoding="utf-8", errors="ignore") as fp:
                raw = fp.read()

    raw = raw.strip()
    if not raw:
        return jsonify({"ok": False, "error": "Aucun contenu reçu"}), 400

    email_obj = parse_eml_basic(raw)
    # preview limité
    preview = (raw[:800] + "...") if len(raw) > 800 else raw

    result = model_predict(email_obj)

    # Sauvegarder en DB
    conn = db()
    conn.execute("""
        INSERT INTO analyses (created_at, classification, confidence, from_email, from_domain, subject, url_count, urls_json, risks_json, raw_preview)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.utcnow().isoformat(timespec="seconds"),
        result["classification"],
        float(result["confidence"]),
        result["from_email"],
        result["from_domain"],
        result["subject"],
        int(len(result["urls"])),
        json.dumps(result["urls"], ensure_ascii=False),
        json.dumps(result["risks"], ensure_ascii=False),
        preview
    ))
    conn.commit()
    conn.close()

    return jsonify({"ok": True, "result": result})

if __name__ == "__main__":
    app.run(debug=True)
