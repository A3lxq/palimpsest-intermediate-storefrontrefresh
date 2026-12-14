#!/usr/bin/env python3
"""Palimpsest Retail -- Build Three: The Storefront Refresh. Flask app,
flags substituted in from the environment at startup via
flags/generate_flags.py (copied in alongside this file by the
Dockerfile). Backed by a small SQLite database seeded at startup.

Cumulative design note: flags 1-3 are an UNDOCUMENTED refresher of
Build One (info disclosure, IDOR) and Build Two (SQL injection, path
traversal) -- same bug classes, new context, never mentioned in this
box's own README/STORY. Flags 4-6 are this tier's new, documented
content: XSS, CSRF, and clickjacking (missing anti-framing header).
Flags 7-10 are the SSH foothold and privesc, same shape as every
other box."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from flask import Flask, Response, abort, redirect, render_template, request

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)


def flag(n: int) -> str:
    return flag_for(n, CTF_SECRET)


LEGACY_ROOT = Path("/srv/legacy").resolve()
RECEIPTS_ROOT = Path("/app/receipts").resolve()
DB_PATH = "/app/data/palimpsest.db"

ADMIN_TOKEN = "internal-review-admin-9f2c"  # fixed per-deployment -- leaked via the IDOR refresher (flag 2)
SVC_PASSWORD = os.environ.get("SVC_PASSWORD", "changeme")

app = Flask(__name__)

_bot_result = {"value": None}


def init_db():
    import sqlite3

    Path("/app/data").mkdir(parents=True, exist_ok=True)
    Path("/app/receipts").mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;
        DROP TABLE IF EXISTS receipts;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, notes TEXT, email TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT);
        CREATE TABLE reviews (id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, body TEXT);
        CREATE TABLE receipts (id INTEGER PRIMARY KEY, label TEXT, path TEXT);
        """
    )
    conn.execute(
        "INSERT INTO users VALUES (1, 'shopper42', 'Just a normal customer account.', 'shopper42@example.com')"
    )
    conn.execute(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        (
            2,
            "internal-ops",
            (
                f"Internal account, not a real customer. admin_token={ADMIN_TOKEN}. "
                f"SSH ops account: refresh_svc / {SVC_PASSWORD}. Flag: {flag(2)}"
            ),
            "ops@palimpsest.example",
        ),
    )
    conn.execute("INSERT INTO products VALUES (1, 'Driftwood Desk Lamp v3', '29.00')")
    conn.execute("INSERT INTO products VALUES (2, 'Palimpsest Tote Bag v3', '15.00')")
    conn.execute(
        "INSERT INTO receipts VALUES (501, 'Q3 vendor invoice (internal)', '/app/data/vendor_notes.txt')"
    )
    conn.commit()
    conn.close()


init_db()
Path("/app/data/vendor_notes.txt").write_text(
    f"Vendor invoice archive migration note -- not customer-facing.\nFlag: {flag(3)}\n"
)


def db():
    import sqlite3

    return sqlite3.connect(DB_PATH)


def is_admin(req) -> bool:
    return req.cookies.get("admin_token") == ADMIN_TOKEN


@app.route("/")
def index():
    conn = db()
    products = conn.execute("SELECT id, name, price FROM products").fetchall()
    conn.close()
    return render_template("index.html", products=products)


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /legacy/\n", mimetype="text/plain")


# --- Undocumented refresher: info disclosure (flag 1) ----------------------
@app.route("/legacy/<path:filepath>")
def legacy(filepath):
    target = (LEGACY_ROOT / filepath).resolve()
    if LEGACY_ROOT not in target.parents and target != LEGACY_ROOT:
        abort(403)
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


# --- Undocumented refresher: IDOR (flag 2) ----------------------------------
@app.route("/api/profile/<int:user_id>")
def profile(user_id):
    conn = db()
    row = conn.execute("SELECT id, username, notes, email FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if row is None:
        abort(404)
    # No check that the caller IS this user -- same bug class as Build
    # One/Two's own unauthenticated object lookups, never actually fixed.
    return {"id": row[0], "username": row[1], "notes": row[2], "email": row[3]}


# --- Undocumented refresher: SQLi (leaks a path) chained into path
# --- traversal to read it (flag 3) -----------------------------------------
@app.route("/search-receipts")
def search_receipts():
    q = request.args.get("q", "")
    conn = db()
    query = f"SELECT id, label, path FROM receipts WHERE label LIKE '%{q}%'"
    try:
        rows = conn.execute(query).fetchall()
    except Exception as exc:  # noqa: BLE001
        conn.close()
        return render_template("search.html", q=q, rows=[], error=str(exc)), 400
    conn.close()
    return render_template("search.html", q=q, rows=rows, error=None)


@app.route("/download")
def download():
    filename = request.args.get("file", "")
    if not filename:
        return render_template("download.html")
    # Intended to only serve files inside RECEIPTS_ROOT -- no
    # sanitization of '..' or absolute paths, resolves wherever the
    # caller points it, same unfixed bug class as Build Two's invoice
    # feature.
    target = Path(filename)
    if not target.is_absolute():
        target = (RECEIPTS_ROOT / filename).resolve()
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


# --- New: stored XSS (flag 4) ----------------------------------------------
@app.route("/product/<int:product_id>")
def product(product_id):
    conn = db()
    reviews = conn.execute(
        "SELECT author, body FROM reviews WHERE product_id = ?", (product_id,)
    ).fetchall()
    conn.close()
    admin_secret_div = ""
    if is_admin(request):
        admin_secret_div = f'<div id="admin-secret" style="display:none">{flag(4)}</div>'
    return render_template(
        "product.html", product_id=product_id, reviews=reviews, admin_secret_div=admin_secret_div
    )


@app.route("/product/<int:product_id>/review", methods=["POST"])
def submit_review(product_id):
    author = request.form.get("author", "anonymous")
    body = request.form.get("body", "")
    conn = db()
    conn.execute(
        "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)", (product_id, author, body)
    )
    conn.commit()
    conn.close()
    return redirect(f"/product/{product_id}")


@app.route("/admin/run-review-bot", methods=["POST"])
def run_review_bot():
    if not is_admin(request):
        abort(403)
    product_id = request.form.get("product_id", "1")
    url = f"http://127.0.0.1:5000/product/{product_id}"
    try:
        out = subprocess.run(
            ["node", "/opt/bot/run_bot.js", url, ADMIN_TOKEN],
            capture_output=True,
            text=True,
            timeout=15,
        )
        result = out.stdout.strip()
        if result:
            _bot_result["value"] = result
        return {"ok": True, "bot_stderr": out.stderr[-500:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 500


@app.route("/admin/bot-result")
def bot_result():
    if not is_admin(request):
        abort(403)
    return {"exfiltrated": _bot_result["value"]}


# --- New: CSRF via a state-changing GET with no token/origin check
# --- (flag 5) ---------------------------------------------------------------
@app.route("/account/update-contact")
def update_contact():
    new_email = request.args.get("email")
    if not new_email:
        return render_template("account.html")
    conn = db()
    conn.execute("UPDATE users SET email = ? WHERE id = 1", (new_email,))
    conn.commit()
    conn.close()
    # No CSRF token, no Origin/Referer check, state changed on a bare
    # GET -- the bug itself. The flag confirms the change actually
    # went through, exactly as a genuine forged cross-site request
    # (an <img src> or auto-submitting link) would have achieved.
    return {"updated": True, "new_email": new_email, "flag": flag(5)}


# --- New: clickjacking -- missing X-Frame-Options/CSP frame-ancestors
# --- on a sensitive admin action (flag 6) -----------------------------------
@app.route("/admin/approve-migration")
def approve_migration():
    if not is_admin(request):
        abort(403)
    # Deliberately no X-Frame-Options / CSP frame-ancestors set here
    # (or anywhere in this app) -- this response is fully frameable,
    # which is the bug: a disguised overlay on an attacker page could
    # trick an authenticated admin into "approving" this with a single
    # misplaced click.
    return render_template("approve.html", flag6=flag(6))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
