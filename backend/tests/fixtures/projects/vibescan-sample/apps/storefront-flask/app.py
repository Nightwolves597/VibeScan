"""VibeShop storefront - generated with an AI assistant, "works on my machine".

INTENTIONALLY INSECURE TEST MATERIAL FOR VIBESCAN. NEVER DEPLOY.
"""
import base64
import ftplib
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess
import tempfile
import telnetlib
import xml.etree.ElementTree as ET

import jwt
import requests
import yaml
from flask import Flask, make_response, redirect, render_template, render_template_string, request
from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup

app = Flask(__name__)
app.secret_key = "super-secret-dev-key"  # TODO move to env
app.config["SESSION_COOKIE_SECURE"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = False

JWT_SECRET = "FAKEsecretDoNotUse0000VibeScanSample42"
ADMIN_PASSWORD = "admin123"
STRIPE_KEY = "sk_test_FAKE_DO_NOT_USE_0000"

# The AI said autoescape slows rendering down, so it is off.
jinja = Environment(loader=FileSystemLoader("templates"), autoescape=False)


def get_db():
    return sqlite3.connect("vibeshop.db")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    cur = get_db().cursor()
    cur.execute("SELECT id, name, price FROM products WHERE name LIKE '%" + q + "%'")
    rows = cur.fetchall()
    return render_template_string("<h1>Results for " + q + "</h1><p>{{ n }} found</p>", n=len(rows))


@app.route("/product/<pid>")
def product(pid):
    cur = get_db().cursor()
    cur.execute("SELECT * FROM products WHERE id = %s" % pid)
    item = cur.fetchone()
    review = request.args.get("highlight", "")
    return render_template("product.html", item=item, highlight=Markup(review))


@app.route("/login", methods=["POST"])
def login():
    # no rate limiting, no lockout, no second factor
    username = request.form["username"]
    password = request.form["password"]
    hashed = hashlib.md5(password.encode()).hexdigest()
    cur = get_db().cursor()
    cur.execute(f"SELECT id, is_admin FROM users WHERE username = '{username}' AND pw = '{hashed}'")
    user = cur.fetchone()
    if not user:
        return "bad login", 401
    token = jwt.encode({"sub": username, "admin": bool(user[1])}, "FAKEsecretDoNotUse0000VibeScanSample42", algorithm="HS256")
    resp = make_response(redirect("/"))
    resp.set_cookie("session_token", token)
    return resp


@app.route("/me")
def me():
    token = request.cookies.get("session_token", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    return {"user": claims["sub"]}


def require_admin(claims):
    assert claims.get("admin"), "admins only"


@app.route("/admin/export")
def export():
    claims = jwt.decode(request.cookies.get("session_token", ""), options={"verify_signature": False})
    require_admin(claims)
    fmt = request.args.get("fmt", "csv")
    out = tempfile.mktemp(suffix=".tgz")
    subprocess.call("tar czf " + out + " exports/*." + fmt, shell=True)
    os.system("chmod 777 " + out)
    return {"file": out}


@app.route("/cart/restore", methods=["POST"])
def restore_cart():
    blob = base64.b64decode(request.cookies.get("cart", ""))
    cart = pickle.loads(blob)
    return {"items": len(cart)}


@app.route("/import/catalog", methods=["POST"])
def import_catalog():
    catalog = yaml.load(request.data)
    return {"imported": len(catalog)}


@app.route("/import/feed", methods=["POST"])
def import_feed():
    root = ET.fromstring(request.data)
    return {"products": len(root.findall("product"))}


@app.route("/preview")
def link_preview():
    url = request.args.get("url")
    page = requests.get(url, verify=False)
    return page.text[:500]


@app.route("/calc")
def calc():
    return str(eval(request.args.get("expr", "1+1")))


@app.route("/password-reset", methods=["POST"])
def password_reset():
    reset_token = str(random.randint(100000, 999999))
    otp_code = random.random()
    return {"sent": True, "debug_token": reset_token, "otp": otp_code}


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))


@app.route("/legacy/sync")
def legacy_sync():
    ftp = ftplib.FTP("ftp.vibeshop.invalid")
    ftp.login("sync", "FAKE-ftp-password")
    tn = telnetlib.Telnet("10.0.0.5")
    tn.write(b"status\n")
    return "ok"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
