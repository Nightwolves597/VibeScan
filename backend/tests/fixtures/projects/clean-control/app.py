"""Small Flask shop written carefully. Control fixture: must yield zero CRITICAL/HIGH. Do not run."""

import os
import sqlite3

import requests
from flask import Flask, abort, jsonify, request, session
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from auth import issue_session_token, verify_password

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "")
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
limiter = Limiter(get_remote_address, app=app)


def get_db():
    return sqlite3.connect(os.environ.get("DATABASE_PATH", "shop.db"))


@app.route("/users/<name>")
def user_by_name(name):
    if not session.get("token"):
        abort(401)
    cur = get_db().cursor()
    cur.execute("SELECT id, name FROM users WHERE name = ?", (name,))
    return jsonify(cur.fetchall())


@app.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    if not session.get("is_admin"):
        abort(403)
    cur = get_db().cursor()
    cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return "", 204


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    cur = get_db().cursor()
    cur.execute("SELECT password_hash, is_admin FROM users WHERE name = ?", (request.form["name"],))
    row = cur.fetchone()
    if row is None or not verify_password(request.form["password"], row[0]):
        abort(401)
    session["token"] = issue_session_token()
    session["is_admin"] = bool(row[1])
    return jsonify(ok=True)


@app.route("/rates")
def rates():
    upstream = requests.get("https://rates.example.com/latest", timeout=5)
    return upstream.text


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
