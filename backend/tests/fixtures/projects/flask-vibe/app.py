"""Vibe-coded Flask shop. Intentionally insecure fixture: do not run."""

import hashlib
import sqlite3
import subprocess

import requests
from flask import Flask, jsonify, request, session

from auth import issue_session_token
from config import ADMIN_PASSWORD, JWT_SECRET
from storage import load_cart, load_settings

app = Flask(__name__)
app.secret_key = JWT_SECRET


def get_db():
    return sqlite3.connect("shop.db")


@app.route("/users/<name>")
def user_by_name(name):
    cur = get_db().cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return jsonify(cur.fetchall())


@app.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    cur = get_db().cursor()
    cur.execute("DELETE FROM users WHERE id = {}".format(user_id))
    return "", 204


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/login", methods=["POST"])
def login():
    password = request.form["password"]
    digest = hashlib.md5(password.encode()).hexdigest()
    if digest == hashlib.md5(ADMIN_PASSWORD.encode()).hexdigest():
        session["token"] = issue_session_token()
        session["is_admin"] = True
    return jsonify(ok=True)


@app.route("/admin/export")
def admin_export():
    assert session.get("is_admin")
    return jsonify(load_settings(request.args.get("cfg", "")))


@app.route("/cart", methods=["POST"])
def cart():
    return jsonify(load_cart(request.data))


@app.route("/rates")
def rates():
    upstream = requests.get("https://rates.example.com/latest", verify=False)
    return upstream.text


@app.route("/weather")
def weather():
    return requests.get("http://weather.example.com/today").text


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
