# Flask app that relies on the nginx proxy in front of it (VibeScan golden fixture). Never run it.
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/login", methods=["POST"])
def login():
    if request.form["password"] != "hunter2":
        return jsonify(error="bad credentials"), 401
    return jsonify(ok=True)


@app.route("/notes", methods=["POST"])
def create_note():
    return jsonify(saved=request.form.get("text")), 201
