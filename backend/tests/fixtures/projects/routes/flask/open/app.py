# Intentionally vulnerable Flask app written for VibeScan's golden fixtures. Never run it.
from flask import Flask, jsonify, request

app = Flask(__name__)
app.config["SESSION_COOKIE_HTTPONLY"] = False

USERS = {}


@app.route("/login", methods=["POST"])
def login():
    password = request.form["password"]
    user = USERS.get(request.form["email"])
    if user is None or user["password"] != password:
        return jsonify(error="bad credentials"), 401
    return jsonify(ok=True)


@app.route("/password-reset", methods=["POST"])
def password_reset():
    email = request.json.get("email")
    return jsonify(sent=email)


@app.route("/verify-otp", methods=["POST"])
def verify_otp():
    code = request.json.get("code")
    return jsonify(valid=bool(code))


@app.route("/notes", methods=["POST"])
def create_note():
    note = request.json.get("text")
    return jsonify(saved=note), 201


@app.route("/admin/users")
def admin_users():
    return jsonify(sorted(USERS))


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
