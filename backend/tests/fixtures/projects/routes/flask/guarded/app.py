# Flask app with every guard and limiter form, written for VibeScan's golden fixtures.
from flask import Flask, jsonify, request
from flask_jwt_extended import JWTManager, jwt_required
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager, login_required, login_user
from flask_wtf.csrf import CSRFProtect

from .admin import admin_bp

app = Flask(__name__)
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_HTTPONLY"] = True
login_manager = LoginManager(app)
jwt = JWTManager(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day", "50 per hour"])

app.register_blueprint(admin_bp, url_prefix="/admin")


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    user = find_user(request.form["email"])
    if user is None or not user.check_password(request.form["password"]):
        return jsonify(error="bad credentials"), 401
    login_user(user)
    return jsonify(ok=True)


@app.route("/password-reset", methods=["POST"])
@limiter.limit("3 per hour")
def password_reset():
    return jsonify(sent=request.form.get("email"))


@app.route("/verify-otp", methods=["POST"])
@limiter.limit("5 per minute")
@login_required
def verify_otp():
    return jsonify(valid=bool(request.form.get("code")))


@app.route("/notes", methods=["POST"])
@login_required
def create_note():
    return jsonify(saved=request.form.get("text")), 201


@app.route("/api/orders", methods=["DELETE"])
@jwt_required()
def delete_orders():
    return jsonify(deleted=True)


@app.route("/health")
@limiter.exempt
def health():
    return jsonify(status="ok")


def find_user(email):
    return None
