# Admin blueprint guarded by a before_request hook (VibeScan golden fixture).
from flask import Blueprint, abort, jsonify, session

admin_bp = Blueprint("admin", __name__)


@admin_bp.before_request
def require_admin():
    if not session.get("is_admin"):
        abort(403)


@admin_bp.route("/users")
def users():
    return jsonify([])


@admin_bp.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    return jsonify(deleted=user_id)
