from datetime import datetime, timedelta

from flask import Blueprint, jsonify, redirect, render_template, request, session, url_for

from portal.app.models import User, db
from portal.app.security_modes import is_vulnerable
from portal.app.services.audit import record_event
from portal.app.services.auth import current_user


bp = Blueprint("auth", __name__)


@bp.route("/")
def index():
    if current_user():
        return redirect(url_for("lab.dashboard"))
    return redirect(url_for("auth.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", vulnerable=is_vulnerable())

    username = request.form.get("username") or (request.json or {}).get("username")
    password = request.form.get("password") or (request.json or {}).get("password")
    user = User.query.filter_by(username=username).first()

    if not user:
        record_event("auth.failure", username, {"reason": "unknown user"}, alert=True)
        if is_vulnerable():
            # A07: username enumeration leaks whether the account exists.
            return "Usuario nao encontrado", 401
        return "Credenciais invalidas", 401

    if not user.active:
        record_event("auth.failure", username, {"reason": "inactive account"}, alert=True)
        return "Usuario bloqueado", 403

    if user.locked_until and user.locked_until > datetime.utcnow():
        return "Conta temporariamente bloqueada", 423

    if not user.check_password(password or ""):
        user.failed_attempts += 1
        if not is_vulnerable() and user.failed_attempts >= 5:
            user.locked_until = datetime.utcnow() + timedelta(minutes=10)
        db.session.commit()
        record_event("auth.failure", username, {"reason": "bad password", "failed_attempts": user.failed_attempts}, alert=True)
        if is_vulnerable():
            return "Senha incorreta para usuario existente", 401
        return "Credenciais invalidas", 401

    user.failed_attempts = 0
    user.locked_until = None
    db.session.commit()
    session["user_id"] = user.id
    record_event("auth.success", user.username, {"role": user.role}, alert=False)
    if request.is_json:
        return jsonify({"status": "ok", "username": user.username, "role": user.role})
    return redirect(url_for("lab.dashboard"))


@bp.route("/logout", methods=["GET", "POST"])
def logout():
    user = current_user()
    if is_vulnerable():
        # A07: vulnerable mode pretends to log out but leaves the server session alive.
        record_event("auth.logout_weak", user.username if user else None, {"session_cleared": False})
        return jsonify({"status": "logout called", "session_cleared": False})
    session.clear()
    record_event("auth.logout", user.username if user else None, {"session_cleared": True})
    return jsonify({"status": "ok", "session_cleared": True})


@bp.route("/api/register", methods=["POST"])
def api_register():
    payload = request.get_json(silent=True) or {}
    username = payload.get("username", "novo_aluno")
    password = payload.get("password", "")
    preview = bool(payload.get("preview", False))

    weak = len(password) < 10 or password.islower() or password.isalpha()
    if is_vulnerable():
        # A07: weak password policy accepts trivial passwords in the demo flow.
        accepted = True
    else:
        accepted = not weak

    if not accepted:
        return jsonify({"accepted": False, "reason": "password policy rejected weak password"}), 400
    if preview:
        return jsonify({"accepted": True, "preview": True, "username": username})

    user = User(username=username, role="aluno", email=f"{username}@example.local", classroom="turma-a", active=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return jsonify({"accepted": True, "username": username}), 201

