from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta

import yaml
from flask import Blueprint, Response, jsonify, make_response, render_template, request
from markupsafe import escape
from sqlalchemy import or_, text

from portal.app.models import Approval, Comment, Document, EventLog, ResetToken, UploadRecord, User, db
from portal.app.security_modes import is_vulnerable, mode_label
from portal.app.services.audit import record_event
from portal.app.services.auth import current_user, login_required


bp = Blueprint("lab", __name__)


def _doc_dict(doc: Document) -> dict:
    return {
        "id": doc.id,
        "user_id": doc.user_id,
        "owner": doc.owner.username,
        "classroom": doc.classroom,
        "title": doc.title,
        "body": doc.body,
        "sensitivity": doc.sensitivity,
    }


def _json_checksum(data: dict) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@bp.route("/health")
def health():
    return jsonify({"status": "ok", "mode": mode_label(), "timestamp": datetime.utcnow().isoformat() + "Z"})


@bp.route("/api/mode")
def api_mode():
    return jsonify({"mode": mode_label(), "vulnerable": is_vulnerable()})


@bp.route("/api/lab/users")
def api_lab_users():
    users = User.query.order_by(User.id).all()
    return jsonify(
        {
            "users": [
                {
                    "id": user.id,
                    "username": user.username,
                    "role": user.role,
                    "classroom": user.classroom,
                    "active": user.active,
                }
                for user in users
            ]
        }
    )


@bp.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    docs = Document.query.filter_by(user_id=user.id).all()
    return render_template("dashboard.html", user=user, docs=docs, vulnerable=is_vulnerable())


@bp.route("/documents")
@login_required
def documents_page():
    user = current_user()
    docs = Document.query.filter_by(user_id=user.id).all()
    return render_template("documents.html", user=user, docs=docs)


@bp.route("/api/documents")
@login_required
def api_documents():
    user = current_user()
    requested_user_id = request.args.get("user_id", type=int)

    if is_vulnerable():
        # A01: trusts a client-controlled user_id and leaks another user's documents.
        query_user_id = requested_user_id or user.id
        docs = Document.query.filter_by(user_id=query_user_id).all()
        return jsonify({"documents": [_doc_dict(doc) for doc in docs], "authorization": "client user_id trusted"})

    if user.role == "admin":
        docs = Document.query.all() if requested_user_id is None else Document.query.filter_by(user_id=requested_user_id).all()
        return jsonify({"documents": [_doc_dict(doc) for doc in docs], "authorization": "admin"})
    if user.role == "professor":
        docs = Document.query.filter_by(classroom=user.classroom).all()
        return jsonify({"documents": [_doc_dict(doc) for doc in docs], "authorization": "classroom"})
    if requested_user_id and requested_user_id != user.id:
        record_event("authorization.denied", user.username, {"resource": "documents", "requested_user_id": requested_user_id}, alert=True)
        return jsonify({"error": "forbidden"}), 403
    docs = Document.query.filter_by(user_id=user.id).all()
    return jsonify({"documents": [_doc_dict(doc) for doc in docs], "authorization": "owner"})


@bp.route("/admin")
@login_required
def admin_panel():
    user = current_user()
    if is_vulnerable():
        # A01: missing server-side RBAC on an administrative route.
        return render_template("admin.html", user=user, vulnerable=True), 200
    if user.role != "admin":
        record_event("authorization.denied", user.username, {"resource": "admin"}, alert=True)
        return jsonify({"error": "forbidden"}), 403
    return render_template("admin.html", user=user, vulnerable=False), 200


@bp.route("/api/profile/role", methods=["POST"])
@login_required
def api_profile_role():
    user = current_user()
    payload = request.get_json(silent=True) or {}
    target_id = int(payload.get("user_id", user.id))
    requested_role = payload.get("role", user.role)
    preview = bool(payload.get("preview", False))

    if is_vulnerable():
        # A01: role assignment trusts the client instead of server-side authorization.
        if not preview:
            target = User.query.get_or_404(target_id)
            target.role = requested_role
            db.session.commit()
        record_event("profile.role_change", user.username, {"target_id": target_id, "role": requested_role, "preview": preview})
        return jsonify({"allowed": True, "changed": not preview, "reason": "client supplied role accepted"})

    if user.role != "admin":
        record_event("authorization.denied", user.username, {"resource": "profile.role", "target_id": target_id}, alert=True)
        return jsonify({"allowed": False, "error": "forbidden"}), 403
    if not preview:
        target = User.query.get_or_404(target_id)
        target.role = requested_role
        db.session.commit()
    record_event("profile.role_change", user.username, {"target_id": target_id, "role": requested_role, "preview": preview})
    return jsonify({"allowed": True, "changed": not preview})


@bp.route("/api/profile/email", methods=["POST"])
@login_required
def api_profile_email():
    user = current_user()
    payload = request.get_json(silent=True) or {}
    new_email = payload.get("email", user.email)
    preview = bool(payload.get("preview", False))

    if is_vulnerable():
        # A06: critical email change happens without confirmation of possession.
        if not preview:
            user.email = new_email
            db.session.commit()
        record_event("profile.email_change", user.username, {"email": new_email, "preview": preview})
        return jsonify({"changed": not preview, "confirmation_required": False})

    if payload.get("confirmation_code") != "LAB-CONFIRM-2025":
        record_event("profile.email_change", user.username, {"email": new_email, "confirmed": False, "preview": preview}, alert=True)
        return jsonify({"changed": False, "error": "confirmation required"}), 400
    if not preview:
        user.email = new_email
        db.session.commit()
    record_event("profile.email_change", user.username, {"email": new_email, "confirmed": True, "preview": preview})
    return jsonify({"changed": not preview, "confirmation_required": True})


@bp.route("/api/a02/debug-status")
def api_a02_debug_status():
    return jsonify({"debug": is_vulnerable(), "mode": mode_label(), "template_auto_reload": is_vulnerable()})


@bp.route("/config/dev-config.json")
def exposed_config():
    if not is_vulnerable():
        return jsonify({"error": "forbidden"}), 403
    # A02/A04: fictitious local-only secret exposed for classroom demonstration.
    return jsonify({"database": "sqlite:///instance/lab.db", "fake_secret": "LAB_FAKE_SECRET_DO_NOT_USE", "debug": True})


@bp.route("/public-bucket/<path:name>")
def public_bucket(name: str):
    if not is_vulnerable():
        return jsonify({"error": "bucket access restricted"}), 403
    return jsonify({"bucket": "public-demo", "name": name, "content": "Arquivo ficticio exposto apenas no laboratorio local."})


@bp.route("/api/a03/supply-chain")
def api_a03_supply_chain():
    if is_vulnerable():
        return jsonify(
            {
                "requirements": ["Flask", "requests>=2.0", "local-unsafe-demo-package"],
                "lockfile_present": False,
                "sbom_present": False,
                "local_package_signed": False,
                "pipeline_integrity_check": False,
                "risk": "unpinned dependencies and unsigned local package",
            }
        )
    return jsonify(
        {
            "requirements": ["Flask==3.0.3", "requests==2.32.3", "PyYAML==6.0.2"],
            "lockfile_present": True,
            "sbom_present": True,
            "local_package_signed": True,
            "pipeline_integrity_check": True,
            "risk": "mitigated by pinning, SBOM and integrity checks",
        }
    )


@bp.route("/api/a04/crypto-state")
def api_a04_crypto_state():
    emit_log = request.args.get("emit_log") == "true"
    if is_vulnerable():
        state = {
            "password_storage": "plaintext-demo-password",
            "hash_algorithm": "md5",
            "secret_location": "portal/app/config/vulnerable_secrets.json",
            "token_in_log": True,
            "session_cookie": {"httponly": False, "secure": False, "samesite": None},
            "transport": "http-local-demo",
        }
    else:
        state = {
            "password_storage": "werkzeug-scrypt-hash",
            "hash_algorithm": "scrypt",
            "secret_location": "environment variable",
            "token_in_log": False,
            "session_cookie": {"httponly": True, "secure": True, "samesite": "Lax"},
            "transport": "https-ready; local lab may terminate TLS upstream",
        }
    if emit_log:
        record_event("crypto.demo_token", "system", {"token": "LAB_FAKE_TOKEN_12345", "secret": "LAB_FAKE_SECRET_DO_NOT_USE"})
    return jsonify(state)


@bp.route("/api/a04/cookie-demo")
def api_a04_cookie_demo():
    response = make_response(jsonify({"mode": mode_label(), "cookie": "lab_demo_session"}))
    if is_vulnerable():
        # A04/A07: demonstration cookie lacks security attributes.
        response.set_cookie("lab_demo_session", "demo-vulnerable", httponly=False, secure=False)
    else:
        response.set_cookie("lab_demo_session", "demo-fixed", httponly=True, secure=True, samesite="Lax")
    return response


@bp.route("/search")
@login_required
def search_page():
    q = request.args.get("q", "")
    return render_template("search.html", q=q, results=_search_documents(q), vulnerable=is_vulnerable())


@bp.route("/api/search")
@login_required
def api_search():
    q = request.args.get("q", "")
    try:
        docs = _search_documents(q)
    except Exception as exc:
        if is_vulnerable():
            return jsonify({"error": str(exc), "query": q}), 500
        return jsonify({"error": "invalid search"}), 400
    return jsonify({"query": q, "count": len(docs), "documents": docs})


def _search_documents(q: str) -> list[dict]:
    if is_vulnerable():
        # A05: vulnerable dynamic SQL concatenates user input.
        sql = f"SELECT id, user_id, title, body, sensitivity FROM document WHERE title LIKE '%{q}%' OR body LIKE '%{q}%'"
        rows = db.session.execute(text(sql)).mappings().all()
        return [dict(row) for row in rows]
    like = f"%{q}%"
    docs = Document.query.filter(or_(Document.title.ilike(like), Document.body.ilike(like))).all()
    return [_doc_dict(doc) for doc in docs]


@bp.route("/comments", methods=["GET", "POST"])
@login_required
def comments_page():
    user = current_user()
    if request.method == "POST":
        body = request.form.get("body", "")
        stored_body = body if is_vulnerable() else str(escape(body))
        db.session.add(Comment(user_id=user.id, body=stored_body))
        db.session.commit()
        record_event("comment.create", user.username, {"length": len(body)})
    comments = Comment.query.order_by(Comment.id.desc()).limit(10).all()
    return render_template("comments.html", comments=comments, vulnerable=is_vulnerable())


@bp.route("/api/comments", methods=["GET", "POST"])
@login_required
def api_comments():
    user = current_user()
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        body = payload.get("body", "")
        stored_body = body if is_vulnerable() else str(escape(body))
        db.session.add(Comment(user_id=user.id, body=stored_body))
        db.session.commit()
        return jsonify({"stored": stored_body, "reflected_raw": is_vulnerable()}), 201
    comments = Comment.query.order_by(Comment.id.desc()).limit(10).all()
    return jsonify({"comments": [{"id": c.id, "body": c.body, "author": c.author.username} for c in comments]})


@bp.route("/api/password-reset/request", methods=["POST"])
def api_password_reset_request():
    payload = request.get_json(silent=True) or {}
    username = payload.get("username", "")
    user = User.query.filter_by(username=username).first()

    if is_vulnerable():
        # A06/A07: predictable reset token for a known username.
        token = f"reset-{username}-2025"
    else:
        token = secrets.token_urlsafe(32)

    if user:
        db.session.add(
            ResetToken(
                username=username,
                token=token,
                expires_at=datetime.utcnow() + timedelta(minutes=15),
                used=False,
            )
        )
        db.session.commit()
    record_event("password.reset_request", username, {"token": token})
    return jsonify({"status": "created", "token": token, "lab_notice": "Token ficticio exposto para fins didaticos."})


@bp.route("/api/password-reset/confirm", methods=["POST"])
def api_password_reset_confirm():
    payload = request.get_json(silent=True) or {}
    username = payload.get("username", "")
    token = payload.get("token", "")
    new_password = payload.get("new_password", "NovaSenha123!")
    preview = bool(payload.get("preview", False))

    if is_vulnerable():
        accepted = token == f"reset-{username}-2025"
        if not accepted:
            return jsonify({"accepted": False, "reason": "token invalid"}), 400
        if not preview:
            user = User.query.filter_by(username=username).first_or_404()
            user.set_password(new_password)
            db.session.commit()
        record_event("password.reset_confirm", username, {"token": token, "preview": preview})
        return jsonify({"accepted": True, "token_reusable": True, "preview": preview})

    reset = ResetToken.query.filter_by(username=username, token=token, used=False).first()
    if not reset or reset.expires_at < datetime.utcnow():
        record_event("password.reset_confirm", username, {"token": token, "accepted": False}, alert=True)
        return jsonify({"accepted": False, "reason": "token invalid or expired"}), 400
    if not preview:
        user = User.query.filter_by(username=username).first_or_404()
        user.set_password(new_password)
        reset.used = True
        db.session.commit()
    record_event("password.reset_confirm", username, {"token": token, "preview": preview})
    return jsonify({"accepted": True, "token_reusable": False, "preview": preview})


@bp.route("/api/approval/finalize", methods=["POST"])
@login_required
def api_approval_finalize():
    user = current_user()
    payload = request.get_json(silent=True) or {}
    preview = bool(payload.get("preview", False))

    if is_vulnerable():
        # A06: state transition can jump directly to final without server-side workflow checks.
        return jsonify({"accepted": True, "status": "approved", "reason": "stage trusted from client", "preview": preview})

    approval = Approval.query.filter_by(user_id=user.id, stage="review").first()
    if not approval:
        return jsonify({"accepted": False, "error": "approval is not in review stage"}), 409
    if not preview:
        approval.stage = "final"
        approval.status = "approved"
        db.session.commit()
    return jsonify({"accepted": True, "status": "approved", "preview": preview})


@bp.route("/api/operations/transfer", methods=["POST"])
@login_required
def api_operations_transfer():
    payload = request.get_json(silent=True) or {}
    amount = int(payload.get("amount", 0))
    preview = bool(payload.get("preview", False))
    client_limit_ok = bool(payload.get("client_limit_ok", False))

    if is_vulnerable():
        # A06: business limit exists only on the client and is trusted by the API.
        accepted = client_limit_ok
    else:
        accepted = amount <= 1000
    if not accepted:
        return jsonify({"accepted": False, "reason": "server-side limit rejected operation"}), 400
    return jsonify({"accepted": True, "amount": amount, "preview": preview})


@bp.route("/api/auth/session-check")
@login_required
def api_auth_session_check():
    user = current_user()
    return jsonify({"authenticated": True, "username": user.username, "role": user.role})


@bp.route("/api/auth/policy")
def api_auth_policy():
    if is_vulnerable():
        return jsonify({"password_min_length": 1, "lockout": False, "generic_errors": False, "mfa_optional_demo": False})
    return jsonify({"password_min_length": 10, "lockout": True, "generic_errors": True, "mfa_optional_demo": True})


@bp.route("/api/auth/mfa-demo", methods=["POST"])
@login_required
def api_auth_mfa_demo():
    payload = request.get_json(silent=True) or {}
    if is_vulnerable():
        # A07: second factor exists only as a UI idea and is not enforced.
        return jsonify({"accepted": True, "mfa_enforced": False})
    if payload.get("code") != "000000":
        return jsonify({"accepted": False, "mfa_enforced": True, "error": "invalid demo code"}), 401
    return jsonify({"accepted": True, "mfa_enforced": True})


@bp.route("/api/config/import", methods=["POST"])
@login_required
def api_config_import():
    raw_body = request.get_data(as_text=True)
    content_type = request.headers.get("Content-Type", "")
    if "yaml" in content_type:
        data = yaml.safe_load(raw_body) or {}
    else:
        data = request.get_json(silent=True) or {}
    preview = bool(data.get("preview", False)) if isinstance(data, dict) else False

    if is_vulnerable():
        # A08: accepts unsigned, schemaless configuration data.
        return jsonify({"accepted": True, "schema_validated": False, "integrity_checked": False, "preview": preview})

    supplied_checksum = request.headers.get("X-Lab-Checksum") or data.get("checksum") if isinstance(data, dict) else None
    data_without_checksum = dict(data)
    data_without_checksum.pop("checksum", None)
    required_schema = {"app_name", "version", "settings"}
    if not isinstance(data, dict) or not required_schema.issubset(data_without_checksum.keys()):
        return jsonify({"accepted": False, "error": "schema validation failed"}), 400
    if not supplied_checksum or not hmac.compare_digest(supplied_checksum, _json_checksum(data_without_checksum)):
        return jsonify({"accepted": False, "error": "checksum validation failed"}), 400
    return jsonify({"accepted": True, "schema_validated": True, "integrity_checked": True, "preview": preview})


@bp.route("/api/plugins/load", methods=["POST"])
@login_required
def api_plugins_load():
    payload = request.get_json(silent=True) or {}
    name = payload.get("name", "local-demo-plugin")
    signature = payload.get("signature")
    preview = bool(payload.get("preview", False))
    if is_vulnerable():
        # A08: unsigned local plugin is trusted.
        return jsonify({"accepted": True, "plugin": name, "signature_verified": False, "preview": preview})
    if name != "approved-demo-plugin" or signature != "LAB-SIGNATURE-OK":
        return jsonify({"accepted": False, "error": "plugin signature or origin rejected"}), 400
    return jsonify({"accepted": True, "plugin": name, "signature_verified": True, "preview": preview})


@bp.route("/api/update/apply", methods=["POST"])
@login_required
def api_update_apply():
    payload = request.get_json(silent=True) or {}
    artifact = payload.get("artifact", "demo-update")
    checksum = payload.get("checksum")
    expected = hashlib.sha256(artifact.encode("utf-8")).hexdigest()
    if is_vulnerable():
        return jsonify({"accepted": True, "checksum_verified": False})
    if checksum != expected:
        return jsonify({"accepted": False, "error": "checksum mismatch"}), 400
    return jsonify({"accepted": True, "checksum_verified": True})


@bp.route("/api/logs")
@login_required
def api_logs():
    user = current_user()
    if not is_vulnerable() and user.role not in {"auditor", "admin"}:
        return jsonify({"error": "forbidden"}), 403
    logs = EventLog.query.order_by(EventLog.id.desc()).limit(50).all()
    return jsonify(
        {
            "logs": [
                {
                    "id": log.id,
                    "event_type": log.event_type,
                    "username": log.username,
                    "details": log.details,
                    "is_alert": log.is_alert,
                    "created_at": log.created_at.isoformat() + "Z",
                }
                for log in logs
            ]
        }
    )


@bp.route("/logs")
@login_required
def logs_page():
    user = current_user()
    if not is_vulnerable() and user.role not in {"auditor", "admin"}:
        return jsonify({"error": "forbidden"}), 403
    logs = EventLog.query.order_by(EventLog.id.desc()).limit(50).all()
    return render_template("logs.html", logs=logs)


@bp.route("/api/a10/fail-open")
@login_required
def api_a10_fail_open():
    resource = request.args.get("resource")
    if not resource:
        if is_vulnerable():
            # A10: missing input fails open and grants a default action.
            return jsonify({"access": "granted", "reason": "missing resource fell open"})
        return jsonify({"access": "denied", "error": "resource is required"}), 400
    return jsonify({"access": "granted", "resource": resource})


@bp.route("/api/a10/boom")
@login_required
def api_a10_boom():
    raise RuntimeError("LAB_INTERNAL_STACK_TRACE_TOKEN: simulated exceptional condition")


@bp.route("/api/a10/partial-upload", methods=["POST"])
@login_required
def api_a10_partial_upload():
    payload = request.get_json(silent=True) or {}
    filename = payload.get("filename", "arquivo.bin")
    content_type = payload.get("content_type")

    if content_type != "text/plain":
        if is_vulnerable():
            # A10: partial state is committed before the failure is returned.
            db.session.add(UploadRecord(filename=filename, status="partial", notes="invalid content type left partial state"))
            db.session.commit()
            return jsonify({"accepted": False, "record_created": True, "error": "invalid content type"}), 500
        db.session.rollback()
        return jsonify({"accepted": False, "record_created": False, "error": "invalid upload"}), 400

    db.session.add(UploadRecord(filename=filename, status="complete", notes="valid text upload"))
    db.session.commit()
    return jsonify({"accepted": True, "record_created": True})


@bp.route("/api/a10/timeout", methods=["POST"])
@login_required
def api_a10_timeout():
    filename = (request.get_json(silent=True) or {}).get("filename", "timeout-demo.txt")
    if is_vulnerable():
        db.session.add(UploadRecord(filename=filename, status="partial", notes="timeout without rollback"))
        db.session.commit()
        return jsonify({"completed": False, "rolled_back": False, "error": "timeout"}), 504
    return jsonify({"completed": False, "rolled_back": True, "error": "timeout handled safely"}), 504


@bp.route("/api/a10/state")
@login_required
def api_a10_state():
    records = UploadRecord.query.order_by(UploadRecord.id.desc()).limit(20).all()
    return jsonify({"uploads": [{"id": r.id, "filename": r.filename, "status": r.status, "notes": r.notes} for r in records]})
