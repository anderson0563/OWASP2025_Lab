from __future__ import annotations

import os
import traceback
from datetime import datetime
from pathlib import Path

from flask import Flask, jsonify, request
from werkzeug.exceptions import HTTPException

from portal.app.models import Comment, Document, EventLog, User, db
from portal.app.security_modes import is_vulnerable, mode_label


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(
        SECRET_KEY="local-lab-static-secret" if is_vulnerable() else os.getenv("SECRET_KEY", "local-lab-fixed-demo-secret"),
        SQLALCHEMY_DATABASE_URI=os.getenv("DATABASE_URL", f"sqlite:///{Path(app.instance_path) / 'lab.db'}"),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE=None if is_vulnerable() else "Lax",
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    if test_config:
        if "DATABASE_URI" in test_config:
            test_config["SQLALCHEMY_DATABASE_URI"] = test_config.pop("DATABASE_URI")
        app.config.update(test_config)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    app.debug = is_vulnerable()
    db.init_app(app)

    from portal.app.routes.auth import bp as auth_bp
    from portal.app.routes.lab import bp as lab_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(lab_bp)

    @app.after_request
    def add_security_headers(response):
        if is_vulnerable():
            response.headers["Access-Control-Allow-Origin"] = "*"
            response.headers["X-Lab-Mode"] = mode_label()
            return response
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; base-uri 'self'"
        response.headers["Access-Control-Allow-Origin"] = "http://localhost:8000"
        response.headers["X-Lab-Mode"] = mode_label()
        return response

    @app.errorhandler(Exception)
    def handle_exception(exc):
        if isinstance(exc, HTTPException):
            return exc
        if is_vulnerable():
            # A10 demo: the vulnerable mode exposes internal stack details to the client.
            return traceback.format_exc(), 500, {"Content-Type": "text/plain; charset=utf-8"}
        app.logger.exception("Unhandled exception")
        return jsonify({"error": "internal error", "message": "A controlled lab error occurred."}), 500

    with app.app_context():
        db.create_all()
        seed_database()

    return app


def seed_database() -> None:
    if User.query.count() > 0:
        return

    users = [
        ("aluno", "aluno123", "aluno", "aluno@example.local", "turma-a", True),
        ("professor", "professor123", "professor", "professor@example.local", "turma-a", True),
        ("admin", "admin123", "admin", "admin@example.local", None, True),
        ("auditor", "auditor123", "auditor", "auditor@example.local", None, True),
        ("usuario_bloqueado", "bloqueado123", "aluno", "bloqueado@example.local", "turma-a", False),
        ("default_admin", "default123", "admin", "default-admin@example.local", None, is_vulnerable()),
    ]
    created = {}
    for username, password, role, email, classroom, active in users:
        user = User(username=username, role=role, email=email, classroom=classroom, active=active)
        user.set_password(password)
        db.session.add(user)
        created[username] = user
    db.session.flush()

    db.session.add_all(
        [
            Document(
                user_id=created["aluno"].id,
                classroom="turma-a",
                title="Boletim do aluno",
                body="Notas ficticias e comentario academico sem dados reais.",
                sensitivity="student",
            ),
            Document(
                user_id=created["professor"].id,
                classroom="turma-a",
                title="Plano de aula da turma A",
                body="Material didatico controlado para discussao em sala.",
                sensitivity="teacher",
            ),
            Document(
                user_id=created["admin"].id,
                classroom=None,
                title="Plano administrativo interno",
                body="Documento ficticio de administracao do laboratorio.",
                sensitivity="admin",
            ),
            Document(
                user_id=created["auditor"].id,
                classroom=None,
                title="Relatorio de auditoria didatico",
                body="Evidencias simuladas para avaliacao dos controles.",
                sensitivity="audit",
            ),
        ]
    )
    db.session.add(Comment(user_id=created["aluno"].id, body="Comentario inicial do laboratorio."))
    db.session.add(
        EventLog(
            event_type="lab.seed",
            username="system",
            details='{"message": "database seeded with fictitious data"}',
            is_alert=False,
            created_at=datetime.utcnow(),
        )
    )
    db.session.commit()


if __name__ == "__main__":
    application = create_app()
    application.run(host="0.0.0.0", port=int(os.getenv("PORT", "8000")), debug=is_vulnerable())

