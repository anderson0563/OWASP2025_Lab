from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.client import LabClient, response_snippet
from tools.common.models import LabReport
from tools.common.reporting import build_parser, default_report_paths, finding, print_summary, write_html, write_json
from tools.common.safety import TargetSafetyError


def run(args) -> LabReport:
    actor = LabClient(args.base_url)
    actor.login("aluno", "aluno123")
    mode = actor.portal_mode()
    findings = []

    bad_login_client = LabClient(args.base_url)
    bad_login_client.login("usuario_inexistente", "senha-errada")
    actor.post("/api/profile/email", json={"email": "logging-check@example.local", "preview": True})
    actor.get("/api/a04/crypto-state?emit_log=true")

    auditor = LabClient(args.base_url)
    auditor.login(args.username, args.password)
    logs = auditor.get("/api/logs")
    log_text = logs.text

    has_auth_failure = "auth.failure" in log_text and '"is_alert":true' in log_text.replace(" ", "")
    findings.append(
        finding(
            "/login + /api/logs",
            "POST/GET",
            logs.status_code,
            "Falha de login gerou log e alerta." if has_auth_failure else "Falha de login nao gerou alerta auditavel.",
            "NOT_VULNERABLE" if has_auth_failure else "VULNERABLE",
            {"snippet": response_snippet(logs)},
            "Tentativas de acesso indevido podem passar despercebidas.",
            "Registrar falhas de autenticacao e gerar alertas acionaveis.",
            "Evento auth.failure com is_alert=true deve existir.",
        )
    )

    has_profile_change = "profile.email_change" in log_text
    findings.append(
        finding(
            "/api/profile/email + /api/logs",
            "POST/GET",
            logs.status_code,
            "Alteracao sensivel apareceu na trilha de auditoria." if has_profile_change else "Alteracao sensivel nao foi registrada.",
            "NOT_VULNERABLE" if has_profile_change else "VULNERABLE",
            {"snippet": response_snippet(logs)},
            "Mudancas sensiveis ficam sem rastreabilidade.",
            "Registrar alteracoes de perfil e autorizacao.",
            "Evento profile.email_change deve existir.",
        )
    )

    sensitive_in_logs = "LAB_FAKE_TOKEN_12345" in log_text or "LAB_FAKE_SECRET_DO_NOT_USE" in log_text
    findings.append(
        finding(
            "/api/a04/crypto-state?emit_log=true + /api/logs",
            "GET",
            logs.status_code,
            "Log contem token/segredo ficticio em claro." if sensitive_in_logs else "Logs mascaram dados sensiveis.",
            "VULNERABLE" if sensitive_in_logs else "NOT_VULNERABLE",
            {"snippet": response_snippet(logs)},
            "Logs podem vazar credenciais ou tokens.",
            "Mascarar campos sensiveis antes de persistir.",
            "Logs devem exibir ***masked***.",
        )
    )
    return LabReport("A09:2025", "Security Logging and Alerting Failures", "Verifica eventos criticos, alertas e vazamento de dados em logs.", mode, findings)


def main() -> int:
    parser = build_parser(default_username="auditor", default_password="auditor123")
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a09_logging_alerting", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A09:2025", "Security Logging and Alerting Failures", "Erro ao executar ferramenta A09.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

