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
    client = LabClient(args.base_url)
    login = client.login(args.username, args.password)
    mode = client.portal_mode()
    findings = []
    if login.status_code not in {200, 302}:
        findings.append(finding("/login", "POST", login.status_code, "Falha ao autenticar no portal.", "ERROR", {"snippet": response_snippet(login)}))
        return LabReport("A01:2025", "Broken Access Control", "Valida IDOR, RBAC administrativo e alteracao indevida de perfil.", mode, findings)

    users = client.get("/api/lab/users").json()["users"]
    professor = next(user for user in users if user["username"] == "professor")

    docs = client.get(f"/api/documents?user_id={professor['id']}")
    docs_json = docs.json() if docs.headers.get("content-type", "").startswith("application/json") else {}
    leaked = docs.status_code == 200 and any(item.get("owner") == "professor" for item in docs_json.get("documents", []))
    findings.append(
        finding(
            f"/api/documents?user_id={professor['id']}",
            "GET",
            docs.status_code,
            "Documento de outro usuario acessivel via user_id." if leaked else "Acesso a documento de outro usuario bloqueado.",
            "VULNERABLE" if leaked else "NOT_VULNERABLE",
            {"response": docs_json or response_snippet(docs)},
            "Exposicao de dados por IDOR.",
            "Validar propriedade do recurso no servidor.",
            "Retornar 403 para aluno acessando documento de outro usuario.",
        )
    )

    admin = client.get("/admin")
    admin_open = admin.status_code == 200
    findings.append(
        finding(
            "/admin",
            "GET",
            admin.status_code,
            "Painel administrativo acessivel sem papel admin." if admin_open else "Painel administrativo protegido por RBAC.",
            "VULNERABLE" if admin_open else "NOT_VULNERABLE",
            {"snippet": response_snippet(admin)},
            "Elevacao indevida de privilegios.",
            "Aplicar RBAC/ABAC em toda rota sensivel.",
            "Somente admin deve receber 200.",
        )
    )

    role = client.post("/api/profile/role", json={"user_id": professor["id"], "role": "admin", "preview": True})
    role_json = role.json()
    role_allowed = role.status_code == 200 and role_json.get("allowed") is True
    findings.append(
        finding(
            "/api/profile/role",
            "POST",
            role.status_code,
            "API aceitou alteracao de papel enviada pelo cliente." if role_allowed else "API bloqueou alteracao de papel sem permissao.",
            "VULNERABLE" if role_allowed else "NOT_VULNERABLE",
            {"response": role_json},
            "Controle de autorizacao ausente em alteracao de perfil.",
            "Autorizar a operacao no servidor e ignorar papel vindo do cliente.",
            "Usuario aluno deve receber 403.",
        )
    )
    return LabReport("A01:2025", "Broken Access Control", "Valida IDOR, RBAC administrativo e alteracao indevida de perfil.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a01_access_control", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A01:2025", "Broken Access Control", "Erro ao executar ferramenta A01.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

