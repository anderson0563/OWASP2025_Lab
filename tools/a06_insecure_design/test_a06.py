from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.client import LabClient
from tools.common.models import LabReport
from tools.common.reporting import build_parser, default_report_paths, finding, print_summary, write_html, write_json
from tools.common.safety import TargetSafetyError


def run(args) -> LabReport:
    client = LabClient(args.base_url)
    client.login(args.username, args.password)
    mode = client.portal_mode()
    findings = []

    reset = client.post("/api/password-reset/request", json={"username": args.username})
    token = reset.json().get("token")
    predictable = token == f"reset-{args.username}-2025"
    findings.append(
        finding(
            "/api/password-reset/request",
            "POST",
            reset.status_code,
            "Token de recuperacao previsivel." if predictable else "Token de recuperacao forte e aleatorio.",
            "VULNERABLE" if predictable else "NOT_VULNERABLE",
            {"token_pattern": "reset-<usuario>-2025" if predictable else "randomized"},
            "Fluxos criticos podem ser abusados por previsibilidade.",
            "Usar tokens fortes, expirar e tornar uso unico.",
            "Token nao deve ser derivado do nome de usuario.",
        )
    )

    confirm = client.post(
        "/api/password-reset/confirm",
        json={"username": args.username, "token": f"reset-{args.username}-2025", "new_password": "NovaSenha123!", "preview": True},
    )
    confirm_json = confirm.json()
    accepted_guess = confirm.status_code == 200 and confirm_json.get("accepted") is True
    findings.append(
        finding(
            "/api/password-reset/confirm",
            "POST",
            confirm.status_code,
            "Token previsivel foi aceito no fluxo de reset." if accepted_guess else "Token previsivel foi rejeitado.",
            "VULNERABLE" if accepted_guess else "NOT_VULNERABLE",
            {"response": confirm_json},
            "Permite tomada de conta no fluxo didatico.",
            "Validar token armazenado, expiracao e uso unico.",
            "Tokens chutados devem ser rejeitados.",
        )
    )

    approval = client.post("/api/approval/finalize", json={"approval_id": 9999, "stage": "final", "preview": True})
    approval_json = approval.json()
    skipped = approval.status_code == 200 and approval_json.get("accepted") is True
    findings.append(
        finding(
            "/api/approval/finalize",
            "POST",
            approval.status_code,
            "Fluxo de aprovacao permitiu pular etapas." if skipped else "Fluxo exige estado valido no servidor.",
            "VULNERABLE" if skipped else "NOT_VULNERABLE",
            {"response": approval_json},
            "Regras de negocio ficam contornaveis.",
            "Persistir e validar estado de workflow no servidor.",
            "Finalizacao sem etapa de review deve falhar.",
        )
    )

    email = client.post("/api/profile/email", json={"email": "audit-change@example.local", "preview": True})
    email_json = email.json()
    changed_without_confirm = email.status_code == 200 and email_json.get("confirmation_required") is False
    findings.append(
        finding(
            "/api/profile/email",
            "POST",
            email.status_code,
            "Troca de email aceita sem confirmacao." if changed_without_confirm else "Troca de email exige confirmacao.",
            "VULNERABLE" if changed_without_confirm else "NOT_VULNERABLE",
            {"response": email_json},
            "Operacoes criticas sem confirmacao reduzem garantia de identidade.",
            "Exigir confirmacao fora de banda para email.",
            "Sem codigo de confirmacao, retornar erro.",
        )
    )

    transfer = client.post("/api/operations/transfer", json={"amount": 5000, "client_limit_ok": True, "preview": True})
    transfer_json = transfer.json()
    front_end_only = transfer.status_code == 200 and transfer_json.get("accepted") is True
    findings.append(
        finding(
            "/api/operations/transfer",
            "POST",
            transfer.status_code,
            "Limite de operacao foi aplicado apenas no cliente." if front_end_only else "Limite de operacao validado no servidor.",
            "VULNERABLE" if front_end_only else "NOT_VULNERABLE",
            {"response": transfer_json},
            "Controles apenas na interface podem ser ignorados.",
            "Duplicar regras de negocio criticas no servidor.",
            "Valor acima do limite deve retornar 400.",
        )
    )
    return LabReport("A06:2025", "Insecure Design", "Testa tokens previsiveis, pulo de etapa e regras de negocio apenas no cliente.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a06_insecure_design", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A06:2025", "Insecure Design", "Erro ao executar ferramenta A06.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

