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
    client.login(args.username, args.password)
    mode = client.portal_mode()
    findings = []

    fail_open = client.get("/api/a10/fail-open")
    fail_open_json = fail_open.json()
    granted_without_resource = fail_open.status_code == 200 and fail_open_json.get("access") == "granted"
    findings.append(
        finding(
            "/api/a10/fail-open",
            "GET",
            fail_open.status_code,
            "Entrada ausente resultou em fail open." if granted_without_resource else "Entrada ausente resultou em fail closed.",
            "VULNERABLE" if granted_without_resource else "NOT_VULNERABLE",
            {"response": fail_open_json},
            "Falhas de validacao podem conceder acesso por padrao.",
            "Validar parametros obrigatorios e negar por padrao.",
            "Sem resource, retornar 400/403.",
        )
    )

    boom = client.get("/api/a10/boom")
    leaks_stack = "Traceback" in boom.text or "LAB_INTERNAL_STACK_TRACE_TOKEN" in boom.text
    findings.append(
        finding(
            "/api/a10/boom",
            "GET",
            boom.status_code,
            "Excecao expos stack trace/detalhe interno." if leaks_stack else "Excecao retornou mensagem generica.",
            "VULNERABLE" if leaks_stack else "NOT_VULNERABLE",
            {"snippet": response_snippet(boom)},
            "Detalhes internos facilitam reconhecimento do sistema.",
            "Usar tratamento centralizado e mensagens genericas ao usuario.",
            "Resposta nao deve conter stack trace.",
        )
    )

    before = client.get("/api/a10/state").json().get("uploads", [])
    upload = client.post("/api/a10/partial-upload", json={"filename": "invalid.bin", "content_type": "application/octet-stream"})
    after = client.get("/api/a10/state").json().get("uploads", [])
    partial_created = len(after) > len(before) and after[0].get("status") == "partial"
    findings.append(
        finding(
            "/api/a10/partial-upload",
            "POST",
            upload.status_code,
            "Upload invalido deixou estado parcial persistido." if partial_created else "Upload invalido nao deixou estado inconsistente.",
            "VULNERABLE" if partial_created else "NOT_VULNERABLE",
            {"upload_response": response_snippet(upload), "latest_state": after[:1]},
            "Transacoes parciais criam inconsistencias operacionais.",
            "Aplicar rollback transacional antes de retornar erro.",
            "Nenhum UploadRecord parcial deve ser criado.",
        )
    )

    timeout = client.post("/api/a10/timeout", json={"filename": "timeout-demo.txt"})
    timeout_json = timeout.json()
    unsafe_timeout = timeout_json.get("rolled_back") is False
    findings.append(
        finding(
            "/api/a10/timeout",
            "POST",
            timeout.status_code,
            "Timeout simulado nao executou rollback." if unsafe_timeout else "Timeout simulado tratado com rollback seguro.",
            "VULNERABLE" if unsafe_timeout else "NOT_VULNERABLE",
            {"response": timeout_json},
            "Timeouts podem deixar operacoes incompletas aplicadas.",
            "Definir timeout seguro e rollback.",
            "rolled_back=true.",
        )
    )
    return LabReport("A10:2025", "Mishandling of Exceptional Conditions", "Verifica fail open, stack trace, transacao parcial e timeout.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a10_exceptional_conditions", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A10:2025", "Mishandling of Exceptional Conditions", "Erro ao executar ferramenta A10.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

