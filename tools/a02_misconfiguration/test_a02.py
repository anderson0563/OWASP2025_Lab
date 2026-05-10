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

    health = client.get("/health", headers={"Origin": "https://example.invalid"})
    missing_headers = [name for name in ["X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"] if name not in health.headers]
    findings.append(
        finding(
            "/health",
            "GET",
            health.status_code,
            "Headers de seguranca ausentes." if missing_headers else "Headers de seguranca presentes.",
            "VULNERABLE" if missing_headers else "NOT_VULNERABLE",
            {"missing_headers": missing_headers},
            "Aumenta exposicao a clickjacking, sniffing e injecao de conteudo.",
            "Configurar headers defensivos por padrao.",
            "X-Frame-Options, X-Content-Type-Options e CSP presentes.",
        )
    )

    cors_star = health.headers.get("Access-Control-Allow-Origin") == "*"
    findings.append(
        finding(
            "/health",
            "GET",
            health.status_code,
            "CORS permissivo com origem wildcard." if cors_star else "CORS nao usa wildcard publico.",
            "VULNERABLE" if cors_star else "NOT_VULNERABLE",
            {"access_control_allow_origin": health.headers.get("Access-Control-Allow-Origin")},
            "Permite uso indevido de APIs por origens nao confiaveis.",
            "Restringir origens permitidas ao laboratorio.",
            "Nao retornar Access-Control-Allow-Origin: *.",
        )
    )

    debug = client.get("/api/a02/debug-status")
    debug_json = debug.json()
    findings.append(
        finding(
            "/api/a02/debug-status",
            "GET",
            debug.status_code,
            "Debug exposto em modo vulneravel." if debug_json.get("debug") else "Debug desativado.",
            "VULNERABLE" if debug_json.get("debug") else "NOT_VULNERABLE",
            {"response": debug_json},
            "Detalhes internos podem vazar em falhas.",
            "Desativar debug fora do laboratorio vulneravel.",
            "debug=false.",
        )
    )

    config = client.get("/config/dev-config.json")
    exposed = config.status_code == 200 and "fake_secret" in config.text
    findings.append(
        finding(
            "/config/dev-config.json",
            "GET",
            config.status_code,
            "Arquivo de configuracao ficticio exposto." if exposed else "Arquivo de configuracao bloqueado.",
            "VULNERABLE" if exposed else "NOT_VULNERABLE",
            {"snippet": response_snippet(config)},
            "Segredos e configuracoes podem ser revelados.",
            "Bloquear arquivos sensiveis e remover segredos de config.",
            "Retornar 403 para arquivo de configuracao.",
        )
    )

    default_client = LabClient(args.base_url)
    default_login = default_client.login("default_admin", "default123")
    default_active = default_login.status_code in {200, 302}
    findings.append(
        finding(
            "/login",
            "POST",
            default_login.status_code,
            "Conta padrao default_admin ativa." if default_active else "Conta padrao desativada.",
            "VULNERABLE" if default_active else "NOT_VULNERABLE",
            {"username": "default_admin", "snippet": response_snippet(default_login)},
            "Conta padrao facilita acesso indevido ao laboratorio.",
            "Desativar/remover contas padrao.",
            "default_admin nao autentica em modo corrigido.",
        )
    )

    bucket = client.get("/public-bucket/demo.txt")
    bucket_public = bucket.status_code == 200
    findings.append(
        finding(
            "/public-bucket/demo.txt",
            "GET",
            bucket.status_code,
            "Bucket local publico acessivel." if bucket_public else "Bucket local restrito.",
            "VULNERABLE" if bucket_public else "NOT_VULNERABLE",
            {"snippet": response_snippet(bucket)},
            "Arquivos internos podem ficar publicos por configuracao incorreta.",
            "Restringir acesso a storage local.",
            "Retornar 403 sem autorizacao.",
        )
    )
    return LabReport("A02:2025", "Security Misconfiguration", "Verifica debug, headers, CORS, conta padrao e arquivos expostos.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a02_misconfiguration", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A02:2025", "Security Misconfiguration", "Erro ao executar ferramenta A02.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

