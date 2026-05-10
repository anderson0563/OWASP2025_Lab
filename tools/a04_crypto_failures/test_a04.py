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

    state = client.get("/api/a04/crypto-state?emit_log=true")
    data = state.json()
    weak_password_storage = data.get("password_storage") == "plaintext-demo-password" or data.get("hash_algorithm") == "md5"
    findings.append(
        finding(
            "/api/a04/crypto-state?emit_log=true",
            "GET",
            state.status_code,
            "Senha ficticia em texto claro/hash fraco." if weak_password_storage else "Senha ficticia usa hash forte no modelo corrigido.",
            "VULNERABLE" if weak_password_storage else "NOT_VULNERABLE",
            {"password_storage": data.get("password_storage"), "hash_algorithm": data.get("hash_algorithm")},
            "Credenciais poderiam ser recuperadas em caso de vazamento.",
            "Usar hash adaptativo forte e nunca armazenar senha em texto claro.",
            "Hash forte e segredo fora de arquivo versionado.",
        )
    )

    cookie = client.get("/api/a04/cookie-demo")
    set_cookie = cookie.headers.get("Set-Cookie", "")
    weak_cookie = "HttpOnly" not in set_cookie or "Secure" not in set_cookie or "SameSite=Lax" not in set_cookie
    findings.append(
        finding(
            "/api/a04/cookie-demo",
            "GET",
            cookie.status_code,
            "Cookie de demonstracao sem flags defensivas." if weak_cookie else "Cookie de demonstracao com HttpOnly, Secure e SameSite.",
            "VULNERABLE" if weak_cookie else "NOT_VULNERABLE",
            {"set_cookie": set_cookie},
            "Sessao mais exposta a roubo ou uso indevido.",
            "Configurar HttpOnly, Secure e SameSite.",
            "Set-Cookie contem HttpOnly, Secure e SameSite=Lax.",
        )
    )

    config = client.get("/config/dev-config.json")
    secret_exposed = config.status_code == 200 and "fake_secret" in config.text
    findings.append(
        finding(
            "/config/dev-config.json",
            "GET",
            config.status_code,
            "Segredo ficticio exposto em arquivo de configuracao." if secret_exposed else "Segredo ficticio nao exposto por endpoint publico.",
            "VULNERABLE" if secret_exposed else "NOT_VULNERABLE",
            {"snippet": response_snippet(config)},
            "Segredos em arquivo exposto podem comprometer servicos.",
            "Mover segredos para variaveis de ambiente e restringir acesso.",
            "Endpoint retorna 403 em modo corrigido.",
        )
    )

    auditor = LabClient(args.base_url)
    auditor.login("auditor", "auditor123")
    logs = auditor.get("/api/logs")
    token_in_logs = "LAB_FAKE_TOKEN_12345" in logs.text
    findings.append(
        finding(
            "/api/logs",
            "GET",
            logs.status_code,
            "Token ficticio aparece em logs." if token_in_logs else "Tokens ficticios sao mascarados ou nao registrados.",
            "VULNERABLE" if token_in_logs else "NOT_VULNERABLE",
            {"snippet": response_snippet(logs)},
            "Logs podem vazar credenciais e tokens.",
            "Mascarar segredos antes de registrar eventos.",
            "Logs devem conter ***masked*** para campos sensiveis.",
        )
    )
    return LabReport("A04:2025", "Cryptographic Failures", "Verifica armazenamento de senha, segredo exposto, logs e cookies.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a04_crypto_failures", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A04:2025", "Cryptographic Failures", "Erro ao executar ferramenta A04.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

