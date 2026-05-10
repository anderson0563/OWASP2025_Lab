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

    weak = client.post("/api/register", json={"username": "senha_fraca_preview", "password": "123", "preview": True})
    weak_json = weak.json()
    weak_accepted = weak.status_code in {200, 201} and weak_json.get("accepted") is True
    findings.append(
        finding(
            "/api/register",
            "POST",
            weak.status_code,
            "Politica aceitou senha fraca." if weak_accepted else "Politica rejeitou senha fraca.",
            "VULNERABLE" if weak_accepted else "NOT_VULNERABLE",
            {"response": weak_json},
            "Senhas triviais facilitam comprometimento de contas.",
            "Exigir tamanho e complexidade minimos.",
            "Senha '123' deve ser rejeitada.",
        )
    )

    enum_client = LabClient(args.base_url)
    enum_response = enum_client.login("usuario_inexistente", "qualquer")
    enumerates = "Usuario nao encontrado" in enum_response.text
    findings.append(
        finding(
            "/login",
            "POST",
            enum_response.status_code,
            "Mensagem diferencia usuario inexistente." if enumerates else "Mensagem de erro generica.",
            "VULNERABLE" if enumerates else "NOT_VULNERABLE",
            {"snippet": response_snippet(enum_response)},
            "Permite enumerar usuarios validos.",
            "Usar erro generico para falhas de autenticacao.",
            "Nao revelar se usuario existe.",
        )
    )

    logout = client.post("/logout")
    session_check = client.get("/api/auth/session-check")
    still_authenticated = session_check.status_code == 200
    findings.append(
        finding(
            "/logout + /api/auth/session-check",
            "POST/GET",
            session_check.status_code,
            "Sessao continua valida apos logout." if still_authenticated else "Sessao invalidada apos logout.",
            "VULNERABLE" if still_authenticated else "NOT_VULNERABLE",
            {"logout": logout.json(), "session_check": response_snippet(session_check)},
            "Logout fraco mantem acesso autenticado.",
            "Limpar sessao no servidor e invalidar cookies.",
            "Apos logout, session-check deve retornar 401 ou redirecionar.",
        )
    )

    policy = client.get("/api/auth/policy")
    policy_json = policy.json()
    weak_policy = not policy_json.get("lockout") or policy_json.get("password_min_length", 0) < 10
    findings.append(
        finding(
            "/api/auth/policy",
            "GET",
            policy.status_code,
            "Politica sem lockout progressivo ou senha minima adequada." if weak_policy else "Politica define senha minima e lockout.",
            "VULNERABLE" if weak_policy else "NOT_VULNERABLE",
            {"response": policy_json},
            "Ataques de tentativa repetida ficam mais viaveis.",
            "Aplicar lockout progressivo e politica minima.",
            "lockout=true e password_min_length>=10.",
        )
    )

    mfa = client.post("/api/auth/mfa-demo", json={})
    mfa_json = mfa.json() if mfa.headers.get("content-type", "").startswith("application/json") else {}
    mfa_bypassed = mfa.status_code == 200 and mfa_json.get("accepted") is True and not mfa_json.get("mfa_enforced")
    findings.append(
        finding(
            "/api/auth/mfa-demo",
            "POST",
            mfa.status_code,
            "Segundo fator didatico nao foi aplicado." if mfa_bypassed else "Segundo fator didatico e aplicado no modo corrigido.",
            "VULNERABLE" if mfa_bypassed else "NOT_VULNERABLE",
            {"response": mfa_json},
            "Fluxos sensiveis sem segundo fator opcional reduzem defesa em profundidade.",
            "Aplicar MFA em operacoes criticas ou perfis privilegiados.",
            "Sem codigo valido, a operacao deve falhar.",
        )
    )

    cookie = client.get("/api/a04/cookie-demo")
    set_cookie = cookie.headers.get("Set-Cookie", "")
    weak_cookie = "HttpOnly" not in set_cookie or "Secure" not in set_cookie
    findings.append(
        finding(
            "/api/a04/cookie-demo",
            "GET",
            cookie.status_code,
            "Cookie de sessao didatico sem flags adequadas." if weak_cookie else "Cookie didatico com flags adequadas.",
            "VULNERABLE" if weak_cookie else "NOT_VULNERABLE",
            {"set_cookie": set_cookie},
            "Cookies sem flags ampliam risco de sequestro de sessao.",
            "Configurar HttpOnly, Secure e SameSite.",
            "Set-Cookie deve conter HttpOnly e Secure.",
        )
    )
    return LabReport("A07:2025", "Authentication Failures", "Verifica senha fraca, enumeracao, logout, lockout e cookies.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a07_auth_failures", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A07:2025", "Authentication Failures", "Erro ao executar ferramenta A07.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())
