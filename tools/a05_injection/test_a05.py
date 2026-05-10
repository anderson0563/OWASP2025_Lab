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

    normal = client.get("/api/search", params={"q": "Boletim"})
    injected = client.get("/api/search", params={"q": "%' OR 1=1 --"})
    normal_json = normal.json()
    injected_json = injected.json()
    anomalous = injected.status_code == 200 and injected_json.get("count", 0) > normal_json.get("count", 0)
    findings.append(
        finding(
            "/api/search?q=%' OR 1=1 --",
            "GET",
            injected.status_code,
            "Busca retornou dados excessivos com payload SQL controlado." if anomalous else "Busca nao apresentou comportamento anomalo com payload SQL.",
            "VULNERABLE" if anomalous else "NOT_VULNERABLE",
            {"normal_count": normal_json.get("count"), "injected_count": injected_json.get("count"), "snippet": response_snippet(injected)},
            "Consulta dinamica pode expor ou alterar dados.",
            "Usar ORM/queries parametrizadas e validacao de entrada.",
            "Payload nao deve ampliar o conjunto de resultados.",
        )
    )

    marker = "<script>window.labXss=1</script>"
    comment = client.post("/api/comments", json={"body": marker})
    comments = client.get("/comments")
    reflected = marker in comments.text
    findings.append(
        finding(
            "/api/comments + /comments",
            "POST/GET",
            comments.status_code,
            "Comentario reflete HTML/script sem escaping contextual." if reflected else "Comentario exibido com escaping contextual.",
            "VULNERABLE" if reflected else "NOT_VULNERABLE",
            {"post_status": comment.status_code, "snippet": response_snippet(comments)},
            "Entrada refletida pode executar script no navegador da vitima.",
            "Escapar saida conforme contexto e aplicar CSP.",
            "O marcador de script deve aparecer escapado, nao executavel.",
        )
    )
    return LabReport("A05:2025", "Injection", "Verifica SQL injection didatico e reflexao de entrada em comentarios.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a05_injection", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A05:2025", "Injection", "Erro ao executar ferramenta A05.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

