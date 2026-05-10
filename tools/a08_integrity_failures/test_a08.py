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

    config = client.post("/api/config/import", json={"app_name": "demo-sem-integridade", "preview": True})
    config_json = config.json()
    config_accepted = config.status_code == 200 and config_json.get("accepted") is True and not config_json.get("integrity_checked")
    findings.append(
        finding(
            "/api/config/import",
            "POST",
            config.status_code,
            "Importacao aceita sem schema/checksum." if config_accepted else "Importacao exige schema e checksum.",
            "VULNERABLE" if config_accepted else "NOT_VULNERABLE",
            {"response": config_json},
            "Configuracoes adulteradas podem alterar comportamento do sistema.",
            "Validar schema e checksum/assinatura.",
            "Artefato sem checksum deve ser rejeitado.",
        )
    )

    plugin = client.post("/api/plugins/load", json={"name": "local-unsafe-demo-plugin", "preview": True})
    plugin_json = plugin.json()
    plugin_accepted = plugin.status_code == 200 and plugin_json.get("accepted") is True and not plugin_json.get("signature_verified")
    findings.append(
        finding(
            "/api/plugins/load",
            "POST",
            plugin.status_code,
            "Plugin local sem assinatura foi aceito." if plugin_accepted else "Plugin sem assinatura foi rejeitado.",
            "VULNERABLE" if plugin_accepted else "NOT_VULNERABLE",
            {"response": plugin_json},
            "Software nao verificado pode introduzir codigo nao aprovado.",
            "Usar assinatura digital e allowlist de origem.",
            "Plugin sem LAB-SIGNATURE-OK deve falhar.",
        )
    )

    update = client.post("/api/update/apply", json={"artifact": "demo-update"})
    update_json = update.json()
    update_accepted = update.status_code == 200 and update_json.get("accepted") is True and not update_json.get("checksum_verified")
    findings.append(
        finding(
            "/api/update/apply",
            "POST",
            update.status_code,
            "Atualizacao aceita sem checksum." if update_accepted else "Atualizacao sem checksum rejeitada.",
            "VULNERABLE" if update_accepted else "NOT_VULNERABLE",
            {"response": update_json},
            "Artefatos adulterados podem ser aplicados.",
            "Verificar checksum antes de aplicar atualizacao.",
            "Checksum ausente deve retornar erro.",
        )
    )
    return LabReport("A08:2025", "Software or Data Integrity Failures", "Verifica importacao, plugins e atualizacoes sem integridade.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a08_integrity_failures", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A08:2025", "Software or Data Integrity Failures", "Erro ao executar ferramenta A08.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

