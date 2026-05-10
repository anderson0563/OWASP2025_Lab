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
    response = client.get("/api/a03/supply-chain")
    data = response.json()
    findings = []

    unpinned = [item for item in data.get("requirements", []) if "==" not in item and not item.startswith("-e ")]
    findings.append(
        finding(
            "/api/a03/supply-chain",
            "GET",
            response.status_code,
            "Dependencias sem versao fixa detectadas." if unpinned else "Dependencias fixadas.",
            "VULNERABLE" if unpinned else "NOT_VULNERABLE",
            {"unpinned_dependencies": unpinned, "requirements": data.get("requirements", [])},
            "Builds nao reprodutiveis podem consumir versoes inesperadas.",
            "Fixar versoes e revisar atualizacoes.",
            "requirements com pins exatos.",
        )
    )
    for key, label in [
        ("lockfile_present", "Lockfile ausente"),
        ("sbom_present", "SBOM ausente"),
        ("local_package_signed", "Pacote local sem assinatura"),
        ("pipeline_integrity_check", "Pipeline sem verificacao de integridade"),
    ]:
        ok = bool(data.get(key))
        findings.append(
            finding(
                "/api/a03/supply-chain",
                "GET",
                response.status_code,
                label if not ok else f"{label} mitigado.",
                "VULNERABLE" if not ok else "NOT_VULNERABLE",
                {key: data.get(key)},
                "Falhas na cadeia de suprimentos podem introduzir artefatos nao aprovados.",
                "Usar lockfile, SBOM, assinatura e verificacao de checksum.",
                f"{key}=true.",
            )
        )
    return LabReport("A03:2025", "Software Supply Chain Failures", "Verifica dependencias, lockfile, SBOM e integridade do pipeline didatico.", mode, findings)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    json_path, html_path = default_report_paths("a03_supply_chain", args.output_json, args.output_html)
    try:
        report = run(args)
    except TargetSafetyError as exc:
        print(exc)
        return 2
    except Exception as exc:
        report = LabReport("A03:2025", "Software Supply Chain Failures", "Erro ao executar ferramenta A03.", "UNKNOWN", [finding("tool", "RUN", None, str(exc), "ERROR")])
    write_json(json_path, report)
    write_html(html_path, report)
    print_summary(report, json_path, html_path)
    return 0 if report.classification != "ERROR" else 1


if __name__ == "__main__":
    raise SystemExit(main())

