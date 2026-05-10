from __future__ import annotations

import argparse
import html
import json
from pathlib import Path
from typing import Iterable

from tools.common.models import Finding, LabReport


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def build_parser(default_username: str = "aluno", default_password: str = "aluno123") -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="OWASP 2025 local lab validation tool")
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--username", default=default_username)
    parser.add_argument("--password", default=default_password)
    parser.add_argument("--output-json", default=None)
    parser.add_argument("--output-html", default=None)
    parser.add_argument("--verbose", action="store_true")
    return parser


def default_report_paths(code_slug: str, output_json: str | None, output_html: str | None) -> tuple[Path, Path]:
    reports_dir = PROJECT_ROOT / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    return (
        Path(output_json) if output_json else reports_dir / f"{code_slug}.json",
        Path(output_html) if output_html else reports_dir / f"{code_slug}.html",
    )


def write_json(path: Path, report: LabReport | dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = report.to_dict() if isinstance(report, LabReport) else report
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def write_html(path: Path, report: LabReport | dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = report.to_dict() if isinstance(report, LabReport) else report
    rows = []
    for finding in data.get("findings", []):
        rows.append(
            "<tr>"
            f"<td>{html.escape(finding.get('method', ''))}</td>"
            f"<td><code>{html.escape(finding.get('endpoint', ''))}</code></td>"
            f"<td>{html.escape(str(finding.get('status_code')))}</td>"
            f"<td>{html.escape(finding.get('classification', ''))}</td>"
            f"<td>{html.escape(finding.get('observed_behavior', ''))}</td>"
            f"<td><pre>{html.escape(json.dumps(finding.get('evidence', {}), indent=2, ensure_ascii=False))}</pre></td>"
            "</tr>"
        )
    document = f"""<!doctype html>
<html lang="pt-br">
<head>
  <meta charset="utf-8">
  <title>{html.escape(data.get("owasp_code", "OWASP"))} - {html.escape(data.get("vulnerability_name", "Report"))}</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; color: #172026; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border: 1px solid #d8e0e3; padding: 8px; vertical-align: top; }}
    th {{ background: #eef4f5; text-align: left; }}
    code, pre {{ white-space: pre-wrap; }}
    .result {{ display: inline-block; padding: 6px 10px; border-radius: 6px; background: #14343d; color: #fff; }}
  </style>
</head>
<body>
  <h1>{html.escape(data.get("owasp_code", ""))} - {html.escape(data.get("vulnerability_name", ""))}</h1>
  <p>{html.escape(data.get("description", ""))}</p>
  <p><strong>Modo do portal:</strong> {html.escape(data.get("portal_mode", "UNKNOWN"))}</p>
  <p><strong>Resultado:</strong> <span class="result">{html.escape(data.get("result", ""))}</span></p>
  <p><strong>Gerado em:</strong> {html.escape(data.get("generated_at", ""))}</p>
  <table>
    <thead><tr><th>Método</th><th>Endpoint</th><th>Status</th><th>Classificação</th><th>Comportamento</th><th>Evidência</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>
</body>
</html>
"""
    path.write_text(document, encoding="utf-8")


def print_summary(report: LabReport, json_path: Path, html_path: Path) -> None:
    print(f"{report.owasp_code} {report.vulnerability_name}: {report.classification}")
    print(f"JSON: {json_path}")
    print(f"HTML: {html_path}")


def finding(
    endpoint: str,
    method: str,
    status_code: int | None,
    observed_behavior: str,
    classification: str,
    evidence: dict | None = None,
    impact: str = "",
    recommendation: str = "",
    mitigation_expected: str = "",
) -> Finding:
    return Finding(
        endpoint=endpoint,
        method=method,
        status_code=status_code,
        observed_behavior=observed_behavior,
        classification=classification,  # type: ignore[arg-type]
        evidence=evidence or {},
        impact=impact,
        recommendation=recommendation,
        mitigation_expected=mitigation_expected,
    )


def consolidate_reports(report_files: Iterable[Path], output_json: Path, output_html: Path) -> dict:
    reports = []
    for path in report_files:
        if path.exists():
            reports.append(json.loads(path.read_text(encoding="utf-8")))
    summary = {
        "title": "OWASP 2025 Security Lab Summary",
        "total_reports": len(reports),
        "results": [
            {
                "owasp_code": item.get("owasp_code"),
                "vulnerability_name": item.get("vulnerability_name"),
                "result": item.get("result"),
                "portal_mode": item.get("portal_mode"),
            }
            for item in reports
        ],
        "reports": reports,
    }
    write_json(output_json, summary)
    write_html(output_html, {"owasp_code": "SUMMARY", "vulnerability_name": "Security Lab Summary", "description": "Relatorio consolidado das ferramentas OWASP 2025.", "result": "SEE_ITEMS", "portal_mode": "MIXED", "findings": [
        {
            "method": "-",
            "endpoint": item.get("owasp_code", ""),
            "status_code": "-",
            "classification": item.get("result", ""),
            "observed_behavior": item.get("vulnerability_name", ""),
            "evidence": {"portal_mode": item.get("portal_mode")},
        }
        for item in reports
    ]})
    return summary

