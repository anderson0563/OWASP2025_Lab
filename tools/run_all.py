from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.common.reporting import consolidate_reports
from tools.common.safety import TargetSafetyError, validate_target


TOOLS = [
    ("a01_access_control", "tools/a01_access_control/test_a01.py", "aluno", "aluno123"),
    ("a02_misconfiguration", "tools/a02_misconfiguration/test_a02.py", "aluno", "aluno123"),
    ("a03_supply_chain", "tools/a03_supply_chain/test_a03.py", "aluno", "aluno123"),
    ("a04_crypto_failures", "tools/a04_crypto_failures/test_a04.py", "aluno", "aluno123"),
    ("a05_injection", "tools/a05_injection/test_a05.py", "aluno", "aluno123"),
    ("a06_insecure_design", "tools/a06_insecure_design/test_a06.py", "aluno", "aluno123"),
    ("a07_auth_failures", "tools/a07_auth_failures/test_a07.py", "aluno", "aluno123"),
    ("a08_integrity_failures", "tools/a08_integrity_failures/test_a08.py", "aluno", "aluno123"),
    ("a09_logging_alerting", "tools/a09_logging_alerting/test_a09.py", "auditor", "auditor123"),
    ("a10_exceptional_conditions", "tools/a10_exceptional_conditions/test_a10.py", "aluno", "aluno123"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run all OWASP 2025 lab validation tools")
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--output-dir", default=str(ROOT / "reports"))
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    try:
        validate_target(args.base_url)
    except TargetSafetyError as exc:
        print(exc)
        return 2

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    json_reports = []
    exit_code = 0
    for slug, script, username, password in TOOLS:
        json_path = output_dir / f"{slug}.json"
        html_path = output_dir / f"{slug}.html"
        cmd = [
            sys.executable,
            str(ROOT / script),
            "--base-url",
            args.base_url,
            "--username",
            username,
            "--password",
            password,
            "--output-json",
            str(json_path),
            "--output-html",
            str(html_path),
        ]
        if args.verbose:
            cmd.append("--verbose")
        result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=False)
        print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, file=sys.stderr, end="")
        if result.returncode != 0:
            exit_code = result.returncode
        json_reports.append(json_path)

    consolidate_reports(
        json_reports,
        output_dir / "security_lab_summary.json",
        output_dir / "security_lab_summary.html",
    )
    print(f"Resumo consolidado: {output_dir / 'security_lab_summary.html'}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
