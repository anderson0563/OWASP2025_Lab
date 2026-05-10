import importlib
from types import SimpleNamespace
import subprocess
import sys
from pathlib import Path

import pytest

from portal.app.main import create_app
from tools.common.reporting import consolidate_reports, write_html, write_json
from tools.common.safety import TargetSafetyError, validate_target


ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def vulnerable_app(monkeypatch):
    monkeypatch.setenv("VULNERABLE", "true")
    return create_app({"TESTING": True, "DATABASE_URI": "sqlite:///:memory:"})


@pytest.fixture()
def fixed_app(monkeypatch):
    monkeypatch.setenv("VULNERABLE", "false")
    return create_app({"TESTING": True, "DATABASE_URI": "sqlite:///:memory:"})


def login(client, username="aluno", password="aluno123"):
    return client.post("/login", data={"username": username, "password": password}, follow_redirects=False)


def test_portal_health_and_seed_users(vulnerable_app):
    client = vulnerable_app.test_client()
    assert client.get("/health").json["status"] == "ok"
    users = client.get("/api/lab/users").json["users"]
    usernames = {user["username"] for user in users}
    assert {"aluno", "professor", "admin", "auditor", "usuario_bloqueado"}.issubset(usernames)


def test_vulnerabilities_exist_in_vulnerable_mode(vulnerable_app):
    client = vulnerable_app.test_client()
    login(client)
    professor = next(user for user in client.get("/api/lab/users").json["users"] if user["username"] == "professor")

    assert client.get(f"/api/documents?user_id={professor['id']}").status_code == 200
    assert client.get("/config/dev-config.json").status_code == 200
    assert client.get("/api/a03/supply-chain").json["lockfile_present"] is False
    assert client.get("/api/a04/crypto-state").json["hash_algorithm"] == "md5"

    normal = client.get("/api/search?q=Boletim").json["count"]
    injected = client.get("/api/search?q=%25%27%20OR%201=1%20--").json["count"]
    assert injected > normal

    assert client.post("/api/password-reset/request", json={"username": "aluno"}).json["token"] == "reset-aluno-2025"
    assert client.post("/api/register", json={"username": "preview", "password": "123", "preview": True}).json["accepted"] is True
    assert client.post("/api/config/import", json={"app_name": "bad", "preview": True}).json["accepted"] is True
    assert client.get("/api/a10/fail-open").json["access"] == "granted"


def test_mitigations_work_in_fixed_mode(fixed_app):
    client = fixed_app.test_client()
    login(client)
    professor = next(user for user in client.get("/api/lab/users").json["users"] if user["username"] == "professor")

    assert client.get(f"/api/documents?user_id={professor['id']}").status_code == 403
    assert client.get("/config/dev-config.json").status_code == 403
    assert client.get("/api/a03/supply-chain").json["lockfile_present"] is True
    assert client.get("/api/a04/crypto-state").json["hash_algorithm"] == "scrypt"

    normal = client.get("/api/search?q=Boletim").json["count"]
    injected = client.get("/api/search?q=%25%27%20OR%201=1%20--").json["count"]
    assert injected <= normal

    assert client.post("/api/password-reset/request", json={"username": "aluno"}).json["token"] != "reset-aluno-2025"
    assert client.post("/api/register", json={"username": "preview", "password": "123", "preview": True}).status_code == 400
    assert client.post("/api/config/import", json={"app_name": "bad", "preview": True}).status_code == 400
    assert client.get("/api/a10/fail-open").status_code == 400


def test_logging_mitigation_records_alert(fixed_app):
    client = fixed_app.test_client()
    client.post("/login", data={"username": "usuario_inexistente", "password": "x"})
    login(client, "auditor", "auditor123")
    logs = client.get("/api/logs").json["logs"]
    assert any(item["event_type"] == "auth.failure" and item["is_alert"] for item in logs)


def test_safety_blocks_public_targets():
    with pytest.raises(TargetSafetyError):
        validate_target("https://example.com")


class ResponseAdapter:
    def __init__(self, response):
        self._response = response
        self.status_code = response.status_code
        self.headers = response.headers
        self.text = response.get_data(as_text=True)

    def json(self):
        return self._response.get_json()


class FlaskLabClient:
    def __init__(self, app):
        self.client = app.test_client()

    def login(self, username, password):
        return ResponseAdapter(self.client.post("/login", data={"username": username, "password": password}, follow_redirects=False))

    def get(self, path, **kwargs):
        params = kwargs.pop("params", None)
        kwargs.pop("timeout", None)
        return ResponseAdapter(self.client.get(path, query_string=params, **kwargs))

    def post(self, path, **kwargs):
        kwargs.pop("timeout", None)
        kwargs.pop("allow_redirects", None)
        return ResponseAdapter(self.client.post(path, **kwargs))

    def portal_mode(self):
        return self.get("/api/mode").json().get("mode", "UNKNOWN")


TOOL_SCRIPTS = [
    "tools/a01_access_control/test_a01.py",
    "tools/a02_misconfiguration/test_a02.py",
    "tools/a03_supply_chain/test_a03.py",
    "tools/a04_crypto_failures/test_a04.py",
    "tools/a05_injection/test_a05.py",
    "tools/a06_insecure_design/test_a06.py",
    "tools/a07_auth_failures/test_a07.py",
    "tools/a08_integrity_failures/test_a08.py",
    "tools/a09_logging_alerting/test_a09.py",
    "tools/a10_exceptional_conditions/test_a10.py",
]


@pytest.mark.parametrize("script", TOOL_SCRIPTS)
def test_each_tool_blocks_external_target(script, tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / script),
            "--base-url",
            "https://example.com",
            "--output-json",
            str(tmp_path / "blocked.json"),
            "--output-html",
            str(tmp_path / "blocked.html"),
        ],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert "Blocked target" in result.stdout


@pytest.mark.parametrize("script", TOOL_SCRIPTS)
def test_each_tool_generates_valid_json(vulnerable_app, script, tmp_path, monkeypatch):
    module_name = script.removesuffix(".py").replace("/", ".")
    module = importlib.import_module(module_name)
    monkeypatch.setattr(module, "LabClient", lambda _base_url: FlaskLabClient(vulnerable_app))

    username, password = ("auditor", "auditor123") if "a09_logging_alerting" in script else ("aluno", "aluno123")
    args = SimpleNamespace(
        base_url="http://localhost:8000",
        username=username,
        password=password,
        output_json=None,
        output_html=None,
        verbose=False,
    )
    report = module.run(args)
    json_path = tmp_path / f"{Path(script).stem}.json"
    html_path = tmp_path / f"{Path(script).stem}.html"
    write_json(json_path, report)
    write_html(html_path, report)

    assert json_path.exists()
    assert html_path.exists()
    assert '"owasp_code"' in json_path.read_text(encoding="utf-8")


def test_consolidated_report_is_generated(tmp_path):
    one = tmp_path / "a01.json"
    two = tmp_path / "a02.json"
    one.write_text('{"owasp_code":"A01:2025","vulnerability_name":"A01","result":"VULNERABLE","portal_mode":"VULNERABLE","findings":[]}', encoding="utf-8")
    two.write_text('{"owasp_code":"A02:2025","vulnerability_name":"A02","result":"NOT_VULNERABLE","portal_mode":"FIXED","findings":[]}', encoding="utf-8")
    output_json = tmp_path / "security_lab_summary.json"
    output_html = tmp_path / "security_lab_summary.html"
    summary = consolidate_reports([one, two], output_json, output_html)
    assert summary["total_reports"] == 2
    assert output_json.exists()
    assert output_html.exists()
