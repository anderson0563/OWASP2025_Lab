from __future__ import annotations

from typing import Any

import requests

from tools.common.safety import validate_target


class LabClient:
    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = validate_target(base_url)
        self.timeout = timeout
        self.session = requests.Session()

    def url(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return f"{self.base_url}{path}"

    def login(self, username: str, password: str) -> requests.Response:
        return self.session.post(
            self.url("/login"),
            data={"username": username, "password": password},
            timeout=self.timeout,
            allow_redirects=False,
        )

    def get(self, path: str, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        return self.session.get(self.url(path), **kwargs)

    def post(self, path: str, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        return self.session.post(self.url(path), **kwargs)

    def portal_mode(self) -> str:
        try:
            response = self.get("/api/mode")
            return response.json().get("mode", "UNKNOWN")
        except Exception:
            return "UNKNOWN"


def response_snippet(response: requests.Response, limit: int = 260) -> str:
    text = response.text.replace("\n", " ").replace("\r", " ")
    for marker in ("LAB_FAKE_TOKEN_12345", "LAB_FAKE_SECRET_DO_NOT_USE"):
        text = text.replace(marker, "***masked***")
    return text[:limit]

