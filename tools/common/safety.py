from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlparse


DEFAULT_ALLOWED_HOSTS = {
    "localhost",
    "127.0.0.1",
    "::1",
    "host.docker.internal",
    "portal",
    "owasp-portal",
    "lab-portal",
    "owasp-2025-lab-portal",
}


class TargetSafetyError(ValueError):
    pass


def _configured_hosts() -> set[str]:
    raw = os.getenv("ALLOWED_LAB_HOSTS", "")
    configured = {item.strip().lower() for item in raw.split(",") if item.strip()}
    return DEFAULT_ALLOWED_HOSTS | configured


def _configured_cidrs() -> list[ipaddress._BaseNetwork]:
    raw = os.getenv("ALLOWED_LAB_CIDRS", "")
    networks = []
    for item in raw.split(","):
        item = item.strip()
        if item:
            networks.append(ipaddress.ip_network(item, strict=False))
    return networks


def validate_target(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"}:
        raise TargetSafetyError("Blocked target: only http:// or https:// lab URLs are allowed.")
    if not parsed.hostname:
        raise TargetSafetyError("Blocked target: URL must include a hostname.")

    hostname = parsed.hostname.lower()
    if hostname in _configured_hosts():
        return base_url.rstrip("/")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        raise TargetSafetyError(
            f"Blocked target '{hostname}': only localhost, approved Docker hostnames, or explicitly configured lab CIDRs are allowed."
        )

    if ip.is_loopback:
        return base_url.rstrip("/")
    if any(ip in network for network in _configured_cidrs()):
        return base_url.rstrip("/")

    raise TargetSafetyError(
        f"Blocked target '{hostname}': private networks require ALLOWED_LAB_CIDRS and public targets are never allowed."
    )

