from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional, TypeAlias


JSONValue: TypeAlias = str | int | None | list["JSONValue"] | dict[str, "JSONValue"]

CRITICAL_THRESHOLD = 70
MEDIUM_THRESHOLD = 35


INFO_RULES = frozenset({"R020", "R050"})


def severity_of(score: int) -> str:
    if score >= CRITICAL_THRESHOLD:
        return "CRITICO"
    if score >= MEDIUM_THRESHOLD:
        return "MEDIO"
    if score > 0:
        return "BAJO"
    return "OK"


@dataclass
class Alert:
    rule_id: str
    title: str
    detail: str
    weight: int

    def to_dict(self) -> dict[str, JSONValue]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "detail": self.detail,
            "weight": self.weight,
        }


@dataclass
class SignatureInfo:
    status: str
    signer: str = ""
    message: str = ""

    @property
    def is_valid(self) -> bool:
        return self.status == "Valid"

    @property
    def is_invalid(self) -> bool:
        return self.status in {"HashMismatch", "NotTrusted", "Revoked", "Expired"}

    def to_dict(self) -> dict[str, JSONValue]:
        return {"status": self.status, "signer": self.signer, "message": self.message}


@dataclass
class ConnectionRecord:
    proto: str
    local_addr: str
    local_port: int
    remote_addr: Optional[str]
    remote_port: Optional[int]
    status: str
    pid: int


    process_name: Optional[str] = None
    exe_path: Optional[str] = None
    sha256: Optional[str] = None
    signature: Optional[SignatureInfo] = None


    alerts: list[Alert] = field(default_factory=list)
    seen_count: int = 1
    first_seen: Optional[str] = None


    @property
    def score(self) -> int:
        return sum(a.weight for a in self.alerts)

    @property
    def severity(self) -> str:
        return severity_of(self.score)

    @property
    def verdict(self) -> str:
        effective = [a for a in self.alerts if a.rule_id not in INFO_RULES]
        return severity_of(sum(a.weight for a in effective))

    @property
    def remote_display(self) -> str:
        if not self.remote_addr:
            return "*"
        if self.remote_port is None:
            return self.remote_addr
        return _endpoint(self.remote_addr, self.remote_port)

    @property
    def local_display(self) -> str:
        return _endpoint(self.local_addr, self.local_port)

    def has_rule(self, rule_id: str) -> bool:
        return any(a.rule_id == rule_id for a in self.alerts)

    def add_alert(self, alert: Alert) -> None:
        if not self.has_rule(alert.rule_id):
            self.alerts.append(alert)

    def to_dict(self) -> dict[str, JSONValue]:
        return {
            "proto": self.proto,
            "local": self.local_display,
            "remote": self.remote_display,
            "remote_addr": self.remote_addr,
            "remote_port": self.remote_port,
            "status": self.status,
            "pid": self.pid,
            "process_name": self.process_name,
            "exe_path": self.exe_path,
            "sha256": self.sha256,
            "signature": self.signature.to_dict() if self.signature else None,
            "seen_count": self.seen_count,
            "first_seen": self.first_seen,
            "score": self.score,
            "severity": self.severity,
            "verdict": self.verdict,
            "alerts": [a.to_dict() for a in self.alerts],
        }


def _endpoint(addr: str, port: int) -> str:
    return f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
