from __future__ import annotations

import ipaddress
import ntpath
from dataclasses import dataclass
from typing import TypedDict
import os
import time
from typing import Iterable, Optional

from netwatch.models import Alert, ConnectionRecord

class Rule(TypedDict):
    title: str
    weight: int


RULES: dict[str, Rule] = {
    "R001": {"title": "Ejecutable en carpeta Temp", "weight": 40},
    "R002": {"title": "Ejecutable en carpeta Downloads", "weight": 35},
    "R003": {"title": "Ejecutable en AppData\\Roaming", "weight": 20},
    "R004": {"title": "Ejecutable en AppData\\Local", "weight": 10},
    "R010": {"title": "Binario sin firma digital", "weight": 25},
    "R011": {"title": "Firma digital inválida", "weight": 75},
    "R012": {"title": "Masquerading de binario de sistema", "weight": 55},
    "R020": {"title": "Socket con extremo remoto público", "weight": 5},
    "R021": {"title": "Conexión externa persistente", "weight": 15},
    "R030": {"title": "Patrón combo (ruta/firma sospechosa + Internet)", "weight": 30},
    "R050": {"title": "Destino observado por Sysmon ID 3", "weight": 10},
}


PERSIST_MIN_SEEN = 3

LOCALAPPDATA_ALLOWLIST = {"programs", "microsoft", "packages", "apps"}

SYSTEM_BINARY_NAMES = {
    "svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "winlogon.exe",
    "smss.exe", "wininit.exe", "dllhost.exe", "conhost.exe", "spoolsv.exe",
    "taskhostw.exe",
}

SUSPICIOUS_TRIGGERS = {"R001", "R002", "R003", "R004", "R010", "R011", "R012"}


def is_external_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


def under_any(path: str, roots: Iterable[Optional[str]]) -> bool:
    p = ntpath.normcase(ntpath.normpath(path))
    for root in roots:
        if not root:
            continue
        r = ntpath.normcase(ntpath.normpath(root))
        if p == r or p.startswith(r + ntpath.sep):
            return True
    return False


def _env(name: str) -> Optional[str]:
    return os.environ.get(name) or None


def _temp_roots() -> list[Optional[str]]:
    windir = _env("WINDIR") or r"C:\Windows"
    return [
        _env("TEMP"),
        _env("TMP"),
        ntpath.join(_env("LOCALAPPDATA") or "", "Temp"),
        ntpath.join(windir, "Temp"),
        r"C:\Temp",
    ]


def _downloads_roots() -> list[Optional[str]]:
    user = _env("USERPROFILE")
    if not user:
        return []
    return [
        ntpath.join(user, "Downloads"),
        ntpath.join(user, "OneDrive", "Downloads"),
        ntpath.join(user, "OneDrive", "Escritorio", "Downloads"),
    ]


def _roaming_roots() -> list[Optional[str]]:
    return [_env("APPDATA")]


def _local_roots() -> list[Optional[str]]:
    return [_env("LOCALAPPDATA")]


def _in_local_allowlist(path: str) -> bool:
    local = _env("LOCALAPPDATA")
    if not local:
        return False
    p = ntpath.normcase(ntpath.normpath(path))
    base = ntpath.normcase(ntpath.normpath(local))
    if not p.startswith(base + ntpath.sep):
        return False
    rel = p[len(base) + 1 :]
    first = rel.split(ntpath.sep, 1)[0]
    return first in LOCALAPPDATA_ALLOWLIST


ConnectionKey = tuple[str, int, str, str, int, str | None, int | None]


@dataclass(frozen=True)
class Observation:
    count: int
    first: float
    last: float


class AnalysisState:
    def __init__(self, ttl_seconds: float = 900.0) -> None:
        self.ttl = ttl_seconds
        self._seen: dict[ConnectionKey, Observation] = {}

    @staticmethod
    def key_of(rec: ConnectionRecord) -> ConnectionKey:
        return (rec.proto, rec.pid, rec.exe_path or rec.process_name or "?",
                rec.local_addr, rec.local_port, rec.remote_addr, rec.remote_port)

    def bump(self, records: list[ConnectionRecord], now: float | None = None) -> None:
        now = time.time() if now is None else now
        current: dict[ConnectionKey, Observation] = {}
        for rec in records:
            key = self.key_of(rec)
            if key not in current:
                prev = self._seen.get(key)
                current[key] = (Observation(prev.count + 1, prev.first, now)
                                if prev and now - prev.last <= self.ttl
                                else Observation(1, now, now))
            obs = current[key]
            rec.seen_count = obs.count
            rec.first_seen = time.strftime("%H:%M:%S", time.localtime(obs.first))
        self._seen = current

    def prime(self, key: ConnectionKey, times: int, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self._seen[key] = Observation(max(times, 1), now, now)


def analyze(
    records: list[ConnectionRecord],
    state: Optional[AnalysisState] = None,
    sysmon_dst: Optional[dict[str, int]] = None,
    now: Optional[float] = None,
) -> list[ConnectionRecord]:
    now = now if now is not None else time.time()
    for rec in records:
        rec.alerts = []

    if state is not None:
        state.bump(records, now)

    for rec in records:
        _evaluate(rec, sysmon_dst or {})
    return records


def _alert(rec: ConnectionRecord, rule_id: str, detail: str) -> None:
    meta = RULES[rule_id]
    rec.add_alert(Alert(rule_id, meta["title"], detail, meta["weight"]))


def _evaluate(rec: ConnectionRecord, sysmon_dst: dict[str, int]) -> None:
    exe = rec.exe_path


    if exe:
        if under_any(exe, _temp_roots()):
            _alert(rec, "R001", f"Binario ejecutándose desde: {exe}")
        elif under_any(exe, _downloads_roots()):
            _alert(rec, "R002", f"Binario ejecutándose desde: {exe}")
        elif under_any(exe, _roaming_roots()):
            _alert(rec, "R003", f"Binario ejecutándose desde: {exe}")
        elif under_any(exe, _local_roots()) and not _in_local_allowlist(exe):
            _alert(rec, "R004", f"Binario ejecutándose desde: {exe}")


    sig = rec.signature
    if sig is not None and exe:
        if sig.status == "NotSigned":
            _alert(rec, "R010", f"Sin firma digital válida: {exe}")
        elif sig.is_invalid:
            _alert(rec, "R011", f"Firma inválida ({sig.status}): {exe}")


    if exe and rec.process_name:
        name = rec.process_name.lower()
        windir = ntpath.normcase(ntpath.normpath(_env("WINDIR") or r"C:\Windows"))
        exe_norm = ntpath.normcase(ntpath.normpath(exe))
        if name in SYSTEM_BINARY_NAMES and not exe_norm.startswith(windir + ntpath.sep):
            _alert(
                rec, "R012",
                f"'{rec.process_name}' fuera de su ruta legítima: {exe}",
            )


    external = is_external_ip(rec.remote_addr)
    is_active_out = rec.proto == "UDP" or rec.status in {"ESTABLISHED", "SYN_SENT"}
    if external and is_active_out:
        _alert(rec, "R020", f"Extremo remoto {rec.remote_display} ({rec.status})")
        if (
            rec.proto == "TCP"
            and rec.status == "ESTABLISHED"
            and rec.seen_count >= PERSIST_MIN_SEEN
        ):
            _alert(
                rec, "R021",
                f"Conexión persistente a {rec.remote_display} "
                f"({rec.seen_count} sondeos desde {rec.first_seen or '—'})",
            )


    if external and is_active_out and any(rec.has_rule(t) for t in SUSPICIOUS_TRIGGERS):
        _alert(
            rec, "R030",
            f"Binario sospechoso comunicando con Internet: {rec.remote_display}",
        )


    if rec.remote_addr and rec.remote_addr in sysmon_dst:
        _alert(
            rec, "R050",
            f"Sysmon ID 3 registró {rec.remote_addr} "
            f"({sysmon_dst[rec.remote_addr]} eventos recientes)",
        )
