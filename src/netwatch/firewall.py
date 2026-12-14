from __future__ import annotations

import logging
from ipaddress import ip_address
import re
from dataclasses import dataclass

from netwatch.models import ConnectionRecord
from netwatch.powershell import object_rows, ps_quote, run_ps

log = logging.getLogger("netwatch.firewall")


PREFIX = "Netwatch_Block_"
MAX_NAME_LEN = 60


@dataclass
class FirewallResult:
    ok: bool
    executed: bool
    command: str
    output: str


def sanitize(text: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_.-]", "_", text)
    return clean[:32] if clean else "unknown"


def rule_name(rec: ConnectionRecord, kind: str = "EXE") -> str:
    name = rec.process_name or f"pid{rec.pid}"
    base = f"{PREFIX}{sanitize(name)}_{rec.pid}_{sanitize(kind)}"
    return base[:MAX_NAME_LEN]


def build_block_program_command(rec: ConnectionRecord) -> str | None:
    if not rec.exe_path:
        return None
    return (
        f"New-NetFirewallRule -DisplayName {ps_quote(rule_name(rec, 'EXE'))} "
        f"-Direction Outbound -Action Block -Program {ps_quote(rec.exe_path)} "
        f"-Profile Any"
    )


def build_block_ip_command(rec: ConnectionRecord) -> str | None:
    try:
        addr = ip_address(rec.remote_addr or "")
    except ValueError:
        return None
    if addr.is_unspecified or "%" in str(addr):
        return None
    return (
        f"New-NetFirewallRule -DisplayName {ps_quote(rule_name(rec, 'IP'))} "
        f"-Direction Outbound -Action Block -RemoteAddress {ps_quote(str(addr))} "
        f"-Profile Any"
    )


def apply_command(command: str, dry_run: bool = True) -> FirewallResult:
    if dry_run:
        return FirewallResult(True, False, command, "DRY-RUN: no aplicado")
    rc, out, err = run_ps(command, timeout=20.0)
    ok = rc == 0
    if not ok:
        log.warning("Regla de firewall rechazada rc=%s: %s", rc, err[:200])
    return FirewallResult(ok, True, command, (out if ok else err or out).strip())


class FirewallError(RuntimeError):
    pass


def list_rules() -> list[dict[str, str]]:
    script = (
        "$rs = Get-NetFirewallRule -ErrorAction Stop | Where-Object DisplayName -like "
        f"{ps_quote(PREFIX + '*')} | "
        "Select-Object DisplayName,Enabled,Action,Direction;"
        "ConvertTo-Json -InputObject @($rs) -Compress"
    )
    rc, out, err = run_ps(script, timeout=15.0)
    if rc != 0 or not out.strip():
        raise FirewallError(err.strip() or "No se pudieron listar las reglas")
    try:
        rows = object_rows(out)
    except ValueError as exc:
        raise FirewallError("Respuesta inválida del firewall") from exc
    return [
        {
            "DisplayName": str(r.get("DisplayName", "")),
            "Enabled": str(r.get("Enabled", "")),
            "Action": str(r.get("Action", "")),
            "Direction": str(r.get("Direction", "")),
        }
        for r in rows if str(r.get("DisplayName", "")).startswith(PREFIX)
    ]


def remove_rule(display_name: str) -> FirewallResult:
    if not display_name.startswith(PREFIX) or not re.fullmatch(r"[A-Za-z0-9_.-]+", display_name):
        return FirewallResult(False, False, "", "Nombre fuera del ámbito de netwatch")
    command = f"Remove-NetFirewallRule -DisplayName {ps_quote(display_name)}"
    rc, out, err = run_ps(command, timeout=15.0)
    return FirewallResult(rc == 0, True, command, (out or err).strip())


def remove_all() -> tuple[int, int]:
    rules = list_rules()
    ok = 0
    for rule in rules:
        if remove_rule(rule["DisplayName"]).ok:
            ok += 1
    return ok, len(rules)
