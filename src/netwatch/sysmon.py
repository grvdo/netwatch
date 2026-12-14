from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

from netwatch.powershell import as_int, object_rows, run_ps

log = logging.getLogger("netwatch.sysmon")

SYSMON_LOG = "Microsoft-Windows-Sysmon/Operational"
SYSMON_NETWORK_EVENT_ID = 3


_available: Optional[bool] = None


@dataclass
class SysmonEvent:
    time: str
    image: str
    dst_ip: str
    dst_port: int


def is_sysmon_available(force: bool = False) -> bool:
    global _available
    if _available is not None and not force:
        return _available
    script = (
        "$l = Get-WinEvent -ListLog "
        f"'{SYSMON_LOG}' -ErrorAction SilentlyContinue | "
        "Select-Object -First 1 -Property LogName;"
        "ConvertTo-Json -InputObject $l -Compress"
    )
    rc, out, _ = run_ps(script, timeout=10.0)
    _available = rc == 0 and "LogName" in out
    return _available


def recent_network_events(minutes: int = 5, max_events: int = 50) -> list[SysmonEvent]:
    if not is_sysmon_available():
        return []
    script = (
        f"$since = (Get-Date).AddMinutes(-{int(minutes)});"
        "$ev = Get-WinEvent -FilterHashtable @{ "
        f"LogName='{SYSMON_LOG}'; Id={SYSMON_NETWORK_EVENT_ID}; StartTime=$since "
        f"}} -MaxEvents {int(max_events)} -ErrorAction SilentlyContinue;"
        "$out = foreach ($e in $ev) {"
        "  $x = [xml]$e.ToXml(); $d = @{};"
        "  foreach ($i in $x.Event.EventData.Data) { $d[$i.Name] = [string]$i.'#text' }"
        "  [pscustomobject]@{ Time=[string]$e.TimeCreated; Image=$d['Image'];"
        "    DstIp=$d['DestinationIp']; DstPort=$d['DestinationPort'];"
        "  }"
        "};"
        "ConvertTo-Json -InputObject @($out) -Compress"
    )
    rc, out, err = run_ps(script, timeout=15.0)
    if rc != 0 or not out.strip():
        log.debug("Sin eventos Sysmon ID 3 (rc=%s): %s", rc, err[:120])
        return []
    try:
        rows = object_rows(out)
    except ValueError:
        return []
    events: list[SysmonEvent] = []
    for row in rows:
        try:
            events.append(
                SysmonEvent(
                    time=str(row.get("Time", "")),
                    image=str(row.get("Image", "")),
                    dst_ip=str(row.get("DstIp") or ""),
                    dst_port=as_int(row.get("DstPort")),
                )
            )
        except (TypeError, ValueError):
            continue
    return events


def destination_counts(minutes: int = 5) -> dict[str, int]:
    return count_destinations(recent_network_events(minutes=minutes))


def count_destinations(events: list[SysmonEvent]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for ev in events:
        if ev.dst_ip:
            counts[ev.dst_ip] = counts.get(ev.dst_ip, 0) + 1
    return counts
