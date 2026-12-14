from __future__ import annotations

import hashlib
import os
import ntpath
from typing import TypedDict

from netwatch.analyzer import AnalysisState
from netwatch.models import ConnectionRecord, SignatureInfo


def _fake_sha256(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _env_path(env_var: str, *parts: str, default_base: str = "") -> str:
    base = os.environ.get(env_var) or default_base
    return ntpath.join(base, *parts)


class SimulatedFlow(TypedDict):
    proto: str
    la: str
    lp: int
    ra: str | None
    rp: int | None
    st: str
    pid: int
    name: str
    exe: str
    sig: str
    signer: str
    persist: int


class SimCollector:
    def __init__(self) -> None:
        self.state = AnalysisState()
        self.tick = 0

        self.sysmon_dst: dict[str, int] = {"185.233.100.7": 4, "45.61.3.88": 2}

        temp_exe = _env_path(
            "TEMP", "update_agent.exe",
            default_base=r"C:\Windows\Temp",
        )
        downloads_exe = _env_path(
            "USERPROFILE", "Downloads", "sys_upd_helper.exe",
            default_base=r"C:\Users\demo",
        )
        roaming_exe = _env_path(
            "APPDATA", "svchost.exe", default_base=r"C:\Users\demo\AppData\Roaming",
        )
        local_programs_exe = _env_path(
            "LOCALAPPDATA", "Programs", "Teams", "ms-teams.exe",
            default_base=r"C:\Users\demo\AppData\Local",
        )


        self._flows: list[SimulatedFlow] = [
            {
                "proto": "TCP", "la": "10.0.0.15", "lp": 51344,
                "ra": "185.233.100.7", "rp": 4444, "st": "ESTABLISHED",
                "pid": 7741, "name": "update_agent.exe", "exe": temp_exe,
                "sig": "NotSigned", "signer": "", "persist": 9,
            },
            {
                "proto": "TCP", "la": "10.0.0.15", "lp": 51777,
                "ra": "45.61.3.88", "rp": 8333, "st": "SYN_SENT",
                "pid": 3120, "name": "sys_upd_helper.exe", "exe": downloads_exe,
                "sig": "NotSigned", "signer": "", "persist": 0,
            },
            {
                "proto": "TCP", "la": "10.0.0.15", "lp": 49812,
                "ra": "91.240.77.12", "rp": 8080, "st": "ESTABLISHED",
                "pid": 666, "name": "svchost.exe", "exe": roaming_exe,
                "sig": "NotSigned", "signer": "", "persist": 5,
            },
            {
                "proto": "TCP", "la": "10.0.0.15", "lp": 51022,
                "ra": "142.250.200.14", "rp": 443, "st": "ESTABLISHED",
                "pid": 4821, "name": "chrome.exe",
                "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "sig": "Valid", "signer": "Google LLC", "persist": 12,
            },
            {
                "proto": "TCP", "la": "10.0.0.15", "lp": 50931,
                "ra": "52.113.194.132", "rp": 443, "st": "ESTABLISHED",
                "pid": 8902, "name": "ms-teams.exe", "exe": local_programs_exe,
                "sig": "Valid", "signer": "Microsoft Corporation", "persist": 0,
            },
            {
                "proto": "UDP", "la": "10.0.0.15", "lp": 5353,
                "ra": "224.0.0.251", "rp": 5353, "st": "—",
                "pid": 1208, "name": "svchost.exe",
                "exe": r"C:\Windows\System32\svchost.exe",
                "sig": "Valid", "signer": "Microsoft Windows", "persist": 0,
            },
            {
                "proto": "UDP", "la": "10.0.0.15", "lp": 54418,
                "ra": "8.8.8.8", "rp": 53, "st": "—",
                "pid": 4821, "name": "chrome.exe",
                "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "sig": "Valid", "signer": "Google LLC", "persist": 0,
            },
            {
                "proto": "TCP", "la": "0.0.0.0", "lp": 135,
                "ra": "0.0.0.0", "rp": 0, "st": "LISTEN",
                "pid": 1208, "name": "svchost.exe",
                "exe": r"C:\Windows\System32\svchost.exe",
                "sig": "Valid", "signer": "Microsoft Windows", "persist": 0,
            },
            {
                "proto": "UDP", "la": "10.0.0.15", "lp": 1194,
                "ra": "203.0.113.10", "rp": 1194, "st": "—",
                "pid": 5417, "name": "openvpn.exe",
                "exe": r"C:\Program Files\OpenVPN\bin\openvpn.exe",
                "sig": "Valid", "signer": "OpenVPN Inc", "persist": 0,
            },
        ]


        for flow in self._flows:
            if flow["persist"] > 0:
                rec = self._to_record(flow)
                self.state.prime(
                    AnalysisState.key_of(rec), max(flow["persist"] - 1, 1)
                )


    def _to_record(self, flow: SimulatedFlow) -> ConnectionRecord:
        return ConnectionRecord(
            proto=flow["proto"],
            local_addr=flow["la"],
            local_port=flow["lp"],
            remote_addr=flow["ra"] or None,
            remote_port=flow["rp"] or None,
            status=flow["st"],
            pid=flow["pid"],
            process_name=flow["name"],
            exe_path=flow["exe"],
            sha256=_fake_sha256(flow["exe"] + "|" + flow["name"]),
            signature=SignatureInfo(
                status=flow["sig"],
                signer=flow["signer"],
                message="Simulado",
            ),
        )

    def snapshot(self) -> list[ConnectionRecord]:
        self.tick += 1
        records: list[ConnectionRecord] = []
        for flow in self._flows:
            item = flow.copy()

            if item["name"] == "sys_upd_helper.exe" and self.tick % 2 == 0:
                item["st"] = "ESTABLISHED"
            records.append(self._to_record(item))
        return records
