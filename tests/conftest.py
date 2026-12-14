from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def windows_paths(monkeypatch):
    for name, value in {
        "WINDIR": r"C:\Windows",
        "TEMP": r"C:\Users\d\AppData\Local\Temp",
        "TMP": r"C:\Users\d\AppData\Local\Temp",
        "USERPROFILE": r"C:\Users\d",
        "APPDATA": r"C:\Users\d\AppData\Roaming",
        "LOCALAPPDATA": r"C:\Users\d\AppData\Local",
    }.items():
        monkeypatch.setenv(name, value)

from netwatch.models import ConnectionRecord, SignatureInfo


@pytest.fixture
def make_rec():
    def factory(**overrides) -> ConnectionRecord:
        base = dict(
            proto="TCP",
            local_addr="10.0.0.5",
            local_port=51000,
            remote_addr="142.250.200.14",
            remote_port=443,
            status="ESTABLISHED",
            pid=1000,
            process_name="app.exe",
            exe_path=r"C:\Program Files\App\app.exe",
            sha256=None,
            signature=SignatureInfo("Valid", "ACME SA"),
        )
        base.update(overrides)
        return ConnectionRecord(**base)

    return factory
