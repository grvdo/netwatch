from __future__ import annotations

import base64
import ctypes
import json
import logging
import sys
import subprocess

log = logging.getLogger("netwatch.powershell")

POWERSHELL_EXE = "powershell.exe"
DEFAULT_TIMEOUT = 20.0


_UTF8_PROLOGUE = (
    "$ErrorActionPreference='Stop';"
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
)


def encode_command(script: str) -> str:
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def run_ps(script: str, timeout: float = DEFAULT_TIMEOUT) -> tuple[int, str, str]:
    full = _UTF8_PROLOGUE + script
    cmd = [
        POWERSHELL_EXE,
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        encode_command(full),
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        log.warning("Timeout (%.1fs) ejecutando script de PowerShell", timeout)
        return 124, "", "timeout"
    except OSError as exc:
        log.error("No se pudo invocar PowerShell: %s", exc)
        return 127, "", str(exc)

    stdout = proc.stdout.decode("utf-8", errors="replace")
    stderr = proc.stderr.decode("utf-8", errors="replace")
    return proc.returncode, stdout, stderr


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def object_rows(output: str) -> list[dict[str, object]]:
    data: object = json.loads(output)
    if data is None:
        return []
    if isinstance(data, dict):
        return [data]
    if not isinstance(data, list):
        raise ValueError("Se esperaba un objeto JSON o una lista")
    return [row for row in data if isinstance(row, dict)]


def as_int(value: object) -> int:
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return int(value)
    if value is None:
        return 0
    raise ValueError("Se esperaba un entero")
