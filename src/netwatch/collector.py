from __future__ import annotations

import hashlib
import logging
import os
import socket
from itertools import islice
from typing import Callable, Optional, TypedDict

import psutil

from netwatch.models import ConnectionRecord, SignatureInfo
from netwatch.powershell import as_int, object_rows, ps_quote, run_ps

log = logging.getLogger("netwatch.collector")

RunPS = Callable[[str, float], tuple[int, str, str]]


_HASH_CHUNK = 1024 * 1024

_CACHE_MAX = 4096


class CollectionError(RuntimeError):
    pass


class RawSocket(TypedDict):
    proto: str
    la: str
    lp: int
    ra: str
    rp: int
    st: str
    pid: int


class HashCache:
    def __init__(self, maxsize: int = _CACHE_MAX) -> None:
        if maxsize < 1:
            raise ValueError("maxsize debe ser positivo")
        self._maxsize = maxsize
        self._entries: dict[str, tuple[int, int, str]] = {}

    def get(self, path: str) -> Optional[str]:
        try:
            st = os.stat(path)
        except OSError:
            self._entries.pop(os.path.normcase(path), None)
            return None
        key = os.path.normcase(path)
        cached = self._entries.get(key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
        digest = self._compute(path)
        if digest is None:
            return None
        if key not in self._entries and len(self._entries) >= self._maxsize:
            self._entries.pop(next(iter(self._entries)))
        self._entries[key] = (st.st_mtime_ns, st.st_size, digest)
        return digest

    @staticmethod
    def _compute(path: str) -> Optional[str]:
        sha = hashlib.sha256()
        try:
            with open(path, "rb") as fh:
                while True:
                    block = fh.read(_HASH_CHUNK)
                    if not block:
                        break
                    sha.update(block)
        except OSError as exc:
            log.debug("No se pudo hashear %s: %s", path, exc)
            return None
        return sha.hexdigest()


class SignatureCache:
    def __init__(self, maxsize: int = _CACHE_MAX) -> None:
        if maxsize < 1:
            raise ValueError("maxsize debe ser positivo")
        self._maxsize = maxsize
        self._entries: dict[str, tuple[int, int, SignatureInfo]] = {}

    def lookup_fresh(self, path: str) -> Optional[SignatureInfo]:
        try:
            st = os.stat(path)
        except OSError:
            return None
        cached = self._entries.get(os.path.normcase(path))
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
        return None

    def store(self, path: str, info: SignatureInfo) -> None:
        try:
            st = os.stat(path)
        except OSError:
            return
        key = os.path.normcase(path)
        if key not in self._entries and len(self._entries) >= self._maxsize:
            self._entries.pop(next(iter(self._entries)))
        self._entries[key] = (st.st_mtime_ns, st.st_size, info)


class Collector:
    def __init__(
        self,
        verify_signatures: bool = True,
        use_cim_fallback: bool = True,
        run_ps_fn: RunPS = run_ps,
    ) -> None:
        self.verify_signatures = verify_signatures
        self.use_cim_fallback = use_cim_fallback
        self._run_ps = run_ps_fn
        self._hashes = HashCache()
        self._signatures = SignatureCache()


    def snapshot(self) -> list[ConnectionRecord]:
        raw = self._enumerate()
        records = [
            ConnectionRecord(
                proto=item["proto"],
                local_addr=item["la"],
                local_port=item["lp"],
                remote_addr=item["ra"] or None,
                remote_port=item["rp"] or None,
                status=item["st"] or "—",
                pid=item["pid"],
            )
            for item in raw
        ]
        self._enrich_processes(records)
        self._enrich_binaries(records)
        return records


    def _enumerate(self) -> list[RawSocket]:
        try:
            return self._enumerate_psutil()
        except (psutil.Error, OSError, RuntimeError) as exc:
            log.warning("psutil falló (%s); usando fallback PowerShell", exc)
            return self._enumerate_powershell()

    @staticmethod
    def _enumerate_psutil() -> list[RawSocket]:
        out: list[RawSocket] = []
        for s in psutil.net_connections(kind="inet"):
            proto = "TCP" if s.type == socket.SOCK_STREAM else (
                "UDP" if s.type == socket.SOCK_DGRAM else f"?{s.type}"
            )
            out.append(
                {
                    "proto": proto,
                    "la": s.laddr.ip if s.laddr else "",
                    "lp": s.laddr.port if s.laddr else 0,
                    "ra": s.raddr.ip if s.raddr else "",
                    "rp": s.raddr.port if s.raddr else 0,
                    "st": (s.status or "").upper() if proto == "TCP" else "—",
                    "pid": s.pid or 0,
                }
            )
        return out

    def _enumerate_powershell(self) -> list[RawSocket]:
        script = (
            "$t = Get-NetTCPConnection | Select-Object "
            "@{n='proto';e={'TCP'}},@{n='la';e={$_.LocalAddress}},"
            "@{n='lp';e={$_.LocalPort}},@{n='ra';e={$_.RemoteAddress}},"
            "@{n='rp';e={$_.RemotePort}},@{n='st';e={$_.State}},"
            "@{n='pid';e={$_.OwningProcess}};"
            "$u = Get-NetUDPEndpoint | Select-Object "
            "@{n='proto';e={'UDP'}},@{n='la';e={$_.LocalAddress}},"
            "@{n='lp';e={$_.LocalPort}},@{n='ra';e={''}},"
            "@{n='rp';e={0}},@{n='st';e={''}},"
            "@{n='pid';e={$_.OwningProcess}};"
            "ConvertTo-Json -InputObject @(@($t) + @($u) | Where-Object { $_ }) -Compress"
        )
        rc, out, err = self._run_ps(script, 10.0)
        if rc != 0 or not out.strip():
            raise CollectionError(err.strip() or "No se pudo leer la tabla de sockets")
        try:
            rows = object_rows(out)
        except ValueError as exc:
            raise CollectionError("Respuesta inválida al leer sockets") from exc
        records: list[RawSocket] = []
        for row in rows:
            proto = str(row.get("proto") or "").upper()
            if proto not in {"TCP", "UDP"} or not row.get("la"):
                continue
            try:
                records.append(RawSocket(proto=proto, la=str(row["la"]), lp=as_int(row.get("lp")),
                                         ra=str(row.get("ra") or ""), rp=as_int(row.get("rp")),
                                         st=str(row.get("st") or "").upper(), pid=as_int(row.get("pid"))))
            except ValueError:
                log.debug("Se omitió una fila de sockets inválida")
        if rows and not records:
            raise CollectionError("La tabla de sockets no contiene filas válidas")
        return records

    def _enrich_processes(self, records: list[ConnectionRecord]) -> None:
        by_pid: dict[int, tuple[str | None, str | None]] = {}
        missing_exe: set[int] = set()
        for rec in records:
            if rec.pid <= 4:
                rec.process_name = "System" if rec.pid == 4 else None
                continue
            # Windows reutiliza PID; no se conserva esta asociación entre sondeos.
            if rec.pid not in by_pid:
                by_pid[rec.pid] = self._query_process(rec.pid)
            rec.process_name, rec.exe_path = by_pid[rec.pid]
            if not rec.exe_path:
                missing_exe.add(rec.pid)
        if missing_exe and self.use_cim_fallback:
            self._cim_fill(recs=records, pids=missing_exe)

    @staticmethod
    def _query_process(pid: int) -> tuple[Optional[str], Optional[str]]:
        try:
            proc = psutil.Process(pid)
            name: Optional[str] = proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return None, None
        try:
            exe: Optional[str] = proc.exe()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            exe = None
        return name, exe

    def _cim_fill(self, recs: list[ConnectionRecord], pids: set[int]) -> None:
        pids = {p for p in pids if p > 0}
        if not pids:
            return
        filtro = " OR ".join(f"ProcessId={p}" for p in sorted(pids))
        script = (
            "$rs = Get-CimInstance -ClassName Win32_Process -Filter "
            f"'{filtro}' | Select-Object ProcessId,Name,ExecutablePath;"
            "ConvertTo-Json -InputObject @($rs) -Compress"
        )
        rc, out, _ = self._run_ps(script, 10.0)
        if rc != 0 or not out.strip():
            return
        try:
            rows = object_rows(out)
        except ValueError:
            log.debug("CIM devolvió datos no válidos")
            return
        by_pid: dict[int, tuple[object, object]] = {}
        for row in rows:
            try:
                pid = as_int(row.get("ProcessId"))
            except ValueError:
                continue
            by_pid[pid] = (row.get("Name"), row.get("ExecutablePath"))
        for rec in recs:
            info = by_pid.get(rec.pid)
            if info:
                rec.process_name = rec.process_name or (str(info[0]) if info[0] else None)
                rec.exe_path = rec.exe_path or (str(info[1]) if info[1] else None)


    def _enrich_binaries(self, records: list[ConnectionRecord]) -> None:
        unique_paths: dict[str, ConnectionRecord] = {}
        for rec in records:
            if not rec.exe_path:
                continue
            if rec.sha256 is None:
                rec.sha256 = self._hashes.get(rec.exe_path)
            key = os.path.normcase(rec.exe_path)
            unique_paths.setdefault(key, rec)

        if not unique_paths:
            return

        if self.verify_signatures:
            pending = {
                path: rec
                for path, rec in unique_paths.items()
                if self._signatures.lookup_fresh(path) is None
                and rec.signature is None
            }
            paths = iter(pending)
            # La línea de comandos de Windows tiene un límite incluso con -EncodedCommand.
            while batch := list(islice(paths, 8)):
                for path, info in self._verify_signatures_batch(batch).items():
                    if path not in pending:
                        continue
                    if info.status != "UnknownError":
                        self._signatures.store(path, info)
                    pending[path].signature = info

        for rec in records:
            if rec.exe_path and rec.signature is None:
                original = unique_paths[os.path.normcase(rec.exe_path)]
                rec.signature = original.signature or self._signatures.lookup_fresh(rec.exe_path)

    def _verify_signatures_batch(
        self, paths: list[str]
    ) -> dict[str, SignatureInfo]:
        path_list = ",".join(ps_quote(path) for path in paths)
        script = (
            f"$paths = @({path_list});"
            "$rs = foreach ($p in $paths) {"
            "  $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue;"
            "  if ($s) {"
            "    [pscustomobject]@{ Path=$p; Status=[string]$s.Status;"
            "      Msg=[string]$s.StatusMessage;"
            "      Signer=[string]$s.SignerCertificate.Subject }"
            "  } else {"
            "    [pscustomobject]@{ Path=$p; Status='UnknownError';"
            "      Msg='NoSignatureResult'; Signer='' }"
            "  }"
            "};"
            "ConvertTo-Json -InputObject @($rs) -Compress"
        )
        rc, out, err = self._run_ps(script, 25.0)
        if rc != 0 or not out.strip():
            log.warning("Verificación de firmas falló: rc=%s err=%s", rc, err[:200])
            return {p: SignatureInfo("UnknownError", "", "PowerShell error") for p in paths}
        try:
            rows = object_rows(out)
        except ValueError:
            log.error("JSON inválido en resultado de firmas")
            return {p: SignatureInfo("UnknownError", "", "JSON error") for p in paths}

        results: dict[str, SignatureInfo] = {}
        by_norm = {os.path.normcase(p): p for p in paths}
        for row in rows:
            raw_path = str(row.get("Path", ""))
            key = by_norm.get(os.path.normcase(raw_path))
            if key is None:
                continue
            results[key] = SignatureInfo(
                status=str(row.get("Status", "UnknownError")),
                signer=str(row.get("Signer", "")),
                message=str(row.get("Msg", "")),
            )

        for p in paths:
            results.setdefault(p, SignatureInfo("UnknownError", "", "No result"))
        return results
