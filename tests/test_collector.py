from __future__ import annotations

import json
import os
import socket
from types import SimpleNamespace as NS

import psutil
import pytest

from netwatch import collector as col_mod
from netwatch.collector import Collector, HashCache, SignatureCache
from netwatch.models import ConnectionRecord, SignatureInfo


class TestHashCache:
    def test_computes_and_caches(self, tmp_path):
        f = tmp_path / "bin.exe"
        f.write_bytes(b"contenido-de-prueba")
        cache = HashCache()
        h1 = cache.get(str(f))
        assert h1 and len(h1) == 64
        assert cache.get(str(f)) == h1

    def test_recomputes_when_file_changes(self, tmp_path):
        f = tmp_path / "bin.exe"
        f.write_bytes(b"v1")
        cache = HashCache()
        h1 = cache.get(str(f))
        f.write_bytes(b"v2-distinto")
        st = f.stat()
        os.utime(str(f), (st.st_atime, st.st_mtime + 5))
        h2 = cache.get(str(f))
        assert h2 != h1

    def test_missing_file_returns_none(self, tmp_path):
        assert HashCache().get(str(tmp_path / "nope.exe")) is None


class TestSignatureCache:
    def test_store_and_lookup(self, tmp_path):
        f = tmp_path / "a.exe"
        f.write_bytes(b"x")
        cache = SignatureCache()
        assert cache.lookup_fresh(str(f)) is None
        cache.store(str(f), SignatureInfo("Valid", "ACME"))
        got = cache.lookup_fresh(str(f))
        assert got and got.status == "Valid"

    def test_lookup_invalidated_by_mtime(self, tmp_path):
        f = tmp_path / "a.exe"
        f.write_bytes(b"x")
        cache = SignatureCache()
        cache.store(str(f), SignatureInfo("Valid"))
        import os

        st = f.stat()
        os.utime(str(f), (st.st_atime, st.st_mtime + 9))
        assert cache.lookup_fresh(str(f)) is None


class TestPsutilCorrelation:
    def _patch_enumerate(self, monkeypatch, sconns):
        monkeypatch.setattr(col_mod.psutil, "net_connections", lambda kind="inet": sconns)

    def test_merge_socket_and_process(self, monkeypatch, tmp_path):
        exe = tmp_path / "myapp.exe"
        exe.write_bytes(b"MZ")
        self._patch_enumerate(monkeypatch, [
            NS(type=socket.SOCK_STREAM,
               laddr=NS(ip="10.0.0.5", port=51000),
               raddr=NS(ip="8.8.8.8", port=53),
               status="ESTABLISHED", pid=4242),
            NS(type=socket.SOCK_DGRAM,
               laddr=NS(ip="10.0.0.5", port=5353),
               raddr=(),
               status="NONE", pid=999),
        ])

        class FakeProc:
            def __init__(self, pid):
                self.pid = pid

            def name(self):
                return "myapp.exe"

            def exe(self):
                return str(exe)

        monkeypatch.setattr(col_mod.psutil, "Process", FakeProc)
        col = Collector(verify_signatures=False, use_cim_fallback=False)
        recs = col.snapshot()

        tcp = next(r for r in recs if r.proto == "TCP")
        assert tcp.pid == 4242
        assert tcp.process_name == "myapp.exe"
        assert tcp.exe_path == str(exe)
        assert tcp.remote_display == "8.8.8.8:53"
        assert tcp.status == "ESTABLISHED"
        assert tcp.sha256

        udp = next(r for r in recs if r.proto == "UDP")
        assert udp.remote_addr is None
        assert udp.status == "—"

    def test_process_gone_degrades_gracefully(self, monkeypatch):
        self._patch_enumerate(monkeypatch, [
            NS(type=socket.SOCK_STREAM, laddr=NS(ip="127.0.0.1", port=80),
               raddr=NS(ip="127.0.0.1", port=80), status="LISTEN", pid=7777),
        ])

        def boom(pid):
            raise psutil.NoSuchProcess(pid)

        monkeypatch.setattr(col_mod.psutil, "Process", boom)
        col = Collector(verify_signatures=False, use_cim_fallback=False)
        recs = col.snapshot()
        assert len(recs) == 1
        assert recs[0].process_name is None
        assert recs[0].exe_path is None


class TestSignatureBatch:
    def test_one_ps_call_for_two_records_and_cache_hit(self, monkeypatch, tmp_path):
        exe = tmp_path / "shared.exe"
        exe.write_bytes(b"MZ-shared")
        col = Collector(verify_signatures=True)
        calls: list[list[str]] = []

        def fake_batch(paths):
            calls.append(list(paths))
            return {p: SignatureInfo("Valid", "ACME SA") for p in paths}

        monkeypatch.setattr(col, "_verify_signatures_batch", fake_batch)
        recs = [
            ConnectionRecord("TCP", "10.0.0.5", 1000 + i, "8.8.8.8", 443,
                             "ESTABLISHED", 100 + i, exe_path=str(exe))
            for i in range(2)
        ]
        col._enrich_binaries(recs)
        assert len(calls) == 1
        assert len(calls[0]) == 1
        assert all(r.signature and r.signature.is_valid for r in recs)


        fresh = [ConnectionRecord("TCP", "10.0.0.5", 2000, "8.8.8.8", 443,
                                  "ESTABLISHED", 300, exe_path=str(exe))]
        col._enrich_binaries(fresh)
        assert len(calls) == 1
        assert fresh[0].signature.is_valid


class TestPowerShellFallbacks:
    def test_socket_enumeration_fallback(self, monkeypatch):
        rows = [
            {"proto": "TCP", "la": "10.0.0.5", "lp": 443, "ra": "1.2.3.4",
             "rp": 443, "st": "ESTABLISHED", "pid": 555},
            {"proto": "UDP", "la": "10.0.0.5", "lp": 137, "ra": "", "rp": 0,
             "st": "", "pid": 4},
        ]

        def fake_run_ps(script, timeout=10.0):
            assert "Get-NetTCPConnection" in script
            return 0, json.dumps(rows), ""

        def raise_psutil(kind="inet"):
            raise RuntimeError("psutil roto a propósito")

        monkeypatch.setattr(col_mod.psutil, "net_connections", raise_psutil)
        col = Collector(verify_signatures=False, use_cim_fallback=False,
                        run_ps_fn=fake_run_ps)
        recs = col.snapshot()
        assert len(recs) == 2
        assert recs[0].remote_addr == "1.2.3.4"
        assert recs[1].proto == "UDP"

    def test_cim_fallback_fills_missing_exe(self, monkeypatch, tmp_path):
        exe = tmp_path / "hidden.exe"
        exe.write_bytes(b"MZ")
        self_col = None

        def fake_run_ps(script, timeout=10.0):
            assert "Win32_Process" in script
            return 0, json.dumps([
                {"ProcessId": 999, "Name": "hidden.exe", "ExecutablePath": str(exe)}
            ]), ""

        class DenyProc:
            def __init__(self, pid):
                pass

            def name(self):
                return "hidden.exe"

            def exe(self):
                raise psutil.AccessDenied(999)

        monkeypatch.setattr(col_mod.psutil, "Process", DenyProc)
        monkeypatch.setattr(
            col_mod.psutil, "net_connections",
            lambda kind="inet": [
                NS(type=socket.SOCK_STREAM, laddr=NS(ip="10.0.0.5", port=1),
                   raddr=NS(ip="1.1.1.1", port=80), status="ESTABLISHED", pid=999)
            ],
        )
        col = Collector(verify_signatures=False, use_cim_fallback=True,
                        run_ps_fn=fake_run_ps)
        recs = col.snapshot()
        assert recs[0].exe_path == str(exe)
        assert recs[0].process_name == "hidden.exe"
