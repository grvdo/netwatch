from __future__ import annotations

import os

from netwatch.analyzer import (
    PERSIST_MIN_SEEN,
    AnalysisState,
    RULES,
    analyze,
    is_external_ip,
)
from netwatch.models import severity_of


class TestExternalIP:
    def test_public_is_external(self):
        assert is_external_ip("8.8.8.8") is True
        assert is_external_ip("185.233.100.7") is True

    def test_private_and_local_are_not(self):
        for ip in (
            "127.0.0.1", "::1", "10.0.0.5", "192.168.1.1", "172.16.0.9",
            "169.254.3.2", "224.0.0.251", "0.0.0.0", "100.64.0.1", None, "",
            "not-an-ip",
        ):
            assert is_external_ip(ip) is False, ip


class TestPathRules:
    def test_temp_triggers_r001_medium(self, make_rec):
        temp_exe = os.path.join(os.environ.get("TEMP", r"C:\Temp"), "malware.exe")

        rec = make_rec(exe_path=temp_exe, signature=None,
                       remote_addr="192.168.1.10", remote_port=80)
        analyze([rec])
        assert rec.has_rule("R001")
        assert rec.severity == "MEDIO"

    def test_downloads_triggers_r002(self, make_rec):
        exe = os.path.join(os.environ.get("USERPROFILE", r"C:\Users\d"), "Downloads", "tool.exe")
        rec = make_rec(exe_path=exe, signature=None)
        analyze([rec])
        assert rec.has_rule("R002")

    def test_roaming_triggers_r003(self, make_rec):
        exe = os.path.join(os.environ.get("APPDATA", r"C:\Users\d\AppData\Roaming"), "agent.exe")
        rec = make_rec(exe_path=exe, signature=None)
        analyze([rec])
        assert rec.has_rule("R003")

    def test_localappdata_allowlist_not_flagged(self, make_rec):
        base = os.environ.get("LOCALAPPDATA", r"C:\Users\d\AppData\Local")
        exe = os.path.join(base, "Programs", "Teams", "ms-teams.exe")
        rec = make_rec(exe_path=exe)
        analyze([rec])
        assert not rec.has_rule("R004")

    def test_localappdata_unknown_dir_flagged(self, make_rec):
        base = os.environ.get("LOCALAPPDATA", r"C:\Users\d\AppData\Local")
        exe = os.path.join(base, "WeirdVend0r", "svc.exe")
        rec = make_rec(exe_path=exe, signature=None)
        analyze([rec])
        assert rec.has_rule("R004")


class TestSignatureRules:
    def test_unsigned_triggers_r010(self, make_rec):
        from netwatch.models import SignatureInfo

        rec = make_rec(signature=SignatureInfo("NotSigned"))
        analyze([rec])
        assert rec.has_rule("R010")

    def test_hash_mismatch_is_critical_r011(self, make_rec):
        from netwatch.models import SignatureInfo

        rec = make_rec(signature=SignatureInfo("HashMismatch"))
        analyze([rec])
        assert rec.has_rule("R011")
        assert rec.severity == "CRITICO"

    def test_valid_signature_clean(self, make_rec):
        rec = make_rec()
        analyze([rec])
        assert not rec.has_rule("R010")
        assert not rec.has_rule("R011")


class TestMasquerading:
    def test_system_binary_outside_windir(self, make_rec):
        exe = os.path.join(os.environ.get("APPDATA", r"C:\Users\d\AppData\Roaming"), "svchost.exe")
        rec = make_rec(process_name="svchost.exe", exe_path=exe, signature=None)
        analyze([rec])
        assert rec.has_rule("R012")

    def test_system_binary_in_windir_ok(self, make_rec):
        rec = make_rec(
            process_name="svchost.exe",
            exe_path=os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "svchost.exe"),
        )
        analyze([rec])
        assert not rec.has_rule("R012")


class TestNetworkRules:
    def test_external_triggers_info_r020(self, make_rec):
        rec = make_rec(remote_addr="8.8.8.8")
        analyze([rec])
        assert rec.has_rule("R020")
        assert rec.verdict == "OK"

    def test_local_target_no_external_rule(self, make_rec):
        for ip in ("127.0.0.1", "192.168.1.50", "224.0.0.251"):
            rec = make_rec(remote_addr=ip, remote_port=5353, status="ESTABLISHED")
            analyze([rec])
            assert not rec.has_rule("R020"), ip

    def test_persistent_after_threshold(self, make_rec):
        rec = make_rec(remote_addr="8.8.8.8")
        state = AnalysisState()
        for _ in range(PERSIST_MIN_SEEN - 1):
            analyze([rec], state=state)
        assert not rec.has_rule("R021")
        analyze([rec], state=state)
        assert rec.has_rule("R021")
        assert rec.seen_count == PERSIST_MIN_SEEN

    def test_syn_sent_never_persistent(self, make_rec):
        rec = make_rec(remote_addr="8.8.8.8", status="SYN_SENT")
        state = AnalysisState()
        for _ in range(PERSIST_MIN_SEEN + 2):
            analyze([rec], state=state)
        assert not rec.has_rule("R021")

    def test_listener_not_external(self, make_rec):
        rec = make_rec(remote_addr="0.0.0.0", remote_port=0, status="LISTEN")
        analyze([rec])
        assert rec.has_rule("R020") is False


class TestComboAndScoring:
    def test_temp_unsigned_external_is_critical_combo(self, make_rec):
        from netwatch.models import SignatureInfo

        temp_exe = os.path.join(os.environ.get("TEMP", r"C:\Temp"), "c2.exe")
        rec = make_rec(exe_path=temp_exe, signature=SignatureInfo("NotSigned"))
        analyze([rec])
        for rule in ("R001", "R010", "R020", "R030"):
            assert rec.has_rule(rule), rule
        expected = RULES["R001"]["weight"] + RULES["R010"]["weight"] + \
            RULES["R020"]["weight"] + RULES["R030"]["weight"]
        assert rec.score == expected
        assert rec.severity == "CRITICO"

    def test_sysmon_sighting_r050(self, make_rec):
        rec = make_rec(remote_addr="8.8.8.8")
        analyze([rec], sysmon_dst={"8.8.8.8": 3})
        assert rec.has_rule("R050")

    def test_alerts_not_duplicated_on_reanalysis(self, make_rec):
        rec = make_rec(remote_addr="8.8.8.8")
        analyze([rec])
        analyze([rec])
        assert sum(1 for a in rec.alerts if a.rule_id == "R020") == 1

    def test_severity_thresholds(self):
        assert severity_of(0) == "OK"
        assert severity_of(5) == "BAJO"
        assert severity_of(35) == "MEDIO"
        assert severity_of(69) == "MEDIO"
        assert severity_of(70) == "CRITICO"
        assert severity_of(200) == "CRITICO"


class TestAnalysisState:
    def test_resets_after_gap_or_ttl(self, make_rec):
        state = AnalysisState(ttl_seconds=60)
        rec = make_rec()
        state.bump([rec], now=1000)
        state.bump([rec], now=1030)
        assert rec.seen_count == 2
        state.bump([rec], now=1091)
        assert rec.seen_count == 1
        state.bump([], now=1100)
        state.bump([rec], now=1101)
        assert rec.seen_count == 1

    def test_two_local_ports_and_duplicate_rows(self, make_rec):
        state = AnalysisState()
        first = make_rec(local_port=50100)
        duplicate = make_rec(local_port=50100)
        other = make_rec(local_port=50101)
        state.bump([first, duplicate, other], now=1000)
        assert [first.seen_count, duplicate.seen_count, other.seen_count] == [1, 1, 1]
        state.bump([first, duplicate], now=1001)
        assert [first.seen_count, duplicate.seen_count] == [2, 2]
