from __future__ import annotations

import pytest

from netwatch import firewall


@pytest.fixture
def flagged(make_rec):
    return make_rec(
        pid=7741,
        process_name="update_agent.exe",
        exe_path=r"C:\Users\demo\AppData\Local\Temp\update_agent.exe",
        remote_addr="185.233.100.7",
        remote_port=4444,
    )


class TestRuleNaming:
    def test_prefix_is_contractual(self, flagged):
        name = firewall.rule_name(flagged)
        assert name.startswith("Netwatch_Block_")
        assert "7741" in name

    def test_sanitize_removes_dangerous_chars(self):
        assert firewall.sanitize("bad proc!.exe") == "bad_proc_.exe"
        assert firewall.sanitize("") == "unknown"

    def test_name_bounded(self, make_rec):
        rec = make_rec(process_name="x" * 300)
        assert len(firewall.rule_name(rec)) <= 60


class TestCommandGeneration:
    def test_block_program_command(self, flagged):
        cmd = firewall.build_block_program_command(flagged)
        assert cmd is not None
        assert cmd.startswith("New-NetFirewallRule")
        assert "-Direction Outbound" in cmd
        assert "-Action Block" in cmd
        assert "-Program" in cmd
        assert flagged.exe_path in cmd
        assert "Netwatch_Block_" in cmd
        assert "-Profile Any" in cmd

    def test_block_ip_command(self, flagged):
        cmd = firewall.build_block_ip_command(flagged)
        assert cmd is not None
        assert "-RemoteAddress '185.233.100.7'" in cmd
        assert "Netwatch_Block_" in cmd

    def test_none_when_data_missing(self, make_rec):
        no_exe = make_rec(exe_path=None)
        assert firewall.build_block_program_command(no_exe) is None
        no_ip = make_rec(remote_addr=None)
        assert firewall.build_block_ip_command(no_ip) is None

    def test_ps_escaping_of_single_quotes(self, make_rec):
        rec = make_rec(exe_path=r"C:\Users\o'brien\app.exe")
        cmd = firewall.build_block_program_command(rec)
        assert "o''brien" in cmd


class TestDryRunBarrier:
    def test_dry_run_never_invokes_powershell(self, monkeypatch, flagged):
        def must_not_run(*a, **kw):
            raise AssertionError("dry-run intentó ejecutar PowerShell")

        monkeypatch.setattr(firewall, "run_ps", must_not_run)
        cmd = firewall.build_block_program_command(flagged)
        result = firewall.apply_command(cmd, dry_run=True)
        assert result.ok is True
        assert result.executed is False
        assert "DRY-RUN" in result.output

    def test_real_apply_reports_success(self, monkeypatch, flagged):
        calls = []

        def fake_run_ps(script, timeout=20.0):
            calls.append(script)
            return 0, "se creó la regla", ""

        monkeypatch.setattr(firewall, "run_ps", fake_run_ps)
        cmd = firewall.build_block_ip_command(flagged)
        result = firewall.apply_command(cmd, dry_run=False)
        assert result.executed is True
        assert result.ok is True
        assert "New-NetFirewallRule" in calls[0]

    def test_real_apply_reports_failure(self, monkeypatch, flagged):
        monkeypatch.setattr(
            firewall, "run_ps", lambda s, timeout=20.0: (1, "", "Access denied")
        )
        cmd = firewall.build_block_ip_command(flagged)
        result = firewall.apply_command(cmd, dry_run=False)
        assert result.ok is False
        assert "Access denied" in result.output


class TestListAndPurge:
    def test_list_rules_uses_prefix(self, monkeypatch):
        captured = {}

        def fake_run_ps(script, timeout=15.0):
            captured["script"] = script
            return 0, '[{"DisplayName":"Netwatch_Block_x_1_EXE","Enabled":"True","Action":"Block","Direction":"Outbound"}]', ""

        monkeypatch.setattr(firewall, "run_ps", fake_run_ps)
        rules = firewall.list_rules()
        assert "Netwatch_Block_*" in captured["script"]
        assert "Get-NetFirewallRule" in captured["script"]
        assert len(rules) == 1
        assert rules[0]["Action"] == "Block"

    def test_list_rules_handles_empty(self, monkeypatch):
        monkeypatch.setattr(firewall, "run_ps", lambda s, timeout=15.0: (0, "[]", ""))
        assert firewall.list_rules() == []

    def test_remove_all_counts(self, monkeypatch):
        monkeypatch.setattr(
            firewall, "run_ps",
            lambda s, timeout=15.0: (
                0,
                '[{"DisplayName":"Netwatch_Block_a_1_EXE"},{"DisplayName":"Netwatch_Block_b_2_IP"}]',
                "",
            ),
        )
        ok, total = firewall.remove_all()
        assert (ok, total) == (2, 2)
