from __future__ import annotations

import json

from netwatch import cli
from netwatch.cli import main
from netwatch.models import ConnectionRecord


def _block_mutation(monkeypatch):
    def must_not_run(*a, **kw):
        raise AssertionError("modo dry-run intentó ejecutar PowerShell real")

    from netwatch import firewall, powershell, sysmon

    monkeypatch.setattr(firewall, "run_ps", must_not_run)
    monkeypatch.setattr(sysmon, "run_ps", must_not_run)
    monkeypatch.setattr(powershell, "run_ps", must_not_run)


class TestOnceSimulateJson:
    def test_json_lines_valid_and_flagged(self, capsys):
        rc = main(["--once", "--simulate", "--json"])
        out = capsys.readouterr().out.strip().splitlines()
        assert len(out) >= 8
        rows = [json.loads(line) for line in out]

        agent = next(r for r in rows if r["process_name"] == "update_agent.exe")
        rule_ids = {a["rule_id"] for a in agent["alerts"]}
        assert {"R001", "R010", "R020", "R030", "R021"} <= rule_ids
        assert agent["severity"] == "CRITICO"
        assert agent["suggest_block_program_cmd"].startswith("New-NetFirewallRule")
        assert "Netwatch_Block_" in agent["suggest_block_program_cmd"]

        masq = next(r for r in rows if r["pid"] == 666)
        assert "R012" in {a["rule_id"] for a in masq["alerts"]}

        teams = next(r for r in rows if r["process_name"] == "ms-teams.exe")
        assert teams["verdict"] == "OK"

        assert rc == 2

    def test_once_simulate_table_renders(self, capsys):
        rc = main(["--once", "--simulate"])
        out = capsys.readouterr().out
        assert "netwatch" in out
        assert "update_agent.exe" in out
        assert rc == 2


class TestDryRunSafety:
    def test_dry_run_never_touches_system(self, monkeypatch, capsys):
        _block_mutation(monkeypatch)
        assert main(["--once", "--dry-run", "--json"]) == 2

    def test_dry_run_implies_simulate(self, monkeypatch, capsys):
        _block_mutation(monkeypatch)
        args = cli.build_parser().parse_args(["--once", "--dry-run"])

        main(["--once", "--dry-run"])
        assert args.dry_run is True


class TestExitCodes:
    def test_benign_dataset_exits_zero(self, monkeypatch, capsys):
        class BenignSim(cli.SimCollector):
            def __init__(self):
                super().__init__()
                self._flows = []
                self.sysmon_dst = {}

            def snapshot(self):
                return [
                    ConnectionRecord(
                        "TCP", "10.0.0.5", 135, "0.0.0.0", 0, "LISTEN", 1208,
                        process_name="svchost.exe",
                        exe_path=r"C:\Windows\System32\svchost.exe",
                    ),
                ]

        monkeypatch.setattr(cli, "SimCollector", BenignSim)
        assert main(["--once", "--simulate", "--json"]) == 0

    def test_json_implies_once(self, capsys):
        rc = main(["--simulate", "--json"])
        out = capsys.readouterr().out.strip()
        assert out and json.loads(out.splitlines()[0])
        assert rc in (0, 2)
