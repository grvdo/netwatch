from __future__ import annotations

from collections import deque

import pytest
from rich.console import Console

from netwatch import firewall
from netwatch.simulate import SimCollector
from netwatch.ui import App, build_table, build_detail, build_header, build_help


@pytest.fixture
def sim_app():
    collector = SimCollector()
    console = Console(width=200, force_terminal=False)
    app = App(
        collector=collector,
        state=collector.state,
        console=console,
        interval=1.0,
        dry_run=True,
        max_rows=9,
        simulate=True,
        sysmon_dst=collector.sysmon_dst,
    )
    app._refresh_data()
    app._render()
    return app


class TestBuildTable:
    def test_rows_sorted_by_score(self, make_rec):
        from netwatch.analyzer import analyze

        hot = make_rec(exe_path=r"C:\Windows\Temp\evil.exe", signature=None)
        calm = make_rec()
        analyze([calm, hot])
        table, shown = build_table([calm, hot], selected=None, max_rows=None)
        assert shown[0].score >= shown[-1].score
        assert shown[0] is hot

    def test_external_only_filter(self, make_rec):
        local = make_rec(remote_addr="192.168.1.1")
        ext = make_rec(remote_addr="8.8.8.8")
        _, shown = build_table([local, ext], external_only=True)
        assert shown == [ext]


class TestAppKeys:
    def test_select_and_detail_render(self, sim_app):
        sim_app.handle_key("1")
        assert sim_app.selected == 0
        renderable = sim_app._render()
        assert renderable is not None

    def test_select_out_of_range_logs(self, sim_app):
        sim_app.handle_key("9")
        assert sim_app.selected == 8
        sim_app.handle_key("5")
        sim_app.handle_key("9")
        assert sim_app.selected == 8

    def test_dry_run_block_only_logs(self, sim_app):
        sim_app.handle_key("1")
        sim_app.handle_key("b")

        assert sim_app.pending is None
        assert any("DRY-RUN" in line for line in sim_app.log_lines)

    @pytest.fixture
    def elevated_app(self, sim_app):
        sim_app.dry_run = False
        sim_app.simulate = False
        sim_app.admin = True
        sim_app.allow_firewall = True
        return sim_app

    def test_block_requires_confirmation_then_applies(self, elevated_app, monkeypatch):
        sim_app = elevated_app
        sim_app.handle_key("1")
        sim_app.handle_key("b")
        assert sim_app.pending is not None
        kind, cmd, label = sim_app.pending
        assert kind == "EXE" and cmd.startswith("New-NetFirewallRule")

        results = []
        monkeypatch.setattr(
            firewall, "run_ps", lambda s, timeout=20.0: results.append(s) or (0, "ok", "")
        )
        sim_app.handle_key("y")
        assert sim_app.pending is None
        assert len(results) == 1

    def test_other_key_cancels_pending(self, elevated_app):
        sim_app = elevated_app
        sim_app.handle_key("1")
        sim_app.handle_key("i")
        assert sim_app.pending is not None
        sim_app.handle_key("n")
        assert sim_app.pending is None

    def test_purge_all_rules(self, elevated_app, monkeypatch):
        sim_app = elevated_app
        removed = []
        monkeypatch.setattr(
            firewall, "list_rules",
            lambda: [{"DisplayName": "Netwatch_Block_x_1_EXE"}],
        )
        monkeypatch.setattr(
            firewall, "remove_rule",
            lambda name: removed.append(name) or firewall.FirewallResult(True, True, "", ""),
        )
        sim_app.handle_key("x")
        sim_app.handle_key("y")
        assert removed == ["Netwatch_Block_x_1_EXE"]

    def test_toggle_filters_and_pause(self, sim_app):
        sim_app.handle_key("e")
        assert sim_app.external_only is True
        sim_app.handle_key("e")
        assert sim_app.external_only is False
        sim_app.handle_key("p")
        assert sim_app.paused is True

    def test_quit_key(self, sim_app):
        sim_app.handle_key("q")
        assert sim_app.running is False

    def test_deselect(self, sim_app):
        sim_app.handle_key("2")
        assert sim_app.selected == 1
        sim_app.handle_key("u")
        assert sim_app.selected is None


class TestAppRender:
    def test_refresh_and_render_produce_panels(self, sim_app):
        sim_app._log("prueba")
        text = _flatten(sim_app._render())
        assert "Netwatch" in text
        assert "SIMULATE" in text
        assert "prueba" in text

    def test_help_toggles(self, sim_app):
        sim_app.handle_key("h")
        assert sim_app.show_help is True

    def test_persist_counts_update(self, sim_app):
        first = sim_app.records[0].seen_count
        sim_app._refresh_data()
        assert sim_app.records[0].seen_count == first + 1


class TestPanels:
    def test_detail_and_header_build(self, make_rec):
        rec = make_rec(exe_path=r"C:\Windows\Temp\bad.exe", signature=None)
        from netwatch.analyzer import analyze

        analyze([rec])
        detail = build_detail(rec)
        header = build_header([rec], simulate=True, dry_run=False, admin=False,
                              sysmon_active=False, paused=False)
        assert detail is not None and header is not None
        assert build_help() is not None


def _flatten(renderable) -> str:
    console = Console(width=220, force_terminal=False, legacy_windows=False)
    with console.capture() as capture:
        console.print(renderable)
    return capture.get()


def _iter_segments(renderable):
    for child in getattr(renderable, "renderables", []):
        yield _flatten(child)
