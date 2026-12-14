import json

import pytest
from rich.console import Console

from netwatch import cli, firewall, sysmon
from netwatch.collector import CollectionError, Collector, HashCache
from netwatch.simulate import SimCollector
from netwatch.ui import App


@pytest.mark.parametrize("dry_run,simulate,admin,opt_in", [
    (True, False, True, True), (False, True, True, True),
    (False, False, True, False), (False, False, False, True),
])
def test_read_only_cannot_block_or_purge(monkeypatch, dry_run, simulate, admin, opt_in):
    def forbidden(*args, **kwargs):
        pytest.fail("El firewall no debía recibir ningún comando")

    monkeypatch.setattr(firewall, "run_ps", forbidden)
    source = SimCollector()
    app = App(source, source.state, Console(), dry_run=dry_run, simulate=simulate,
              use_sysmon=False, allow_firewall=opt_in)
    app.admin = admin
    app._refresh_data()
    app._render()
    for key in ("1", "b", "y", "i", "y", "x", "y"):
        app.handle_key(key)
    assert app.pending is None


@pytest.mark.parametrize("target", ["Any", "192.0.2.0/24", "::", "0.0.0.0", "fe80::1%3"])
def test_block_ip_requires_one_concrete_ip(make_rec, target):
    assert firewall.build_block_ip_command(make_rec(remote_addr=target)) is None


def test_purge_rejects_outside_prefix_or_wildcards(monkeypatch):
    monkeypatch.setattr(firewall, "run_ps", lambda *a, **k: pytest.fail("no ejecutar"))
    assert not firewall.remove_rule("Other Rule").executed
    assert not firewall.remove_rule(f"{firewall.PREFIX}*").executed


def test_purge_reports_failure_instead_of_zero_rules(monkeypatch):
    monkeypatch.setattr(firewall, "run_ps", lambda *a, **k: (1, "", "Acceso denegado"))
    with pytest.raises(firewall.FirewallError, match="Acceso denegado"):
        firewall.remove_all()


@pytest.mark.parametrize("argv", [["--interval", "nan"], ["--interval", "inf"],
                                 ["--max-rows", "0"], ["--enable-firewall"],
                                 ["--sysmon", "--no-sysmon"]])
def test_invalid_arguments_rejected(argv):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--once", "--simulate", *argv])
    assert exc.value.code == 2


def test_simulate_no_sysmon_and_external_only(capsys):
    assert cli.main(["--simulate", "--json", "--external-only", "--no-sysmon"]) == 2
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert rows
    assert all(cli.is_external_ip(row["remote_addr"]) for row in rows)
    assert not any(a["rule_id"] == "R050" for row in rows for a in row["alerts"])


def test_broken_socket_fallback_not_reported_as_empty(monkeypatch):
    def fail():
        raise OSError("sin tabla")

    c = Collector(run_ps_fn=lambda s, timeout: (1, "", "sin permiso"))
    monkeypatch.setattr(c, "_enumerate_psutil", fail)
    with pytest.raises(CollectionError, match="sin permiso"):
        c.snapshot()


def test_socket_fallback_skips_malformed_rows():
    data = [None, {"proto": "TCP", "la": "127.0.0.1", "lp": "invalid"},
            {"proto": "TCP", "la": "127.0.0.1", "lp": 80, "st": "Established"}]
    c = Collector(run_ps_fn=lambda s, timeout: (0, json.dumps(data), ""))
    assert [(r["lp"], r["st"]) for r in c._enumerate_powershell()] == [(80, "ESTABLISHED")]


def test_sysmon_skips_malformed_rows(monkeypatch):
    monkeypatch.setattr(sysmon, "is_sysmon_available", lambda: True)
    monkeypatch.setattr(sysmon, "run_ps", lambda *a, **k: (
        0, '[null,{"DstIp":"8.8.8.8","DstPort":{}},{"DstIp":"8.8.4.4","DstPort":"443"}]', ""))
    assert sysmon.destination_counts() == {"8.8.4.4": 1}


def test_cache_honors_capacity(tmp_path):
    cache = HashCache(maxsize=1)
    for name in ("first.exe", "second.exe"):
        path = tmp_path / name
        path.write_text(name)
        assert cache.get(str(path))
    assert len(cache._entries) == 1


def test_process_association_rechecked_next_poll(monkeypatch, make_rec):
    c = Collector(verify_signatures=False, use_cim_fallback=False)
    one = make_rec(pid=100, exe_path=None)
    duplicate = make_rec(pid=100, exe_path=None)
    new = make_rec(pid=100, exe_path=None)
    replies = iter([("old.exe", "old.exe"), ("new.exe", "new.exe")])
    monkeypatch.setattr(c, "_query_process", lambda pid: next(replies))
    c._enrich_processes([one, duplicate])
    c._enrich_processes([new])
    assert [one.exe_path, duplicate.exe_path, new.exe_path] == ["old.exe", "old.exe", "new.exe"]


def test_selected_row_is_not_reassigned_to_another_socket(make_rec):
    source = SimCollector()
    app = App(source, source.state, Console(), simulate=True)
    first = make_rec(pid=100)
    second = make_rec(pid=200)
    app.records = [first, second]
    app._render()
    app.handle_key("1")
    assert app._selected_record() is first
    app.records = [second]
    app._render()
    assert app._selected_record() is None
