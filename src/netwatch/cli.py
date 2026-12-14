from __future__ import annotations

import argparse
import json
import logging
import math
import sys
from typing import Optional

from rich.console import Console
from rich.markup import escape

from netwatch import __version__
from netwatch import firewall
from netwatch.analyzer import AnalysisState, analyze, is_external_ip
from netwatch.collector import Collector
from netwatch.models import ConnectionRecord, JSONValue
from netwatch.sysmon import destination_counts
from netwatch.simulate import SimCollector
from netwatch.ui import App, build_table

log = logging.getLogger("netwatch.cli")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netwatch",
        description=(
            "netwatch — telemetría de red en tiempo real y detección de "
            "anomalías para Windows 10/11."
        ),
    )
    parser.add_argument("--interval", type=_interval, default=2.0,
                        help="segundos entre sondeos en modo live (default: 2.0)")
    parser.add_argument("--once", action="store_true",
                        help="un snapshot, imprimir y salir (exit 2 si hay CRÍTICAS)")
    parser.add_argument("--json", action="store_true",
                        help="con --once: salida JSON Lines en lugar de tabla")
    parser.add_argument("--simulate", action="store_true",
                        help="usar datos de red mockeados (no consulta el sistema)")
    parser.add_argument("--dry-run", action="store_true",
                        help="modo simulate + garantía de cero mutaciones del sistema")
    parser.add_argument("--no-signature-check", action="store_true",
                        help="omitir verificación Authenticode (más rápido)")
    parser.add_argument("--no-cim-fallback", action="store_true",
                        help="desactivar enriquecimiento vía WMI/CIM")
    parser.add_argument("--external-only", action="store_true",
                        help="mostrar solo conexiones con IP remota pública")
    parser.add_argument("--max-rows", type=_positive_int, default=14,
                        help="filas visibles en modo live (default: 14)")
    sysmon_flags = parser.add_mutually_exclusive_group()
    sysmon_flags.add_argument("--sysmon", dest="sysmon", action="store_true", default=None,
                        help="forzar uso de Sysmon si el log existe (default: auto)")
    sysmon_flags.add_argument("--no-sysmon", dest="sysmon", action="store_false",
                        help="desactivar por completo la capa Sysmon")
    parser.add_argument("--enable-firewall", action="store_true",
                        help="habilitar cambios confirmados en modo live elevado")
    parser.add_argument("--version", action="version", version=f"netwatch {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="log de diagnóstico por stderr")
    return parser


def _interval(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value < 0.5:
        raise argparse.ArgumentTypeError("usa un intervalo finito de al menos 0.5 s")
    return value


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("usa un entero mayor que cero")
    return value


def enrich_with_suggestions(
    data: dict[str, JSONValue], rec: ConnectionRecord
) -> dict[str, JSONValue]:
    cmd_exe = firewall.build_block_program_command(rec)
    cmd_ip = firewall.build_block_ip_command(rec)
    if cmd_exe:
        data["suggest_block_program_cmd"] = cmd_exe
    if cmd_ip:
        data["suggest_block_ip_cmd"] = cmd_ip
    return data


def run_once(console: Console, records: list[ConnectionRecord], args: argparse.Namespace) -> int:
    if args.json:
        for rec in records:
            payload = enrich_with_suggestions(rec.to_dict(), rec)
            print(json.dumps(payload, ensure_ascii=False))
    else:
        out_console = console if console.is_terminal else Console(width=190)
        table, _ = build_table(records, selected=None, max_rows=None)
        out_console.print(table)

        flagged = [r for r in records if r.verdict != "OK"]
        if flagged:
            out_console.print(f"\n[bold]Registros con alerta:[/] {len(flagged)}")
            for rec in flagged:
                style = "bold red" if rec.severity == "CRITICO" else "yellow"
                out_console.print(
                    f"  [{style}]{rec.severity:<7}[/] {escape(rec.process_name or '?')} "
                    f"(pid {rec.pid}) score={rec.score} → "
                    f"{', '.join(a.rule_id for a in rec.alerts)}"
                )
            if not args.dry_run:
                out_console.print(
                    "\n[dim]Usa el modo live para bloquear con confirmación, "
                    "o copia los comandos New-NetFirewallRule generados en --json.[/]"
                )
        else:
            out_console.print("\n[green]Sin alertas.[/]")

    critical = any(r.severity == "CRITICO" for r in records)
    return 2 if critical else 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)


    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(name)s %(levelname)s: %(message)s",
        stream=sys.stderr,
    )


    simulate = bool(args.simulate or args.dry_run)
    once = bool(args.once or args.json)
    if sys.platform != "win32" and not simulate:
        parser.error("el monitoreo real requiere Windows; prueba --once --simulate")
    if not once and not (sys.stdin.isatty() and sys.stdout.isatty() and sys.platform == "win32"):
        parser.error("el modo en vivo requiere una terminal de Windows; usa --once")
    if args.enable_firewall and (simulate or once):
        parser.error("--enable-firewall requiere monitoreo real en vivo")

    collector: Collector | SimCollector
    if simulate:
        collector = SimCollector()
        state = collector.state
        sim_dst = collector.sysmon_dst if args.sysmon is not False else {}
    else:
        collector = Collector(verify_signatures=not args.no_signature_check,
                              use_cim_fallback=not args.no_cim_fallback)
        state = AnalysisState()
        sim_dst = {}
    console = Console()
    try:
        if once:
            dst = destination_counts() if not simulate and args.sysmon is not False else sim_dst
            records = analyze(collector.snapshot(), state=state, sysmon_dst=dst)
            if args.external_only:
                records = [rec for rec in records if is_external_ip(rec.remote_addr)]
            return run_once(console, records, args)
        App(collector=collector, state=state, console=console, interval=args.interval,
            dry_run=args.dry_run, max_rows=args.max_rows, use_sysmon=args.sysmon is not False,
            simulate=simulate, sysmon_dst=sim_dst, external_only=args.external_only,
            allow_firewall=args.enable_firewall).run()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        if args.verbose:
            log.exception("Error de ejecución")
        else:
            log.error("Error de ejecución: %s", exc)
        return 1
