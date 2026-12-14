from __future__ import annotations

import logging
import queue
import textwrap
import threading
import time
import sys
from collections import deque
from typing import Optional, Protocol

from rich import box
from rich.console import Console, Group
from rich.live import Live
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from netwatch import __version__
from netwatch import firewall
from netwatch.analyzer import AnalysisState, analyze, is_external_ip
from netwatch.models import ConnectionRecord
from netwatch.powershell import is_admin
from netwatch.collector import CollectionError
from netwatch.sysmon import SysmonEvent, count_destinations, recent_network_events

log = logging.getLogger("netwatch.ui")


SEVERITY_STYLE = {
    "CRITICO": "bold red",
    "MEDIO": "yellow",
    "BAJO": "cyan",
    "OK": "green",
}

KEY_LEGEND = (
    "[bold]1-9[/] seleccionar · [bold]b[/] bloquear exe · [bold]i[/] bloquear IP · "
    "[bold]x[/] purgar reglas Netwatch · [bold]u[/] deseleccionar · "
    "[bold]e[/] solo externas · [bold]p[/] pausa · [bold]h[/] ayuda · [bold]q[/] salir"
)


class KeyReader(threading.Thread):
    def __init__(self, keys: "queue.Queue[str]", stop: threading.Event) -> None:
        super().__init__(daemon=True, name="netwatch-keys")
        self.keys = keys
        self.stop = stop

    def run(self) -> None:
        if sys.platform == "win32":
            import msvcrt

            while not self.stop.wait(0.03):
                try:
                    if not msvcrt.kbhit():
                        continue
                    ch = msvcrt.getwch()
                    if ch in ("\x00", "\xe0"):
                        msvcrt.getwch()
                        continue
                except (OSError, ValueError):
                    break
                self.keys.put(ch)


def build_table(
    records: list[ConnectionRecord],
    selected: Optional[int] = None,
    max_rows: Optional[int] = None,
    external_only: bool = False,
) -> tuple[Table, list[ConnectionRecord]]:
    visible = sorted(records, key=lambda r: (-r.score, r.process_name or "", r.pid))
    if external_only:
        visible = [r for r in visible if is_external_ip(r.remote_addr)]
    shown = visible[:max_rows] if max_rows else visible

    table = Table(
        title=f"netwatch v{__version__} — conexiones activas ({len(visible)})",
        box=box.ROUNDED,
        header_style="bold white on grey23",
        expand=True,
    )
    table.add_column("#", justify="right", style="dim", width=3)
    table.add_column("Proto", width=5)
    table.add_column("Local", max_width=23, no_wrap=True, overflow="ellipsis")
    table.add_column("Remoto", max_width=23, no_wrap=True, overflow="ellipsis")
    table.add_column("Estado", width=11)
    table.add_column("PID", justify="right", width=6)
    table.add_column("Proceso", max_width=20, no_wrap=True, overflow="ellipsis")
    table.add_column("Firma", max_width=18, no_wrap=True, overflow="ellipsis")
    table.add_column("SHA-256", width=15)
    table.add_column("Visto", width=6, justify="right")
    table.add_column("Score", justify="right", width=5)
    table.add_column("Alertas", max_width=18, no_wrap=True, overflow="ellipsis")

    for i, rec in enumerate(shown):
        style = SEVERITY_STYLE[rec.severity]
        if selected is not None and i == selected:
            style = "reverse"
        sig = rec.signature
        if sig is None:
            sig_text = "?"
        elif sig.is_valid:
            signer = (sig.signer.split(",")[0] or "Válido")[:16]
            sig_text = f"[green]✔[/] {escape(signer)}"
        elif sig.status == "NotSigned":
            sig_text = "[red]✘ sin firma[/]"
        elif sig.is_invalid:
            sig_text = f"[bold red]✘✘ {escape(sig.status)}[/]"
        else:
            sig_text = f"[dim]? {escape(sig.status)}[/]"
        alerts = ",".join(a.rule_id for a in rec.alerts) or "—"
        sha_short = f"{rec.sha256[:12]}…" if rec.sha256 else "—"
        seen = f"x{rec.seen_count}" if rec.seen_count > 1 else "nuevo"
        table.add_row(
            str(i + 1),
            rec.proto,
            Text(rec.local_display),
            Text(rec.remote_display),
            Text(rec.status),
            str(rec.pid),
            Text(rec.process_name or "?"),
            sig_text,
            sha_short,
            seen,
            Text(str(rec.score), style=style, justify="right"),
            alerts,
            style=style,
        )
    return table, shown


def build_header(
    records: list[ConnectionRecord],
    simulate: bool,
    dry_run: bool,
    admin: bool,
    sysmon_active: bool,
    paused: bool,
) -> Panel:
    external = sum(1 for r in records if is_external_ip(r.remote_addr))
    flagged = sum(1 for r in records if r.verdict != "OK")
    critical = sum(1 for r in records if r.severity == "CRITICO")
    mode = "SIMULATE" if simulate else "LIVE"
    if dry_run:
        mode += " · DRY-RUN"

    line = Text()
    line.append(f" modo: {mode} ", style="bold magenta")
    line.append("│ ")
    line.append(f"admin: {'sí' if admin else 'no'}", style="cyan" if admin else "yellow")
    line.append(" │ ")
    line.append(
        f"sysmon: {'activo' if sysmon_active else 'sin datos'}",
        style="cyan" if sysmon_active else "dim",
    )
    line.append(" │ ")
    line.append(f"conexiones: {len(records)}")
    line.append(" │ ")
    line.append(f"externas: {external}")
    line.append(" │ ")
    line.append(f"con alerta: {flagged}", style="yellow" if flagged else "default")
    if critical:
        line.append(" │ ")
        line.append(f"CRÍTICAS: {critical}", style="bold red")
    if paused:
        line.append(" │ ")
        line.append(" PAUSADO ", style="bold black on yellow")
    return Panel(line, box=box.ROUNDED, padding=(0, 1))


def build_detail(rec: ConnectionRecord) -> Panel:
    body = Text()
    body.append(f"Proceso : {rec.process_name or '?'} (PID {rec.pid})\n")
    body.append(f"Ruta    : {rec.exe_path or '(desconocida)'}\n")
    sig = rec.signature
    if sig is None:
        body.append("Firma   : (sin verificar)\n")
    else:
        body.append(f"Firma   : {sig.status}")
        if sig.signer:
            body.append(f" — {sig.signer}")
        body.append("\n")
    if rec.sha256:
        wrapped = "\n          ".join(
            textwrap.wrap(rec.sha256, width=64, break_long_words=True)
        )
        body.append(f"SHA-256 : {wrapped}\n")
    body.append(
        f"Conexión: {rec.proto} {rec.local_display} → {rec.remote_display} "
        f"({rec.status}, vista x{rec.seen_count})\n"
    )
    body.append(
        f"Riesgo  : {rec.score} ({rec.severity})\n", style=SEVERITY_STYLE[rec.severity]
    )
    if rec.alerts:
        body.append("Alertas :\n", style="bold")
        for a in rec.alerts:
            body.append(f"  {a.rule_id} ({a.weight}) {a.title}\n")
            if a.detail:
                body.append(f"        {a.detail}\n", style="dim")

    body.append("\nComandos de bloqueo sugeridos:\n", style="bold")
    cmd_exe = firewall.build_block_program_command(rec)
    cmd_ip = firewall.build_block_ip_command(rec)
    body.append("  b → ")
    body.append((cmd_exe or "(sin ruta de binario)") + "\n", style="cyan")
    body.append("  i → ")
    body.append((cmd_ip or "(sin IP remota)") + "\n", style="cyan")
    return Panel(body, title="[bold]Detalle[/]", box=box.ROUNDED)


def build_help() -> Panel:
    text = Text()
    rows = [
        ("1-9", "seleccionar fila visible"),
        ("b", "bloquear el ejecutable (regla Outbound/Block por -Program)"),
        ("i", "bloquear la IP remota (-RemoteAddress)"),
        ("x", "purgar TODAS las reglas Netwatch_Block_*"),
        ("y / n", "confirmar / cancelar la acción pendiente"),
        ("u / Esc", "deseleccionar"),
        ("e", "alternar filtro «solo conexiones externas»"),
        ("p", "pausar / reanudar el sondeo"),
        ("h", "mostrar / ocultar esta ayuda"),
        ("q", "salir"),
    ]
    for k, desc in rows:
        text.append(f"  {k:<8}", style="bold cyan")
        text.append(f"{desc}\n")
    text.append(
        "\nSin admin, la aplicación de reglas fallará con error de permisos; "
        "el comando queda impreso para copiarlo en una consola elevada.",
        style="dim",
    )
    return Panel(text, title="[bold]Ayuda[/]", box=box.ROUNDED)


def build_log(lines: deque[str]) -> Panel:
    body = Text("\n".join(lines) if lines else "(sin eventos)")
    return Panel(body, title="[bold]Log de acciones[/]", box=box.ROUNDED)


def build_sysmon_panel(events: list[SysmonEvent]) -> Optional[Panel]:
    if not events:
        return None
    body = Text()
    for ev in events[:6]:
        body.append(f"  {ev.time} {ev.dst_ip}:{ev.dst_port} ")
        body.append(f"{ev.image}\n", style="dim")
    return Panel(body, title="[bold]Sysmon ID 3 (recientes)[/]", box=box.ROUNDED)


class SnapshotSource(Protocol):
    def snapshot(self) -> list[ConnectionRecord]: ...


class App:
    def __init__(
        self,
        collector: SnapshotSource,
        state: AnalysisState,
        console: Console,
        interval: float = 2.0,
        dry_run: bool = False,
        max_rows: int = 14,
        use_sysmon: bool = True,
        simulate: bool = False,
        sysmon_dst: Optional[dict[str, int]] = None,
        external_only: bool = False,
        allow_firewall: bool = False,
    ) -> None:
        self.collector = collector
        self.state = state
        self.console = console
        self.interval = max(interval, 0.5)
        self.dry_run = dry_run
        self.max_rows = max_rows
        self.use_sysmon = use_sysmon
        self.simulate = simulate
        self.sysmon_dst: dict[str, int] = sysmon_dst or {}

        self.records: list[ConnectionRecord] = []
        self.displayed: list[ConnectionRecord] = []
        self.selected: Optional[int] = None
        self.pending: Optional[tuple[str, Optional[str], str]] = None
        self.log_lines: deque[str] = deque(maxlen=8)
        self.sysmon_events: list[SysmonEvent] = []
        self.external_only = external_only
        self.paused = False
        self.show_help = False
        self.running = True
        self.tick = 0

        self.admin = not simulate and is_admin()
        self.allow_firewall = allow_firewall


    def _log(self, message: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        self.log_lines.append(f"[{stamp}] {message}")

    def _selected_record(self) -> Optional[ConnectionRecord]:
        if self.selected is None or self.selected >= len(self.displayed):
            return None
        return self.displayed[self.selected]


    def _refresh_data(self) -> None:
        try:
            if not self.simulate and self.use_sysmon and self.tick % 5 == 0:
                self.sysmon_events = recent_network_events()
                self.sysmon_dst = count_destinations(self.sysmon_events)
            self.records = self.collector.snapshot()
        except CollectionError as exc:
            log.exception("Error de recolección")
            self._log(f"Error de recolección: {exc}")
            self.state.bump([])
            self.records = []
            self.selected = None
            self.tick += 1
            return

        analyze(self.records, state=self.state, sysmon_dst=self.sysmon_dst)
        self.tick += 1


    def _drain_keys(self) -> bool:
        changed = False
        while self.running:
            try:
                key = self.key_queue.get_nowait()
            except queue.Empty:
                break
            self.handle_key(key)
            changed = True
        return changed

    def handle_key(self, ch: str) -> None:
        if ch in ("q", "Q", "\x03"):
            self.running = False
            return

        if ch in ("y", "Y"):
            if self.pending is not None:
                self._confirm()
            return

        if self.pending is not None:
            self.pending = None
            self._log("Acción cancelada")

        if len(ch) == 1 and ch in "123456789":
            idx = int(ch) - 1
            if idx < len(self.displayed):
                self.selected = idx
            else:
                self._log(f"No hay fila {ch} visible")
            return
        if ch in ("u", "U", "\x1b"):
            self.selected = None
            return
        if ch in ("e", "E"):
            self.external_only = not self.external_only
            self._log(f"Filtro solo-externas: {'ON' if self.external_only else 'OFF'}")
            return
        if ch in ("p", "P"):
            self.paused = not self.paused
            self._log(f"Sondeo {'PAUSADO' if self.paused else 'reanudado'}")
            return
        if ch in ("h", "H", "?"):
            self.show_help = not self.show_help
            return

        rec = self._selected_record()
        if ch in ("b", "B"):
            if rec is None:
                self._log("Selecciona una fila primero (1-9)")
                return
            cmd = firewall.build_block_program_command(rec)
            self._request_block("EXE", cmd, f"bloquear EXE {rec.process_name}")
        elif ch in ("i", "I"):
            if rec is None:
                self._log("Selecciona una fila primero (1-9)")
                return
            cmd = firewall.build_block_ip_command(rec)
            self._request_block("IP", cmd, f"bloquear IP {rec.remote_display}")
        elif ch in ("x", "X"):
            if not self._can_modify():
                return
            self.pending = ("PURGE", None, "purgar TODAS las reglas Netwatch_Block_*")
            self._log("Pulsa y para confirmar: purgar TODAS las reglas Netwatch_Block_*")

    def _request_block(self, kind: str, cmd: Optional[str], label: str) -> None:
        if cmd is None:
            self._log(f"Imposible {label}: faltan datos del registro")
            return
        if self.dry_run:
            self._log(f"DRY-RUN · {label}: {cmd}")
            return
        if not self._can_modify():
            return
        self.pending = (kind, cmd, label)
        self._log(f"Pulsa y para confirmar: {label}")

    def _can_modify(self) -> bool:
        if self.dry_run or self.simulate or not self.allow_firewall or not self.admin:
            self._log("Firewall en solo lectura; requiere --enable-firewall y una sesión elevada")
            return False
        return True

    def _confirm(self) -> None:
        assert self.pending is not None
        kind, cmd, label = self.pending
        self.pending = None
        if not self._can_modify():
            return
        if kind == "PURGE":
            try:
                ok_count, total = firewall.remove_all()
            except firewall.FirewallError as exc:
                self._log(f"No se pudo completar la purga: {exc}")
                return
            self._log(f"Purga completada: {ok_count}/{total} reglas eliminadas")
        elif cmd:
            result = firewall.apply_command(cmd, dry_run=False)
            mark = "✔" if result.ok else "✘"
            self._log(f"{mark} {label}: {result.output[:80]}")


    def _render(self) -> Group:
        previous = self._selected_record()
        table, shown = build_table(
            self.records,
            selected=None,
            max_rows=self.max_rows,
            external_only=self.external_only,
        )
        self.selected = None
        if previous is not None:
            key = self.state.key_of(previous)
            self.selected = next((i for i, row in enumerate(shown)
                                  if self.state.key_of(row) == key), None)
        if self.selected is not None:
            table.rows[self.selected].style = "reverse"
        self.displayed = shown
        if self.selected is not None and self.selected >= len(shown):
            self.selected = len(shown) - 1 if shown else None

        sysmon_active = bool(self.sysmon_dst)
        header = build_header(
            self.records,
            simulate=self.simulate,
            dry_run=self.dry_run,
            admin=self.admin,
            sysmon_active=sysmon_active,
            paused=self.paused,
        )
        table_panel = Panel(
            table, box=box.ROUNDED, padding=(0, 0),
            subtitle=KEY_LEGEND, subtitle_align="left",
        )

        rec = self._selected_record()
        if self.pending is not None:
            _, _, label = self.pending
            left = Panel(
                Text(
                    f"⚠ CONFIRMAR: {label}\n\n[y] confirmar · [n/otra tecla] cancelar",
                    style="bold yellow",
                ),
                title="[bold yellow]Acción pendiente[/]",
                box=box.DOUBLE,
            )
        elif self.show_help:
            left = build_help()
        elif rec is not None:
            left = build_detail(rec)
        else:
            left = Panel(
                Text("Pulsa 1-9 para seleccionar una fila y ver el detalle."),
                title="[bold]Detalle[/]", box=box.ROUNDED,
            )

        right_parts = []
        sysmon_panel = build_sysmon_panel(self.sysmon_events)
        if sysmon_panel is not None:
            right_parts.append(sysmon_panel)
        right_parts.append(build_log(self.log_lines))
        right = Group(*right_parts)


        bottom = Table.grid(expand=True)
        bottom.add_column(ratio=3)
        bottom.add_column(ratio=2)
        bottom.add_row(left, right)
        return Group(header, table_panel, bottom)


    def run(self) -> None:
        self.key_queue: "queue.Queue[str]" = queue.Queue()
        self.stop_event = threading.Event()
        self._log(f"Netwatch v{__version__} · intervalo {self.interval}s")
        with Live(
            self._render(),
            console=self.console,
            refresh_per_second=4,
            screen=False,
        ) as live:
            KeyReader(self.key_queue, self.stop_event).start()
            try:
                while self.running:
                    self._drain_keys()
                    if not self.running:
                        break
                    if not self.paused:
                        self._refresh_data()
                    live.update(self._render())
                    self._sleep_interval(live)
            except KeyboardInterrupt:
                pass
            finally:
                self.stop_event.set()

    def _sleep_interval(self, live: Live) -> None:
        deadline = time.monotonic() + self.interval
        while self.running:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            self.stop_event.wait(min(0.1, remaining))
            if self._drain_keys():
                live.update(self._render())
