"""Tessera TUI — original mosaic chrome, async workers, live i18n, and safe apply confirmation."""

from __future__ import annotations

import asyncio
import threading

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    Checkbox,
    Footer,
    Input,
    OptionList,
    RichLog,
    Static,
)
from textual.widgets.option_list import Option

from tessera import __version__
from tessera.apply import StepResult, apply_plan, save_plan
from tessera.apply.planner import build_plan
from tessera.catalog.packages import for_roles
from tessera.catalog.security import CONTROLS
from tessera.detect import collect_snapshot
from tessera.engine.audit import audit_host
from tessera.engine.recommend import recommend
from tessera.exceptions import TesseraError, UserAbort
from tessera.i18n import I18n
from tessera.models import (
    AuditReport,
    HardwareSnapshot,
    ManagerKind,
    PowerProfile,
    RoleId,
    SecurityLevel,
)
from tessera.pkg.query import installed_by_manager, is_spec_installed
from tessera.pkg.resolve import resolve_install
from tessera.tui.brand import topbar_markup, welcome_banner
from tessera.tui.modals import ConfirmLiveModal, ConfirmQuitModal, HelpModal, PaletteModal
from tessera.tui.state import STEPS, Session
from tessera.tui.widgets import STEP_NUMBERS, Rail, StatusBar


def _collect_bundle(lang: str) -> tuple[HardwareSnapshot, AuditReport, dict[ManagerKind, set[str]]]:
    """Run synchronous hardware scan, posture audit, and installed-package cache off-thread."""
    snap = collect_snapshot()
    audit = audit_host(snap, lang=lang)
    present_mgrs = [m.kind for m in snap.managers if m.present]
    installed = installed_by_manager(present_mgrs)
    return snap, audit, installed


class TesseraApp(App[None]):
    CSS_PATH = "styles.tcss"
    TITLE = "tessera"
    BINDINGS = [
        Binding("q", "quit_app", "esci", show=True),
        Binding("question_mark", "help", "aiuto", show=True),
        Binding("ctrl+p", "palette", "comandi", show=True),
        Binding("n", "next_step", "avanti", show=True),
        Binding("p", "prev_step", "indietro", show=True),
        Binding("r", "rescan", "scan", show=False),
        Binding("j", "cursor_down", "giù", show=False),
        Binding("k", "cursor_up", "su", show=False),
    ]

    def __init__(self, lang: str = "it") -> None:
        super().__init__()
        self.i18n = I18n(lang)
        self.session = Session(lang=self.i18n.lang)
        self.session.choices.language = self.i18n.lang
        self.step = "welcome"
        self._palette_open = False
        self._cancel_event: threading.Event | None = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="chrome"):
            yield Rail(self.i18n, self.step)
            with Vertical(id="main"):
                yield Static(id="topbar")
                with VerticalScroll(id="body"):
                    yield Static(id="pane")
                yield StatusBar()
        yield Footer()

    async def on_mount(self) -> None:
        self._render_top()
        await self._render_pane()
        self.query_one(StatusBar).set_host("—", self.i18n.t("status.waiting"))

    def _render_top(self) -> None:
        num = STEP_NUMBERS[self.step]
        name = self.i18n.t(f"nav.{self.step}")
        self.query_one("#topbar", Static).update(
            topbar_markup(num, name, __version__, subtitle=self.i18n.t("app.subtitle"))
        )
        self.query_one(Rail).set_current(self.step)

    def _refresh_status(self) -> None:
        bar = self.query_one(StatusBar)
        snap = self.session.snapshot
        if snap is None:
            bar.set_host("—", self.i18n.t("status.waiting"))
            return
        audit_badge = ""
        if self.session.audit:
            grade = self.session.audit.grade
            pct = self.session.audit.percent
            color = "#7ee0c6" if pct >= 80 else ("#e2b36a" if pct >= 55 else "#ef6f6c")
            audit_badge = f"[{color}]audit {grade} ({pct}%)[/]"
        bar.set_host(
            snap.hostname,
            snap.distro.pretty,
            f"{snap.cpu.cores_logical} cpu · {snap.memory.total_gib:.1f} GiB · {snap.chassis.value}",
            audit_badge,
        )

    async def goto(self, step: str) -> None:
        if step not in STEPS:
            return
        if step != "welcome" and self.session.snapshot is None and not await self._collect_async():
            return
        self.step = step
        self._render_top()
        await self._render_pane()

    async def action_next_step(self) -> None:
        if isinstance(self.focused, Input):
            return
        idx = STEPS.index(self.step)
        if idx + 1 < len(STEPS):
            await self.goto(STEPS[idx + 1])

    async def action_prev_step(self) -> None:
        if isinstance(self.focused, Input):
            return
        idx = STEPS.index(self.step)
        if idx > 0:
            await self.goto(STEPS[idx - 1])

    def action_help(self) -> None:
        self.push_screen(HelpModal(self.i18n))

    def action_palette(self) -> None:
        if self._palette_open:
            return

        def _done(cmd: str | None) -> None:
            self._palette_open = False
            if cmd:
                self.run_worker(self._run_command(cmd), exclusive=True, name="cmd")

        self._palette_open = True
        self.push_screen(PaletteModal(self.i18n), _done)

    async def _run_command(self, cmd: str) -> None:
        if cmd == "quit":
            self.action_quit_app()
            return
        if cmd == "scan":
            await self._scan()
            return
        if cmd == "export":
            self._export()
            return
        if cmd.startswith("goto:"):
            await self.goto(cmd.split(":", 1)[1])
            return
        if cmd.startswith("lang:"):
            await self.set_language(cmd.split(":", 1)[1])

    async def set_language(self, lang: str) -> None:
        chosen = self.i18n.set_lang(lang)
        self.session.lang = chosen
        self.session.choices.language = chosen
        if self.session.snapshot is not None:
            self.session.reco = recommend(self.session.snapshot, lang=chosen)
            self.session.audit = audit_host(self.session.snapshot, lang=chosen)
        self.query_one(Rail).refresh_labels()
        self._render_top()
        self._refresh_status()
        await self._render_pane()
        self.notify(self.i18n.t("notify.lang_changed", lang=chosen))

    def action_quit_app(self) -> None:
        if isinstance(self.focused, Input):
            return
        if self.session.applying:

            def _after_confirm(should_quit: bool | None) -> None:
                if should_quit:
                    if self._cancel_event:
                        self._cancel_event.set()
                    self.exit()

            self.push_screen(ConfirmQuitModal(self.i18n), _after_confirm)
            return
        self.exit()

    async def action_rescan(self) -> None:
        if isinstance(self.focused, Input):
            return
        await self._scan()

    def action_cursor_down(self) -> None:
        if isinstance(self.focused, Input):
            return
        self._nudge_list(1)

    def action_cursor_up(self) -> None:
        if isinstance(self.focused, Input):
            return
        self._nudge_list(-1)

    def _nudge_list(self, delta: int) -> None:
        try:
            ol = self.query_one(OptionList)
        except Exception:  # noqa: BLE001
            ol = None
        if ol is not None and ol.option_count and (ol.has_focus or not list(self.query(Checkbox))):
            cur = ol.highlighted or 0
            ol.highlighted = max(0, min(ol.option_count - 1, cur + delta))
            ol.focus()
            return
        boxes = list(self.query(Checkbox))
        if not boxes:
            return
        focused = next((i for i, b in enumerate(boxes) if b.has_focus), -1)
        nxt = min(len(boxes) - 1, max(0, focused + delta))
        boxes[nxt].focus()

    async def _collect_async(self) -> bool:
        pane = self.query_one("#pane", Static)
        pane.update(f"[italic #9aabba]{self.i18n.t('hw.scanning')}[/]")
        try:
            snap, audit, installed = await asyncio.to_thread(_collect_bundle, self.i18n.lang)
        except TesseraError as exc:
            self.session.scan_error = exc.render()
            pane.update(f"[bold #ef6f6c]{exc.render()}[/]")
            return False
        first_scan = self.session.snapshot is None
        self.session.snapshot = snap
        self.session.audit = audit
        self.session.installed_cache = installed
        self.session.reco = recommend(snap, lang=self.i18n.lang)
        if first_scan:
            self.session.adopt_recommendation()
            self.session.ensure_managers()
            self.session.seed_packages()
        self._refresh_status()
        return True

    async def _scan(self) -> None:
        if not await self._collect_async():
            return
        await self.goto("hardware" if self.step == "welcome" else self.step)

    def _export(self) -> None:
        if not self.session.snapshot:
            self.notify(self.i18n.t("notify.scan_first"), severity="warning")
            return
        plan = build_plan(self.session.snapshot, self.session.choices)
        path = save_plan(plan, dry_run=self.session.choices.dry_run)
        self.session.last_plan_path = str(path)
        self.notify(self.i18n.t("notify.exported", path=path))

    async def _render_pane(self) -> None:
        body = self.query_one("#body", VerticalScroll)
        extra = [child for child in list(body.children) if child.id != "pane"]
        if extra:
            await body.remove_children(extra)
        pane = self.query_one("#pane", Static)
        fn = {
            "welcome": self._pane_welcome,
            "hardware": self._pane_hardware,
            "power": self._pane_power,
            "roles": self._pane_roles,
            "security": self._pane_security,
            "packages": self._pane_packages,
            "managers": self._pane_managers,
            "review": self._pane_review,
            "apply": self._pane_apply,
        }[self.step]
        fn(pane, body)

    def _pane_welcome(self, pane: Static, body: VerticalScroll) -> None:
        pane.update(
            welcome_banner(__version__, subtitle=self.i18n.t("app.banner_sub"))
            + "\n"
            + self.i18n.t("welcome.body")
        )
        row = Horizontal(classes="action-row")
        body.mount(row)
        row.mount(Button(self.i18n.t("welcome.continue"), id="btn-scan", classes="-primary"))
        row.mount(Button(self.i18n.t("welcome.quit"), id="btn-quit"))

    def _pane_hardware(self, pane: Static, body: VerticalScroll) -> None:
        snap = self.session.snapshot
        if snap is None:
            pane.update(f"[italic]{self.i18n.t('hw.none')}[/]")
            body.mount(Button(self.i18n.t("hw.scan_btn"), id="btn-scan", classes="-primary"))
            return
        en = self.i18n.lang == "en"
        gpu_lines = "\n".join(
            f"  • {g.vendor} {g.name}  "
            f"[dim]{g.driver or 'driver ?'} "
            f"{('discrete' if en else 'discreta') if g.discrete else ('integrated' if en else 'integrata')}"
            "[/]"
            for g in snap.gpu.devices
        ) or ("  • no GPU enumerated" if en else "  • nessuna GPU enumerata")
        disks = "\n".join(
            f"  • {d.name}  {d.model}  {d.size_bytes / 1e9:.0f} GB  "
            f"{'HDD' if d.rotational else 'SSD/NVMe'}  "
            f"{('encrypted' if en else 'cifrato') if d.encrypted else ('plain' if en else 'in chiaro')}"
            for d in snap.storage.devices[:12]
        ) or "  • —"
        nets = "\n".join(
            f"  • {n.name}  {'up' if n.up else 'down'}  "
            f"{'wifi' if n.wireless else ('wired' if en else 'cavo')}  "
            f"{', '.join(n.ipv4) or 'no-ip'}"
            for n in snap.network.interfaces[:10]
        ) or "  • —"
        notes = "\n".join(f"  [#e2b36a]![/] {n.message}" for n in snap.notes[:12])
        therm = ", ".join(
            f"{t.name} {t.celsius:.0f}°C" for t in snap.thermals if t.celsius is not None
        ) or "n/a"

        audit_section = ""
        if self.session.audit:
            au = self.session.audit
            color = "#7ee0c6" if au.percent >= 80 else ("#e2b36a" if au.percent >= 55 else "#ef6f6c")
            st_colors = {"pass": "#7ee0c6", "warn": "#e2b36a", "skip": "#7d8b99"}
            checks_txt = "\n".join(
                f"  [{st_colors.get(c.status, '#ef6f6c')}]{c.status.upper():<4}[/]  "
                f"{c.title}  [dim]{c.detail}[/]"
                for c in au.checks
            )
            audit_section = (
                f"\n\n[#7ee0c6]{self.i18n.t('hw.audit_hdr')}[/]  "
                f"[bold {color}]{au.grade} ({au.percent}% · {au.score}/{au.max_score})[/]\n"
                f"{checks_txt}"
            )

        luks_val = ("yes" if en else "sì") if snap.storage.root_encrypted else "no"
        bat_val = (
            f"{snap.battery.status} {snap.battery.capacity_percent}%"
            if snap.battery.present
            else ("none (desktop/VM)" if en else "assente (desktop/VM)")
        )
        pane.update(
            f"[bold #7ee0c6]{snap.dmi.vendor or ''} {snap.dmi.product or snap.hostname}[/]\n"
            f"[dim]{snap.distro.pretty} · kernel {snap.distro.kernel} · init {snap.distro.init or '?'} · "
            f"{'chassis' if en else 'telaio'} {snap.chassis.value}[/]\n\n"
            f"[#7ee0c6]cpu[/]  {snap.cpu.model}\n"
            f"     {snap.cpu.cores_physical} {'phys' if en else 'fisici'} / "
            f"{snap.cpu.cores_logical} threads · {snap.cpu.arch} · {snap.cpu.max_mhz or 0:.0f} MHz max\n"
            f"     virt: {', '.join(snap.cpu.virtualization_flags) or ('none' if en else 'nessun flag')}\n\n"
            f"[#7ee0c6]ram[/]  {snap.memory.total_gib:.1f} GiB  "
            f"({'free' if en else 'liberi'} {snap.memory.available_gib:.1f})  "
            f"swap {snap.memory.swap_bytes / 1024**3:.1f} GiB\n\n"
            f"[#7ee0c6]gpu[/]\n{gpu_lines}\n\n"
            f"[#7ee0c6]{'disks' if en else 'dischi'}[/]  root LUKS: {luks_val}\n{disks}\n\n"
            f"[#7ee0c6]{'network' if en else 'rete'}[/]  host {snap.network.hostname}\n{nets}\n\n"
            f"[#7ee0c6]{'battery' if en else 'batteria'}[/]  {bat_val}\n"
            f"[#7ee0c6]{'thermals' if en else 'termica'}[/]  {therm}"
            f"{audit_section}"
            + (f"\n\n{notes}" if notes else "")
        )

    def _pane_power(self, pane: Static, body: VerticalScroll) -> None:
        reco = self.session.reco
        if reco is None:
            pane.update(self.i18n.t("notify.scan_first"))
            return
        lines = [
            f"[bold #7ee0c6]{self.i18n.t('power.title')}[/]",
            f"[italic #e2b36a]{self.i18n.t('power.reco', profile=reco.power.value)}[/]",
            "",
        ]
        for br in reco.scores:
            mark = "►" if br.profile == self.session.choices.power else " "
            filled = max(0, min(20, br.score // 5))
            bar = "█" * filled + "░" * (20 - filled)
            lines.append(f"{mark} [bold]{br.profile.value:<12}[/] {bar}  {br.score}")
        lines.append("")
        lines.append("[dim]" + " · ".join(reco.rationale[:6]) + "[/]")
        pane.update("\n".join(lines))
        opts = OptionList(
            *[Option(f"{p.value}", id=p.value) for p in PowerProfile],
            id="power-list",
        )
        body.mount(opts)
        ids = [p.value for p in PowerProfile]
        if self.session.choices.power.value in ids:
            opts.highlighted = ids.index(self.session.choices.power.value)

    def _pane_roles(self, pane: Static, body: VerticalScroll) -> None:
        pane.update(
            f"[bold #7ee0c6]{self.i18n.t('roles.title')}[/]\n"
            f"[dim]{self.i18n.t('roles.desc')}[/]"
        )
        for role in RoleId:
            cb = Checkbox(
                self.i18n.t(f"role.{role.value}"),
                value=role in self.session.choices.roles,
                id=f"role-{role.value}",
            )
            body.mount(cb)

    def _pane_security(self, pane: Static, body: VerticalScroll) -> None:
        reco = self.session.reco
        hint = reco.security.value if reco else "standard"
        pane.update(
            f"[bold #7ee0c6]{self.i18n.t('sec.title')}[/]\n"
            f"[italic #e2b36a]{self.i18n.t('sec.reco', level=hint)}[/]  "
            f"{self.i18n.t('sec.sub')}\n"
        )
        levels = [
            SecurityLevel.RELAXED,
            SecurityLevel.STANDARD,
            SecurityLevel.HARDENED,
            SecurityLevel.FORTRESS,
            SecurityLevel.CUSTOM,
        ]
        ol = OptionList(
            *[Option(self.i18n.t(f"sec.{lvl.value}"), id=lvl.value) for lvl in levels],
            id="sec-list",
        )
        body.mount(ol)
        if self.session.choices.security in levels:
            ol.highlighted = levels.index(self.session.choices.security)
        for ctrl in CONTROLS:
            enabled = next(
                (t.enabled for t in self.session.choices.toggles if t.id == ctrl.id),
                False,
            )
            risk_colors = {"high": "#ef6f6c", "medium": "#e2b36a"}
            risk_color = risk_colors.get(ctrl.risk, "#7d8b99")
            body.mount(
                Checkbox(
                    f"{ctrl.title(self.i18n.lang)}  [{risk_color}]{ctrl.risk}[/]",
                    value=enabled,
                    id=f"sec-{ctrl.id}",
                )
            )

    def _pane_packages(self, pane: Static, body: VerticalScroll) -> None:
        roles = self.session.choices.roles
        if not roles:
            pane.update(f"[bold #7ee0c6]{self.i18n.t('nav.packages')}[/]\n{self.i18n.t('pkg.none')}")
            return
        pkgs = for_roles(roles)
        desc = self.i18n.t(
            "pkg.desc",
            count=len(pkgs),
            selected=len(self.session.choices.selected_packages),
        )
        pane.update(
            f"[bold #7ee0c6]{self.i18n.t('pkg.title', roles=', '.join(r.value for r in roles))}[/]\n"
            f"[dim]{desc}[/]"
        )
        body.mount(
            Input(
                value=self.session.package_filter,
                placeholder=self.i18n.t("pkg.filter_placeholder"),
                id="pkg-filter",
            )
        )
        row = Horizontal(classes="action-row")
        body.mount(row)
        row.mount(Button(self.i18n.t("pkg.btn_recommended"), id="btn-pkg-reco", classes="-primary"))
        row.mount(Button(self.i18n.t("pkg.btn_all"), id="btn-pkg-all"))
        row.mount(Button(self.i18n.t("pkg.btn_none"), id="btn-pkg-none"))
        box = Vertical(id="pkg-list-box")
        body.mount(box)
        self._populate_package_checkboxes(box)

    def _populate_package_checkboxes(self, box: Vertical) -> None:
        roles = self.session.choices.roles
        pkgs = for_roles(roles)
        needle = self.session.package_filter.lower().strip()
        selected = set(self.session.choices.selected_packages)
        snap = self.session.snapshot
        primary = self.session.choices.primary_manager
        extra = tuple(self.session.choices.extra_managers)
        en = self.i18n.lang == "en"

        for pkg in pkgs:
            summary = pkg.summary_en if en else pkg.summary_it
            if needle and needle not in pkg.id.lower() and needle not in summary.lower():
                continue
            mark = " · ".join(r.value for r in pkg.roles if r in roles)
            badges: list[str] = []
            if snap and primary:
                spec = resolve_install(
                    pkg,
                    snap.distro.family,
                    primary,
                    extra=extra,
                    enable_blackarch=self.session.choices.enable_blackarch,
                    enable_flatpak=self.session.choices.enable_flatpak
                    or ManagerKind.FLATPAK in extra,
                )
                already = self.session.installed_cache.get(spec.manager, set())
                if spec.via == "missing":
                    badges.append(f"[#ef6f6c]{self.i18n.t('pkg.badge_missing')}[/]")
                elif is_spec_installed(spec.display_name, spec.pkg_id, already):
                    badges.append(f"[#7ee0c6]{self.i18n.t('pkg.badge_installed')}[/]")
                elif spec.via != "native":
                    badges.append(f"[#e2b36a]{spec.via}[/]")
            if pkg.heavy:
                badges.append(f"[dim]{self.i18n.t('pkg.badge_heavy')}[/]")
            badge_str = ("  " + " ".join(badges)) if badges else ""
            box.mount(
                Checkbox(
                    f"{pkg.id} — {summary}  [dim]{mark}[/]{badge_str}",
                    value=pkg.id in selected,
                    id=f"pkg-{pkg.id}",
                )
            )

    def _pane_managers(self, pane: Static, body: VerticalScroll) -> None:
        snap = self.session.snapshot
        if not snap:
            pane.update(self.i18n.t("notify.scan_first"))
            return
        en = self.i18n.lang == "en"
        present = [m for m in snap.managers if m.present]
        lines = [
            f"[bold #7ee0c6]{self.i18n.t('mgr.title')}[/]",
            f"[dim]{self.i18n.t('mgr.desc')}[/]",
            "",
        ]
        for m in present:
            tag = []
            if m.native:
                tag.append("native" if en else "nativo")
            if m.helper:
                tag.append("helper")
            if m.locked:
                tag.append("LOCK")
            if m.extra_repos:
                tag.append("repos:" + ",".join(m.extra_repos))
            cur = " ►" if m.kind == self.session.choices.primary_manager else ""
            lines.append(f"{cur} [bold]{m.kind.value}[/]  {m.version or ''}  [dim]{' '.join(tag)}[/]")
            for note_item in m.notes:
                lines.append(f"     [dim]{note_item.message}[/]")
        missing = [
            m.kind.value
            for m in snap.managers
            if not m.present
            and m.kind
            in {
                ManagerKind.YAY,
                ManagerKind.PARU,
                ManagerKind.NALA,
                ManagerKind.FLATPAK,
                ManagerKind.PIPX,
            }
        ]
        if missing:
            lines.append("")
            lbl = "not present (optional extras): " if en else "non presenti (installabili come extra): "
            lines.append(f"[dim]{lbl}{', '.join(missing)}[/]")
        pane.update("\n".join(lines))

        ol = OptionList(id="mgr-list")
        body.mount(ol)
        selectable = [m for m in present if m.kind != ManagerKind.SNAP]
        for m in selectable:
            ol.add_option(
                Option(self.i18n.t("mgr.primary_prefix", kind=m.kind.value), id=f"pri-{m.kind.value}")
            )
        for idx, m in enumerate(selectable):
            if m.kind == self.session.choices.primary_manager:
                ol.highlighted = idx
                break

        body.mount(
            Checkbox(
                self.i18n.t("mgr.opt_blackarch"),
                value=self.session.choices.enable_blackarch,
                id="opt-blackarch",
            )
        )
        body.mount(
            Checkbox(
                self.i18n.t("mgr.opt_flatpak"),
                value=self.session.choices.enable_flatpak,
                id="opt-flatpak",
            )
        )
        body.mount(
            Checkbox(
                self.i18n.t("mgr.opt_pipx"),
                value=ManagerKind.PIPX in self.session.choices.extra_managers,
                id="opt-pipx",
            )
        )
        for kind, key_id, i18n_key in (
            (ManagerKind.YAY, "ret-yay", "mgr.ret_yay"),
            (ManagerKind.PARU, "ret-paru", "mgr.ret_paru"),
            (ManagerKind.NALA, "ret-nala", "mgr.ret_nala"),
        ):
            if any(m.kind == kind for m in present):
                body.mount(
                    Checkbox(
                        self.i18n.t(i18n_key),
                        value=kind in self.session.choices.retire_helpers,
                        id=key_id,
                    )
                )

    def _pane_review(self, pane: Static, body: VerticalScroll) -> None:
        if not self.session.snapshot:
            pane.update(self.i18n.t("notify.scan_first"))
            return
        plan = build_plan(self.session.snapshot, self.session.choices)
        warns = (
            "\n".join(f"[#e2b36a]![/] {w}" for w in plan.warnings)
            or f"[dim]{self.i18n.t('review.no_warn')}[/]"
        )
        steps = "\n".join(
            f"  [{'#ef6f6c' if s.risk == 'high' else '#e2b36a' if s.risk == 'medium' else '#7d8b99'}]"
            f"{s.risk:>6}[/]  {s.title}  [dim]{' '.join(s.command[:4])}[/]"
            for s in plan.steps[:80]
        )
        pane.update(
            f"[bold #7ee0c6]{self.i18n.t('review.title')}[/]  "
            f"[dim]{plan.journal_id} · {len(plan.steps)} steps[/]\n"
            f"{warns}\n\n{steps}"
        )
        body.mount(
            Checkbox(
                self.i18n.t("review.dry_label"),
                value=self.session.choices.dry_run,
                id="opt-dry",
            )
        )
        row = Horizontal(classes="action-row")
        body.mount(row)
        row.mount(Button(self.i18n.t("review.export"), id="btn-export", classes="-primary"))

    def _pane_apply(self, pane: Static, body: VerticalScroll) -> None:
        pane.update(
            f"[bold #7ee0c6]{self.i18n.t('apply.title')}[/]\n{self.i18n.t('apply.desc')}"
        )
        log = RichLog(id="apply-log", highlight=True, markup=True)
        body.mount(log)
        for line in self.session.apply_log[-80:]:
            log.write(line)
        row = Horizontal(classes="action-row")
        body.mount(row)
        row.mount(Button(self.i18n.t("apply.btn_dry"), id="btn-dry", classes="-primary"))
        row.mount(Button(self.i18n.t("apply.btn_live"), id="btn-live", classes="-danger"))
        row.mount(Button(self.i18n.t("apply.btn_cancel"), id="btn-cancel"))
        row.mount(Button(self.i18n.t("apply.btn_export"), id="btn-export"))

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("step-"):
            await self.goto(bid[5:])
            return
        if bid == "btn-quit":
            self.action_quit_app()
        elif bid == "btn-scan":
            await self._scan()
        elif bid == "btn-export":
            self._export()
        elif bid == "btn-dry":
            self._start_apply(dry=True, confirm=True)
        elif bid == "btn-live":
            self._request_live_apply()
        elif bid == "btn-cancel":
            if self._cancel_event and self.session.applying:
                self._cancel_event.set()
                self.notify(self.i18n.t("notify.cancelling"), severity="warning")
        elif bid == "btn-pkg-reco":
            self.session.seed_packages()
            await self._render_pane()
        elif bid == "btn-pkg-all":
            self.session.select_all_packages()
            await self._render_pane()
        elif bid == "btn-pkg-none":
            self.session.clear_packages()
            await self._render_pane()

    def _request_live_apply(self) -> None:
        if not self.session.snapshot:
            self.notify(self.i18n.t("notify.scan_first"), severity="error")
            return
        if self.session.applying:
            self.notify(self.i18n.t("apply.already_running"), severity="warning")
            return
        plan = build_plan(self.session.snapshot, self.session.choices)
        privileged = len(list(plan.privileged_steps()))
        high_risk = [s.title for s in plan.steps if s.risk == "high"]

        def _after_confirm(confirmed: bool | None) -> None:
            if confirmed:
                self._start_apply(dry=False, confirm=True)

        self.push_screen(
            ConfirmLiveModal(
                self.i18n,
                host=plan.hostname,
                total_steps=len(plan.steps),
                privileged_steps=privileged,
                high_risk_titles=high_risk,
            ),
            _after_confirm,
        )

    def _start_apply(self, *, dry: bool, confirm: bool) -> None:
        if not self.session.snapshot:
            self.notify(self.i18n.t("notify.scan_first"), severity="error")
            return
        if self.session.applying:
            self.notify(self.i18n.t("apply.already_running"), severity="warning")
            return
        self.session.choices.dry_run = dry
        self.session.applying = True
        self._cancel_event = threading.Event()
        self._write_apply_log(
            f"[bold #7ee0c6]▶ {self.i18n.t('apply.running')} "
            f"({'dry-run' if dry else 'LIVE'})[/]"
        )
        self._apply_worker(dry=dry, confirm=confirm)

    def _write_apply_log(self, line: str) -> None:
        self.session.apply_log.append(line)
        try:
            logw = self.query_one("#apply-log", RichLog)
            logw.write(line)
        except Exception:  # noqa: BLE001
            pass

    @work(thread=True, exclusive=True, name="apply")
    def _apply_worker(self, *, dry: bool, confirm: bool) -> None:
        assert self.session.snapshot is not None
        plan = build_plan(self.session.snapshot, self.session.choices)

        def _on_step(res: StepResult, idx: int, total: int) -> None:
            color = "#7d8b99" if res.skipped else ("#7ee0c6" if res.ok else "#ef6f6c")
            flag = "SKIP" if res.skipped else ("OK" if res.ok else "FAIL")
            line = (
                f"[{color}]{flag:<4}[/] [{idx}/{total}] {res.title} "
                f"[dim]({res.duration_ms}ms) {res.output[:140]}[/]"
            )
            self.call_from_thread(self._write_apply_log, line)

        try:
            results = apply_plan(
                plan,
                dry_run=dry,
                confirm_live=confirm,
                on_step=_on_step,
                cancel_event=self._cancel_event,
            )
        except (TesseraError, UserAbort) as exc:
            self.call_from_thread(self._write_apply_log, f"[bold #ef6f6c]{exc.render()}[/]")
            self.call_from_thread(self.notify, exc.args[0], severity="error")
        else:
            msg_key = "notify.done_dry" if dry else "notify.done_live"
            self.call_from_thread(self.notify, self.i18n.t(msg_key, count=len(results)))
        finally:
            self.session.applying = False
            self._cancel_event = None

    async def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "pkg-filter":
            return
        self.session.package_filter = event.value
        try:
            box = self.query_one("#pkg-list-box", Vertical)
        except Exception:  # noqa: BLE001
            return
        await box.remove_children()
        self._populate_package_checkboxes(box)

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        cid = event.checkbox.id or ""
        val = event.value
        if cid.startswith("role-"):
            role = RoleId(cid.split("-", 1)[1])
            self.session.set_role(role, val)
            return
        if cid.startswith("pkg-"):
            pid = cid[4:]
            if val and pid not in self.session.choices.selected_packages:
                self.session.choices.selected_packages.append(pid)
            if not val and pid in self.session.choices.selected_packages:
                self.session.choices.selected_packages.remove(pid)
            return
        if cid.startswith("sec-"):
            sid = cid[4:]
            for toggle in self.session.choices.toggles:
                if toggle.id == sid:
                    toggle.enabled = val
                    break
            self.session.choices.security = SecurityLevel.CUSTOM
            return
        if cid == "opt-blackarch":
            self.session.choices.enable_blackarch = val
        elif cid == "opt-flatpak":
            self.session.choices.enable_flatpak = val
            if val and ManagerKind.FLATPAK not in self.session.choices.extra_managers:
                self.session.choices.extra_managers.append(ManagerKind.FLATPAK)
            if not val and ManagerKind.FLATPAK in self.session.choices.extra_managers:
                self.session.choices.extra_managers.remove(ManagerKind.FLATPAK)
        elif cid == "opt-pipx":
            if val and ManagerKind.PIPX not in self.session.choices.extra_managers:
                self.session.choices.extra_managers.append(ManagerKind.PIPX)
            if not val and ManagerKind.PIPX in self.session.choices.extra_managers:
                self.session.choices.extra_managers.remove(ManagerKind.PIPX)
        elif cid == "ret-yay":
            self._retire(ManagerKind.YAY, val)
        elif cid == "ret-paru":
            self._retire(ManagerKind.PARU, val)
        elif cid == "ret-nala":
            self._retire(ManagerKind.NALA, val)
        elif cid == "opt-dry":
            self.session.choices.dry_run = val

    def _retire(self, kind: ManagerKind, val: bool) -> None:
        if val and kind not in self.session.choices.retire_helpers:
            self.session.choices.retire_helpers.append(kind)
        if not val and kind in self.session.choices.retire_helpers:
            self.session.choices.retire_helpers.remove(kind)

    async def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        oid = event.option_id or event.option.id or ""
        if self.step == "power" and oid in {p.value for p in PowerProfile}:
            self.session.choices.power = PowerProfile(oid)
            await self._render_pane()
        elif self.step == "security" and oid in {s.value for s in SecurityLevel}:
            self.session.set_security(SecurityLevel(oid))
            await self._render_pane()
        elif oid.startswith("pri-"):
            self.session.choices.primary_manager = ManagerKind(oid[4:])
            await self._render_pane()
