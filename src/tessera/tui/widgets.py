"""Chrome widgets: mosaic rail, status bar, and localized command palette."""

from __future__ import annotations

import contextlib

from textual.app import ComposeResult
from textual.containers import Vertical
from textual.message import Message
from textual.widgets import Button, Input, Label, ListItem, ListView, Static

from tessera.i18n import I18n
from tessera.tui.brand import rail_brand
from tessera.tui.state import STEPS

STEP_NUMBERS: dict[str, str] = {
    "welcome": "01",
    "hardware": "02",
    "power": "03",
    "roles": "04",
    "security": "05",
    "packages": "06",
    "managers": "07",
    "review": "08",
    "apply": "09",
}


class CommandItem(ListItem):
    """Typed ListItem holding a command identifier for Palette."""

    def __init__(self, command: str, label: str) -> None:
        super().__init__(Label(f"{label}  [dim]{command}[/]"))
        self.command = command


class Rail(Vertical):
    """Vertical mosaic of steps — clickable, keyboard-driven, live i18n relabelable."""

    def __init__(self, i18n: I18n, current: str = "welcome") -> None:
        super().__init__(id="rail")
        self.i18n = i18n
        self.current = current

    def compose(self) -> ComposeResult:
        yield Static(rail_brand(), id="rail-brand")
        for key in STEPS:
            num = STEP_NUMBERS[key]
            name = self.i18n.t(f"nav.{key}")
            yield Button(f"{num}  {name}", id=f"step-{key}", classes="rail-btn")
        yield Static(f"[dim]{self.i18n.t('rail.help')}[/]", id="rail-help")

    def on_mount(self) -> None:
        self.set_current(self.current)

    def refresh_labels(self) -> None:
        for key in STEPS:
            try:
                btn = self.query_one(f"#step-{key}", Button)
            except Exception:  # noqa: BLE001
                continue
            btn.label = f"{STEP_NUMBERS[key]}  {self.i18n.t(f'nav.{key}')}"
        with contextlib.suppress(Exception):
            self.query_one("#rail-help", Static).update(f"[dim]{self.i18n.t('rail.help')}[/]")

    def set_current(self, step: str) -> None:
        self.current = step
        for key in STEPS:
            try:
                btn = self.query_one(f"#step-{key}", Button)
            except Exception:  # noqa: BLE001
                continue
            if key == step:
                btn.add_class("rail-active")
            else:
                btn.remove_class("rail-active")


class StatusBar(Static):
    def __init__(self) -> None:
        super().__init__(id="status")

    def set_host(self, host: str, distro: str, extra: str = "", audit: str = "") -> None:
        bits = [f"[bold #7ee0c6]{host}[/]", distro]
        if extra:
            bits.append(extra)
        if audit:
            bits.append(audit)
        self.update("  ·  ".join(bits))


class Palette(Vertical):
    class Chosen(Message):
        def __init__(self, command: str) -> None:
            super().__init__()
            self.command = command

    def __init__(self, i18n: I18n, *, id: str | None = None) -> None:
        super().__init__(id=id)
        self.i18n = i18n

    def _commands(self) -> tuple[tuple[str, str], ...]:
        en = self.i18n.lang == "en"
        go = "Go to" if en else "Vai a"
        return (
            ("goto:welcome", f"{go} {self.i18n.t('nav.welcome')}"),
            ("goto:hardware", f"{go} {self.i18n.t('nav.hardware')}"),
            ("goto:power", f"{go} {self.i18n.t('nav.power')}"),
            ("goto:roles", f"{go} {self.i18n.t('nav.roles')}"),
            ("goto:security", f"{go} {self.i18n.t('nav.security')}"),
            ("goto:packages", f"{go} {self.i18n.t('nav.packages')}"),
            ("goto:managers", f"{go} {self.i18n.t('nav.managers')}"),
            ("goto:review", f"{go} {self.i18n.t('nav.review')}"),
            ("goto:apply", f"{go} {self.i18n.t('nav.apply')}"),
            ("scan", "Rescan hardware & audit" if en else "Ri-esegui scansione hardware e audit"),
            ("lang:it", "Lingua: italiano"),
            ("lang:en", "Language: English"),
            ("export", "Export plan as bash script" if en else "Esporta piano come script bash"),
            ("quit", "Quit" if en else "Esci"),
        )

    def compose(self) -> ComposeResult:
        yield Label(self.i18n.t("palette.title"), id="palette-title")
        yield Input(placeholder=self.i18n.t("palette.placeholder"), id="palette-input")
        yield ListView(id="palette-list")

    def on_mount(self) -> None:
        self._fill("")
        self.query_one("#palette-input", Input).focus()

    def _fill(self, needle: str) -> None:
        needle = needle.lower().strip()
        lv = self.query_one("#palette-list", ListView)
        lv.clear()
        for cmd, label in self._commands():
            if needle and needle not in cmd and needle not in label.lower():
                continue
            lv.append(CommandItem(cmd, label))

    def on_input_changed(self, event: Input.Changed) -> None:
        self._fill(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        del event
        lv = self.query_one("#palette-list", ListView)
        if lv.children:
            first = lv.children[0]
            if isinstance(first, CommandItem):
                self.post_message(self.Chosen(first.command))

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        if isinstance(event.item, CommandItem):
            self.post_message(self.Chosen(event.item.command))
