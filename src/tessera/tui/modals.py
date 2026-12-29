"""Modal overlays for Tessera TUI: help, command palette, live-apply confirmation, quit guard."""

from __future__ import annotations

from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Static

from tessera.i18n import I18n
from tessera.tui.widgets import Palette


class HelpModal(ModalScreen[None]):
    BINDINGS = [
        Binding("escape", "close", "close", show=False),
        Binding("q", "close", "close", show=False),
        Binding("question_mark", "close", "close", show=False),
    ]

    def __init__(self, i18n: I18n) -> None:
        super().__init__()
        self.i18n = i18n

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-overlay"):
            yield Static(self.i18n.t("help.body"), id="help-box")

    def action_close(self) -> None:
        self.dismiss(None)


class PaletteModal(ModalScreen[str | None]):
    def __init__(self, i18n: I18n) -> None:
        super().__init__()
        self.i18n = i18n

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-overlay"):
            yield Palette(self.i18n, id="palette")

    def on_palette_chosen(self, event: Palette.Chosen) -> None:
        self.dismiss(event.command)

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape":
            self.dismiss(None)


class ConfirmLiveModal(ModalScreen[bool]):
    """Explicit safety confirmation gate before executing live host mutations."""

    BINDINGS = [Binding("escape", "cancel", "cancel", show=False)]

    def __init__(
        self,
        i18n: I18n,
        *,
        host: str,
        total_steps: int,
        privileged_steps: int,
        high_risk_titles: list[str],
    ) -> None:
        super().__init__()
        self.i18n = i18n
        self.host = host
        self.total_steps = total_steps
        self.privileged_steps = privileged_steps
        self.high_risk_titles = high_risk_titles

    def compose(self) -> ComposeResult:
        if self.high_risk_titles:
            items = "\n".join(f"  • {t}" for t in self.high_risk_titles[:8])
            high_risk_block = self.i18n.t("confirm.high_risk_hdr", items=items)
        else:
            high_risk_block = self.i18n.t("confirm.no_high_risk")
        body = self.i18n.t(
            "confirm.live_body",
            total=self.total_steps,
            host=self.host,
            privileged=self.privileged_steps,
            high_risk=high_risk_block,
        )
        with Vertical(classes="modal-overlay"), Vertical(id="confirm-box"):
            yield Static(self.i18n.t("confirm.live_title"), id="confirm-title")
            yield Static(body)
            with Horizontal(classes="action-row"):
                yield Button(
                    self.i18n.t("confirm.cancel"),
                    id="btn-confirm-cancel",
                    classes="-primary",
                )
                yield Button(
                    self.i18n.t("confirm.proceed"),
                    id="btn-confirm-live",
                    classes="-danger",
                )

    def on_mount(self) -> None:
        self.query_one("#btn-confirm-cancel", Button).focus()

    def action_cancel(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-confirm-live")


class ConfirmQuitModal(ModalScreen[bool]):
    """Guard against accidental quit while an apply worker is running."""

    BINDINGS = [Binding("escape", "stay", "stay", show=False)]

    def __init__(self, i18n: I18n) -> None:
        super().__init__()
        self.i18n = i18n

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-overlay"), Vertical(id="confirm-box"):
            yield Static(self.i18n.t("confirm.quit_title"), id="confirm-title")
            yield Static(self.i18n.t("confirm.quit_body"))
            with Horizontal(classes="action-row"):
                yield Button(
                    self.i18n.t("confirm.quit_no"),
                    id="btn-quit-no",
                    classes="-primary",
                )
                yield Button(
                    self.i18n.t("confirm.quit_yes"),
                    id="btn-quit-yes",
                    classes="-danger",
                )

    def on_mount(self) -> None:
        self.query_one("#btn-quit-no", Button).focus()

    def action_stay(self) -> None:
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "btn-quit-yes")


__all__ = ["ConfirmLiveModal", "ConfirmQuitModal", "HelpModal", "PaletteModal"]
