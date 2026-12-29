import pytest
from textual.widgets import Button, Checkbox, Input, OptionList

from tessera.models import RoleId
from tessera.tui.app import TesseraApp
from tessera.tui.modals import ConfirmLiveModal, HelpModal


@pytest.mark.asyncio
async def test_tui_welcome_then_hardware():
    app = TesseraApp(lang="it")
    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        assert app.step == "welcome"
        await pilot.press("n")
        await pilot.pause()
        assert app.session.snapshot is not None
        assert app.session.audit is not None
        assert app.step == "hardware"
        pane = app.query_one("#pane")
        text = pane.renderable if hasattr(pane, "renderable") else str(pane)
        blob = str(text).lower()
        assert "cpu" in blob or "ram" in blob or app.session.snapshot.cpu.model


@pytest.mark.asyncio
async def test_tui_power_select_does_not_duplicate_ids():
    app = TesseraApp(lang="it")
    async with app.run_test(size=(140, 46)) as pilot:
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        assert app.step == "power"
        ol = app.query_one("#power-list", OptionList)
        ol.highlighted = 2  # battery
        ol.action_select()
        await pilot.pause()
        lists = list(app.query("#power-list"))
        assert len(lists) == 1
        assert app.session.choices.power.value == "battery"
        # second select must also stay unique
        lists[0].highlighted = 1
        lists[0].action_select()
        await pilot.pause()
        assert len(list(app.query("#power-list"))) == 1


@pytest.mark.asyncio
async def test_tui_roles_and_security_navigation():
    app = TesseraApp(lang="it")
    async with app.run_test(size=(140, 46)) as pilot:
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        await pilot.press("n")
        await pilot.pause()
        assert app.step == "power"
        await pilot.press("n")
        await pilot.pause()
        assert app.step == "roles"
        boxes = list(app.query(Checkbox))
        assert boxes
        await pilot.press("n")
        await pilot.pause()
        assert app.step == "security"
        await pilot.press("p")
        await pilot.pause()
        assert app.step == "roles"


@pytest.mark.asyncio
async def test_tui_live_language_switch_and_help_modal():
    app = TesseraApp(lang="it")
    async with app.run_test(size=(120, 38)) as pilot:
        await pilot.pause()
        await app.set_language("en")
        await pilot.pause()
        assert app.i18n.lang == "en"
        assert app.session.choices.language == "en"
        btn = app.query_one("#step-packages", Button)
        assert "tools" in str(btn.label).lower()

        await pilot.press("question_mark")
        await pilot.pause()
        assert isinstance(app.screen, HelpModal)
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, HelpModal)


@pytest.mark.asyncio
async def test_tui_package_filter_and_role_preservation():
    app = TesseraApp(lang="it")
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await app.goto("packages")
        await pilot.pause()
        app.session.set_role(RoleId.DEVELOPER, True)
        app.session.choices.selected_packages = ["git"]
        # Adding cyber must preserve custom selection ("git") while adding cyber defaults
        app.session.set_role(RoleId.CYBER, True)
        assert "git" in app.session.choices.selected_packages
        assert "nmap" in app.session.choices.selected_packages

        await app.goto("packages")
        await pilot.pause()
        flt = app.query_one("#pkg-filter", Input)
        flt.value = "nmap"
        await pilot.pause()
        visible = [cb.id for cb in app.query("#pkg-list-box Checkbox")]
        assert visible == ["pkg-nmap"]


@pytest.mark.asyncio
async def test_tui_live_apply_requires_confirmation_modal_and_dry_streams(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    app = TesseraApp(lang="en")
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        await app.goto("apply")
        await pilot.pause()

        # Clicking live button MUST open ConfirmLiveModal rather than executing immediately
        await pilot.click("#btn-live")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmLiveModal)
        await pilot.click("#btn-confirm-cancel")
        await pilot.pause()
        assert not isinstance(app.screen, ConfirmLiveModal)
        assert not app.session.apply_log

        # Dry run runs in worker thread and appends streaming output
        await pilot.click("#btn-dry")
        await app.workers.wait_for_complete()
        await pilot.pause()
        assert app.session.apply_log


@pytest.mark.asyncio
async def test_tui_narrow_terminal_smoke():
    app = TesseraApp(lang="en")
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await app.goto("hardware")
        await pilot.pause()
        await app.goto("review")
        await pilot.pause()
        assert app.step == "review"
