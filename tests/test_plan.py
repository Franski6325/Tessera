import subprocess

from conftest import snap

from tessera.apply.internal import SYSCTL_BODY, dispatch
from tessera.apply.planner import build_plan, plan_to_script
from tessera.catalog.security import defaults_for
from tessera.models import ManagerKind, PowerProfile, RoleId, SecurityLevel, UserChoices
from tessera.tui.state import Session


def test_plan_contains_firewall_and_packages():
    s = snap()
    choices = UserChoices(
        power=PowerProfile.BALANCED,
        roles=[RoleId.CYBER, RoleId.DEVELOPER],
        security=SecurityLevel.HARDENED,
        toggles=defaults_for(SecurityLevel.HARDENED),
        selected_packages=["nmap", "git", "ripgrep"],
        primary_manager=ManagerKind.PACMAN,
        dry_run=True,
    )
    plan = build_plan(s, choices)
    titles = " ".join(st.title.lower() for st in plan.steps)
    assert "nmap" in titles or "già presente" in titles or "installa" in titles
    assert any(st.kind == "firewall" for st in plan.steps)
    assert any(st.kind == "sysctl" for st in plan.steps)
    # Power service step for TLP on laptop
    assert any(st.command == ("tessera-internal", "service", "tlp") for st in plan.steps)
    assert plan.warnings  # cyber legal warning


def test_luks_never_formats():
    s = snap(encrypted=False)
    choices = UserChoices(
        security=SecurityLevel.FORTRESS,
        toggles=defaults_for(SecurityLevel.FORTRESS),
        roles=[RoleId.DAILY],
    )
    plan = build_plan(s, choices)
    luks = [
        st
        for st in plan.steps
        if "luks" in st.id or "cifr" in st.title.lower() or "LUKS" in st.title
    ]
    assert luks
    for st in luks:
        joined = " ".join(st.command).lower()
        assert "mkfs" not in joined
        assert "cryptsetup luksformat" not in joined
        assert st.kind == "info"


def test_exported_bash_script_passes_bash_n_with_quotes_and_apostrophes(tmp_path):
    """Regression test: Italian apostrophes (l'helper) and hostile hostnames must remain valid bash."""
    s = snap(hostname="host'$(touch /tmp/pwned)'\"lab", transport="sata")
    choices = UserChoices(
        power=PowerProfile.BATTERY,
        roles=[RoleId.CYBER, RoleId.DEVELOPER],
        security=SecurityLevel.FORTRESS,
        toggles=defaults_for(SecurityLevel.FORTRESS),
        selected_packages=["nmap", "nuclei", "git"],
        primary_manager=ManagerKind.YAY,
        retire_helpers=[ManagerKind.YAY],
        enable_blackarch=True,
        dry_run=False,
    )
    plan = build_plan(s, choices)
    script_text = plan_to_script(plan, dry_run=False)
    script_file = tmp_path / "plan.sh"
    script_file.write_text(script_text, encoding="utf-8")
    proc = subprocess.run(["bash", "-n", str(script_file)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert "run_as_operator" in script_text


def test_arch_live_usb_never_runs_bare_pacman_sy():
    s = snap(live=True)
    choices = UserChoices(
        roles=[RoleId.DAILY],
        selected_packages=["git"],
        primary_manager=ManagerKind.PACMAN,
    )
    plan = build_plan(s, choices)
    commands = [st.command for st in plan.steps]
    assert ("pacman", "-Sy") not in commands
    assert ("pacman", "-Syu", "--noconfirm") not in commands


def test_sysctl_dry_does_not_write():
    msg = dispatch("sysctl", [], dry=True)
    assert "DRY" in msg
    assert "kernel.randomize_va_space" in SYSCTL_BODY


def test_session_seed_skips_heavy_on_low_ram():
    s = snap(ram_gib=4)
    sess = Session(snapshot=s)
    sess.choices.roles = [RoleId.CREATIVE]
    sess.seed_packages()
    assert "blender" not in sess.choices.selected_packages
