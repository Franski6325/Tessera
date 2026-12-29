import pytest
from conftest import snap

from tessera.engine.audit import audit_host
from tessera.engine.diff import diff_snapshots
from tessera.exceptions import CatalogError
from tessera.models import (
    ManagerKind,
    PowerProfile,
    RoleId,
    SecurityLevel,
    UserChoices,
    to_dict,
)
from tessera.profiles import list_profiles, load_profile, save_profile


def test_audit_host_scores_and_handles_container():
    plain = audit_host(snap(encrypted=False, container=False), lang="it")
    assert 0 <= plain.percent <= 100
    assert plain.grade in {"A+", "A", "B", "C", "D", "F"}
    luks_chk = next(c for c in plain.checks if c.id == "luks_root")
    assert luks_chk.status == "warn"

    enc = audit_host(snap(encrypted=True, container=False), lang="en")
    luks_enc = next(c for c in enc.checks if c.id == "luks_root")
    assert luks_enc.status == "pass"

    cont = audit_host(snap(container=True), lang="en")
    skipped = [c for c in cont.checks if c.status == "skip"]
    assert len(skipped) >= 5


def test_diff_snapshots_detects_drift_and_luks_warning():
    a = to_dict(snap(encrypted=True, ram_gib=16, hostname="box-a"))
    b = to_dict(snap(encrypted=False, ram_gib=32, hostname="box-b"))
    diff = diff_snapshots(a, b)
    fields = {c.field: c for c in diff.changes}
    assert "hostname" in fields
    assert "memory.total_bytes" in fields
    assert "storage.root_encrypted" in fields
    assert fields["storage.root_encrypted"].severity == "warning"

    same = diff_snapshots(a, a)
    assert same.changes == ()


def test_profiles_round_trip_and_path_traversal_rejection(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    choices = UserChoices(
        power=PowerProfile.PERFORMANCE,
        roles=[RoleId.CYBER, RoleId.DEVELOPER],
        security=SecurityLevel.HARDENED,
        selected_packages=["nmap", "git", "ripgrep"],
        primary_manager=ManagerKind.PACMAN,
        extra_managers=[ManagerKind.FLATPAK],
        enable_blackarch=True,
        enable_flatpak=True,
        language="en",
    )
    saved = save_profile("cyber-dev", choices, description="Lab setup")
    assert saved.is_file()
    assert "cyber-dev" in list_profiles()

    loaded = load_profile("cyber-dev")
    assert loaded.power == PowerProfile.PERFORMANCE
    assert loaded.roles == [RoleId.CYBER, RoleId.DEVELOPER]
    assert loaded.security == SecurityLevel.HARDENED
    assert loaded.selected_packages == ["nmap", "git", "ripgrep"]
    assert loaded.enable_blackarch is True
    assert loaded.enable_flatpak is True

    with pytest.raises(CatalogError) as ei:
        save_profile("../escape", choices)
    assert ei.value.code == "profile.name"
