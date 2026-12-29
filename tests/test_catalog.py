import pytest

from tessera.catalog.packages import PACKAGES, by_id, for_roles, name_for
from tessera.catalog.security import CONTROLS, defaults_for
from tessera.exceptions import PackageManagerError
from tessera.models import DistroFamily, ManagerKind, RoleId, SecurityLevel
from tessera.pkg.query import _parse_pipx_short, is_spec_installed
from tessera.pkg.resolve import (
    PROTECTED_NATIVE,
    refresh_argv,
    resolve_install,
    retire_helper_argv,
    upgrade_argv,
)


def test_cyber_and_developer_union():
    pkgs = for_roles([RoleId.CYBER, RoleId.DEVELOPER])
    ids = {p.id for p in pkgs}
    assert "nmap" in ids
    assert "git" in ids
    assert "build-essential" in ids
    assert "sqlmap" in ids


def test_nmap_on_every_family():
    pkg = by_id("nmap")
    assert pkg is not None
    for family in DistroFamily:
        if family == DistroFamily.UNKNOWN:
            continue
        assert name_for(pkg, family) == "nmap"


def test_explicit_none_exclusions_are_respected():
    """Regression test for the n() sentinel bug where explicit None fell back to default."""
    ts = by_id("timeshift")
    assert ts is not None
    assert name_for(ts, DistroFamily.FEDORA) is None
    assert name_for(ts, DistroFamily.ALPINE) is None
    assert name_for(ts, DistroFamily.RHEL) is None
    assert name_for(ts, DistroFamily.DEBIAN) == "timeshift"

    aa = by_id("apparmor")
    assert aa is not None
    assert name_for(aa, DistroFamily.FEDORA) is None
    assert name_for(aa, DistroFamily.RHEL) is None
    assert name_for(aa, DistroFamily.ARCH) == "apparmor"

    gh = by_id("gh")
    assert gh is not None
    assert name_for(gh, DistroFamily.DEBIAN) is None
    assert name_for(gh, DistroFamily.ARCH) == "github-cli"


def test_no_bogus_placeholder_packages():
    assert by_id("journalctl-less") is None
    assert len({p.id for p in PACKAGES}) == len(PACKAGES)


def test_missing_package_marked_missing():
    pkg = by_id("nuclei")
    assert pkg is not None
    spec = resolve_install(pkg, DistroFamily.DEBIAN, ManagerKind.APT)
    assert spec.via == "missing"
    spec2 = resolve_install(pkg, DistroFamily.ARCH, ManagerKind.YAY)
    assert spec2.via == "aur"
    assert spec2.run_as_user is True


def test_arch_avoids_partial_upgrade_sy():
    assert refresh_argv(ManagerKind.PACMAN) == ()
    assert refresh_argv(ManagerKind.YAY) == ()
    assert upgrade_argv(ManagerKind.PACMAN) == ("pacman", "-Syu", "--noconfirm")


def test_pipx_short_parsing_and_multi_token_installed():
    parsed = _parse_pipx_short("volatility3 2.7.0\nimpacket 0.12.0\n")
    assert parsed == {"volatility3", "impacket"}
    assert is_spec_installed("gcc make gcc-c++", "build-essential", {"gcc", "make", "gcc-c++"})
    assert not is_spec_installed("gcc make gcc-c++", "build-essential", {"gcc", "make"})
    assert not is_spec_installed("@development-tools", "build-essential", {"gcc"})


def test_cannot_retire_pacman():
    with pytest.raises(PackageManagerError) as ei:
        retire_helper_argv(ManagerKind.PACMAN)
    assert ei.value.code == "pkg.protected"
    assert ManagerKind.PACMAN in PROTECTED_NATIVE


def test_retire_yay_keeps_deps():
    argv = retire_helper_argv(ManagerKind.YAY)
    assert argv[0] == "pacman"
    assert "-R" in argv
    assert "-Rns" not in " ".join(argv)
    assert "yay" in argv


def test_fortress_enables_usbguard():
    toggles = {t.id: t.enabled for t in defaults_for(SecurityLevel.FORTRESS)}
    assert toggles["usbguard"] is True
    assert toggles["firewall_inbound_deny"] is True
    assert toggles["firewall_allow_ssh"] is False


def test_relaxed_keeps_vault():
    toggles = {t.id: t.enabled for t in defaults_for(SecurityLevel.RELAXED)}
    assert toggles["password_store"] is True
    assert toggles["kernel_sysctl"] is False


def test_all_controls_have_copy():
    assert len(CONTROLS) >= 12
    for c in CONTROLS:
        assert c.title_it
        assert c.title_en
        assert c.blurb_it
        assert c.blurb_en
        assert "raffreddamento" not in c.title_it.lower()
