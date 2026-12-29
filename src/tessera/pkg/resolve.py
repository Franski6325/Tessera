"""Translate a package id into an install argv for the selected manager. Never uninstall user apps."""

from __future__ import annotations

from dataclasses import dataclass

from tessera.catalog.packages import Pkg, name_for
from tessera.exceptions import PackageManagerError
from tessera.models import DistroFamily, ManagerKind, ManagerStatus

_NONROOT_MANAGERS = frozenset({ManagerKind.YAY, ManagerKind.PARU, ManagerKind.PIPX})


@dataclass(frozen=True)
class InstallSpec:
    pkg_id: str
    manager: ManagerKind
    argv: tuple[str, ...]
    display_name: str
    via: str  # native | aur | blackarch | flatpak | pipx | missing
    note: str = ""
    run_as_user: bool = False


def pick_primary(
    managers: tuple[ManagerStatus, ...],
    preferred: ManagerKind | None,
) -> ManagerStatus | None:
    present = [m for m in managers if m.present]
    if preferred:
        for m in present:
            if m.kind == preferred:
                return m
    for m in present:
        if m.native:
            return m
    return present[0] if present else None


def resolve_install(
    pkg: Pkg,
    family: DistroFamily,
    primary: ManagerKind,
    *,
    extra: tuple[ManagerKind, ...] = (),
    enable_blackarch: bool = False,
    enable_flatpak: bool = False,
) -> InstallSpec:
    native_name = name_for(pkg, family)
    aur_ok = (
        primary in {ManagerKind.YAY, ManagerKind.PARU}
        or ManagerKind.YAY in extra
        or ManagerKind.PARU in extra
    )
    helper = (
        primary
        if primary in {ManagerKind.YAY, ManagerKind.PARU}
        else (
            ManagerKind.PARU
            if ManagerKind.PARU in extra
            else ManagerKind.YAY
            if ManagerKind.YAY in extra
            else None
        )
    )

    # Native distro package (skip if primary itself is flatpak/pipx)
    if native_name and primary not in {ManagerKind.FLATPAK, ManagerKind.PIPX, ManagerKind.SNAP}:
        argv = _native_install(primary, native_name, family)
        return InstallSpec(
            pkg.id,
            primary,
            argv,
            native_name,
            "native",
            run_as_user=primary in _NONROOT_MANAGERS,
        )

    if (
        enable_blackarch
        and pkg.blackarch
        and primary in {ManagerKind.PACMAN, ManagerKind.YAY, ManagerKind.PARU}
    ):
        argv = _native_install(primary, pkg.blackarch, family)
        return InstallSpec(
            pkg.id,
            primary,
            argv,
            pkg.blackarch,
            "blackarch",
            "Richiede repo BlackArch abilitato (scelta esplicita).",
            run_as_user=primary in _NONROOT_MANAGERS,
        )

    if aur_ok and pkg.aur and helper:
        argv = (helper.value, "-S", "--needed", pkg.aur)
        return InstallSpec(
            pkg.id,
            helper,
            argv,
            pkg.aur,
            "aur",
            "AUR: pacchetto community. Eseguito come utente non-root con --needed.",
            run_as_user=True,
        )

    if pkg.flatpak and (
        primary == ManagerKind.FLATPAK
        or (enable_flatpak and ManagerKind.FLATPAK in extra)
        or enable_flatpak
    ):
        return InstallSpec(
            pkg.id,
            ManagerKind.FLATPAK,
            ("flatpak", "install", "-y", "flathub", pkg.flatpak),
            pkg.flatpak,
            "flatpak",
        )

    if pkg.pipx and (primary == ManagerKind.PIPX or ManagerKind.PIPX in extra):
        return InstallSpec(
            pkg.id,
            ManagerKind.PIPX,
            ("pipx", "install", pkg.pipx),
            pkg.pipx,
            "pipx",
            run_as_user=True,
        )

    return InstallSpec(
        pkg.id,
        primary,
        (),
        pkg.id,
        "missing",
        "Nessun pacchetto equivalente in questo gestore. "
        "Cambia gestore, abilita BlackArch/Flathub, o togli lo strumento.",
    )


def _native_install(primary: ManagerKind, name: str, family: DistroFamily) -> tuple[str, ...]:
    del family
    # multi-name (fedora '@group' or 'gcc make') — split carefully
    bits = name.split()
    if primary == ManagerKind.NALA:
        return ("nala", "install", "-y", *bits)
    if primary == ManagerKind.APT:
        return ("apt-get", "install", "-y", *bits)
    if primary == ManagerKind.PACMAN:
        return ("pacman", "-S", "--needed", "--noconfirm", *bits)
    if primary in {ManagerKind.YAY, ManagerKind.PARU}:
        return (primary.value, "-S", "--needed", *bits)
    if primary == ManagerKind.DNF:
        return ("dnf", "install", "-y", *bits)
    if primary == ManagerKind.YUM:
        return ("yum", "install", "-y", *bits)
    if primary == ManagerKind.ZYPPER:
        return ("zypper", "--non-interactive", "install", *bits)
    if primary == ManagerKind.APK:
        return ("apk", "add", *bits)
    if primary == ManagerKind.XBPS:
        return ("xbps-install", "-Sy", *bits)
    if primary == ManagerKind.EMERGE:
        return ("emerge", "--ask=n", *bits)
    if primary == ManagerKind.NIX:
        return ("nix-env", "-iA", *bits)
    raise PackageManagerError(
        f"Gestore {primary.value} non mappato per l'installazione.",
        code="pkg.map",
    )


def refresh_argv(kind: ManagerKind) -> tuple[str, ...]:
    """Refresh package metadata safely.

    Note: on Arch (pacman/yay/paru) bare `-Sy` without `-u` causes unsupported partial upgrades,
    so Arch uses combined `-Syu` in upgrade_argv() instead of a standalone `-Sy`.
    """
    return {
        ManagerKind.APT: ("apt-get", "update"),
        ManagerKind.NALA: ("nala", "update"),
        ManagerKind.DNF: ("dnf", "makecache"),
        ManagerKind.YUM: ("yum", "makecache"),
        ManagerKind.ZYPPER: ("zypper", "refresh"),
        ManagerKind.APK: ("apk", "update"),
        ManagerKind.XBPS: ("xbps-install", "-S"),
        ManagerKind.FLATPAK: ("flatpak", "update", "-y", "--appstream"),
        ManagerKind.EMERGE: ("emerge", "--sync"),
        ManagerKind.NIX: ("nix-channel", "--update"),
    }.get(kind, ())


def upgrade_argv(kind: ManagerKind) -> tuple[str, ...]:
    """Safe upgrade argv. On Arch, sync + upgrade atomically (-Syu) to avoid partial upgrades."""
    return {
        ManagerKind.APT: ("apt-get", "upgrade", "-y"),
        ManagerKind.NALA: ("nala", "upgrade", "-y"),
        ManagerKind.PACMAN: ("pacman", "-Syu", "--noconfirm"),
        ManagerKind.YAY: ("yay", "-Syu", "--noconfirm"),
        ManagerKind.PARU: ("paru", "-Syu", "--noconfirm"),
        ManagerKind.DNF: ("dnf", "upgrade", "-y"),
        ManagerKind.YUM: ("yum", "update", "-y"),
        ManagerKind.ZYPPER: ("zypper", "--non-interactive", "update"),
        ManagerKind.APK: ("apk", "upgrade"),
        ManagerKind.XBPS: ("xbps-install", "-u"),
        ManagerKind.FLATPAK: ("flatpak", "update", "-y"),
    }.get(kind, ())


def is_nonroot_manager(kind: ManagerKind) -> bool:
    return kind in _NONROOT_MANAGERS


PROTECTED_NATIVE = frozenset(
    {
        ManagerKind.APT,
        ManagerKind.PACMAN,
        ManagerKind.DNF,
        ManagerKind.YUM,
        ManagerKind.ZYPPER,
        ManagerKind.APK,
        ManagerKind.XBPS,
        ManagerKind.EMERGE,
        ManagerKind.NIX,
    }
)


def retire_helper_argv(kind: ManagerKind) -> tuple[str, ...]:
    """Remove an AUR helper / frontend only. Packages it installed stay in pacman/dpkg db."""
    if kind in PROTECTED_NATIVE:
        raise PackageManagerError(
            f"Rifiuto di rimuovere il gestore nativo {kind.value}.",
            code="pkg.protected",
            hint="Puoi aggiungere nala/paru/flatpak accanto, non al posto di apt/pacman/dnf.",
        )
    # -R without -s/-ns: keep deps that other packages need.
    # Does not touch packages installed *through* the helper.
    if kind in {ManagerKind.YAY, ManagerKind.PARU}:
        return ("pacman", "-R", "--noconfirm", kind.value)
    if kind == ManagerKind.NALA:
        return ("apt-get", "remove", "-y", "nala")
    if kind == ManagerKind.SNAP:
        return ("snap", "remove", "snapd")  # high risk — planner flags and asks
    if kind == ManagerKind.FLATPAK:
        raise PackageManagerError(
            "Rimuovere flatpak cancellerebbe il runtime delle app Flatpak. Tessera rifiuta.",
            code="pkg.flatpak_keep",
            hint="Disinstalla singole app flatpak, non il gestore.",
        )
    raise PackageManagerError(
        f"Non so come dismettere {kind.value} in sicurezza.",
        code="pkg.retire",
    )
