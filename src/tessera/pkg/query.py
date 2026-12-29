"""Which packages are already present — best-effort, never fatal."""

from __future__ import annotations

from collections.abc import Iterable

from tessera.detect._io import try_run, which
from tessera.models import ManagerKind


def _parse_pipx_short(raw: str) -> set[str]:
    """Parse `pipx list --short` lines (`pkg_name 1.2.3`) returning package names only."""
    names: set[str] = set()
    for line in raw.splitlines():
        parts = line.split()
        if parts:
            names.add(parts[0].strip())
    return names


def installed_names(kind: ManagerKind) -> set[str]:
    if kind in {ManagerKind.APT, ManagerKind.NALA} and which("dpkg-query"):
        raw = try_run(["dpkg-query", "-W", "-f", "${Package}\n"], timeout=20.0) or ""
        return {line.strip() for line in raw.splitlines() if line.strip()}
    if kind in {ManagerKind.PACMAN, ManagerKind.YAY, ManagerKind.PARU} and which("pacman"):
        raw = try_run(["pacman", "-Qq"], timeout=20.0) or ""
        return {line.strip() for line in raw.splitlines() if line.strip()}
    if kind in {ManagerKind.DNF, ManagerKind.YUM, ManagerKind.ZYPPER} and which("rpm"):
        raw = try_run(["rpm", "-qa", "--qf", "%{NAME}\n"], timeout=20.0) or ""
        return {line.strip() for line in raw.splitlines() if line.strip()}
    if kind == ManagerKind.APK and which("apk"):
        raw = try_run(["apk", "info"], timeout=20.0) or ""
        return {line.strip() for line in raw.splitlines() if line.strip()}
    if kind == ManagerKind.XBPS and which("xbps-query"):
        raw = try_run(["xbps-query", "-l"], timeout=20.0) or ""
        names: set[str] = set()
        for line in raw.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                names.add(parts[1].rsplit("-", 1)[0])
        return names
    if kind == ManagerKind.FLATPAK and which("flatpak"):
        raw = try_run(["flatpak", "list", "--app", "--columns=application"], timeout=20.0) or ""
        return {
            line.strip()
            for line in raw.splitlines()
            if line.strip() and line.strip() != "Application"
        }
    if kind == ManagerKind.PIPX and which("pipx"):
        raw = try_run(["pipx", "list", "--short"], timeout=20.0) or ""
        return _parse_pipx_short(raw)
    return set()


def installed_by_manager(kinds: Iterable[ManagerKind]) -> dict[ManagerKind, set[str]]:
    """Collect installed package sets keyed by manager, deduplicating queries."""
    out: dict[ManagerKind, set[str]] = {}
    for kind in dict.fromkeys(kinds):
        try:
            out[kind] = installed_names(kind)
        except Exception:  # noqa: BLE001
            out[kind] = set()
    return out


def is_spec_installed(
    display_name: str,
    pkg_id: str,
    installed: set[str],
) -> bool:
    """Handle single names, multi-token specs (e.g. 'gcc make gcc-c++'), and @groups."""
    if not installed:
        return False
    tokens = display_name.split()
    if len(tokens) > 1:
        return all(tok in installed for tok in tokens)
    if display_name.startswith("@"):
        return False
    return display_name in installed or pkg_id in installed
