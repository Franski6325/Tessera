"""Discover native package managers, AUR helpers, locks, and active extra repos."""

from __future__ import annotations

import os
from pathlib import Path

from tessera.detect._io import note, read_text, try_run, which
from tessera.models import DistroFamily, ManagerKind, ManagerStatus, ProbeNote

_NATIVE: dict[DistroFamily, tuple[ManagerKind, ...]] = {
    DistroFamily.DEBIAN: (ManagerKind.APT,),
    DistroFamily.UBUNTU: (ManagerKind.APT,),
    DistroFamily.KALI: (ManagerKind.APT,),
    DistroFamily.ARCH: (ManagerKind.PACMAN,),
    DistroFamily.FEDORA: (ManagerKind.DNF,),
    DistroFamily.RHEL: (ManagerKind.DNF, ManagerKind.YUM),
    DistroFamily.SUSE: (ManagerKind.ZYPPER,),
    DistroFamily.ALPINE: (ManagerKind.APK,),
    DistroFamily.VOID: (ManagerKind.XBPS,),
    DistroFamily.GENTOO: (ManagerKind.EMERGE,),
    DistroFamily.NIXOS: (ManagerKind.NIX,),
    DistroFamily.UNKNOWN: (),
}

_LOCKS = {
    ManagerKind.APT: Path("/var/lib/dpkg/lock-frontend"),
    ManagerKind.PACMAN: Path("/var/lib/pacman/db.lck"),
    ManagerKind.DNF: Path("/var/run/dnf.pid"),
    ManagerKind.ZYPPER: Path("/var/run/zypp.pid"),
}


def _version(binary: str, args: list[str] | None = None) -> str | None:
    if not which(binary):
        return None
    raw = try_run([binary, *(args or ["--version"])], timeout=5.0)
    if not raw:
        return None
    return raw.splitlines()[0][:80]


def _inode_held(path: Path) -> bool:
    """True only if /proc/locks shows an advisory lock on this inode.

    Debian/Ubuntu always *create* /var/lib/dpkg/lock-frontend; existence != busy.
    pacman instead creates db.lck only while running — we still consult /proc/locks
    so a leftover empty file does not block Tessera.
    """
    try:
        st = path.stat()
    except OSError:
        return False
    locks = read_text("/proc/locks", default="") or ""
    suffix = f":{st.st_ino}"
    for line in locks.splitlines():
        # "1: POSIX  ADVISORY  WRITE  123  00:00:45678 0 EOF"
        if f"{suffix} " in f"{line} " or line.endswith(suffix):
            return True
        for part in line.split():
            if part.endswith(suffix):
                return True
    return False


def _pidfile_alive(path: Path) -> bool:
    raw = read_text(path, default="") or ""
    try:
        pid = int(raw.strip().split()[0])
    except (ValueError, IndexError):
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _locked(kind: ManagerKind) -> tuple[bool, str | None]:
    path = _LOCKS.get(kind)
    if path is None:
        return False, None
    if kind in {ManagerKind.DNF, ManagerKind.ZYPPER}:
        if path.exists() and _pidfile_alive(path):
            return True, f"processo attivo ({path})"
        return False, None
    if not path.exists():
        return False, None
    if _inode_held(path):
        return True, f"lock held: {path}"
    return False, None


def _pacman_section_enabled(conf: str, name: str) -> bool:
    """Return True only if an uncommented `[name]` section header exists in pacman.conf."""
    target = f"[{name}]"
    for line in conf.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == target:
            return True
    return False


def _section_commented(conf: str, name: str) -> bool:
    """Backward-compatible helper: True when section is absent or commented out."""
    return not _pacman_section_enabled(conf, name)


def _extra_repos(kind: ManagerKind) -> tuple[str, ...]:
    found: list[str] = []
    if kind in {ManagerKind.PACMAN, ManagerKind.YAY, ManagerKind.PARU}:
        pacman_conf = read_text("/etc/pacman.conf", default="") or ""
        for section in ("blackarch", "multilib", "extra", "chaotic-aur"):
            if _pacman_section_enabled(pacman_conf, section):
                found.append(section)
    if kind in {ManagerKind.APT, ManagerKind.NALA}:
        sources = [read_text("/etc/apt/sources.list", default="") or ""]
        src_dir = Path("/etc/apt/sources.list.d")
        if src_dir.is_dir():
            for item in sorted(src_dir.iterdir()):
                if item.suffix in {".list", ".sources"}:
                    sources.append(read_text(item, default="") or "")
        active_lines = [
            line.lower()
            for blob_part in sources
            for line in blob_part.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        blob = "\n".join(active_lines)
        for token, label in (
            ("kali", "kali"),
            ("debian", "debian"),
            ("ubuntu", "ubuntu"),
            ("flathub", "flathub-apt"),
        ):
            if token in blob:
                found.append(label)
    return tuple(dict.fromkeys(found))


def detect_managers(family: DistroFamily) -> tuple[ManagerStatus, ...]:
    results: list[ManagerStatus] = []
    native_kinds = _NATIVE.get(family, ())

    specs: list[tuple[ManagerKind, str, bool, list[str] | None]] = [
        (ManagerKind.APT, "apt-get", False, ["--version"]),
        (ManagerKind.NALA, "nala", True, ["--version"]),
        (ManagerKind.PACMAN, "pacman", False, ["--version"]),
        (ManagerKind.YAY, "yay", True, ["--version"]),
        (ManagerKind.PARU, "paru", True, ["--version"]),
        (ManagerKind.DNF, "dnf", False, ["--version"]),
        (ManagerKind.YUM, "yum", False, ["--version"]),
        (ManagerKind.ZYPPER, "zypper", False, ["--version"]),
        (ManagerKind.APK, "apk", False, ["--version"]),
        (ManagerKind.XBPS, "xbps-install", False, ["--version"]),
        (ManagerKind.EMERGE, "emerge", False, ["--version"]),
        (ManagerKind.NIX, "nix-env", False, ["--version"]),
        (ManagerKind.FLATPAK, "flatpak", True, ["--version"]),
        (ManagerKind.SNAP, "snap", True, ["--version"]),
        (ManagerKind.PIPX, "pipx", True, ["--version"]),
    ]

    for kind, binary, helper, args in specs:
        version = _version(binary, args)
        present = version is not None or bool(which(binary))
        native = kind in native_kinds and present
        locked, lock_reason = _locked(kind) if present and not helper else (False, None)
        extra = _extra_repos(kind) if present else ()
        item_notes: list[ProbeNote] = []
        if kind in {ManagerKind.YAY, ManagerKind.PARU} and present:
            item_notes.append(
                note(
                    f"mgr.{kind.value}",
                    f"{kind.value} è un helper AUR: usa pacman per i repo ufficiali e l'AUR per il resto. "
                    "Non sostituisce pacman e non contiene 'tutti' i pacchetti cyber/developer: "
                    "dipende da extra/multilib, BlackArch e da ciò che esiste in AUR.",
                    "info",
                )
            )
        if kind == ManagerKind.SNAP and present:
            item_notes.append(
                note("mgr.snap", "snap è opzionale e confinante; Tessera non lo impone.", "info")
            )
        results.append(
            ManagerStatus(
                kind=kind,
                present=present,
                version=version,
                native=native,
                helper=helper,
                locked=locked,
                lock_reason=lock_reason,
                extra_repos=extra,
                notes=tuple(item_notes),
            )
        )

    return tuple(results)


def native_kind(family: DistroFamily) -> ManagerKind | None:
    kinds = _NATIVE.get(family) or ()
    return kinds[0] if kinds else None
