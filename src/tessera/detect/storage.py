"""Block devices, rotation, mounts, and accurate LUKS/dm-crypt root detection."""

from __future__ import annotations

import contextlib
import json
from pathlib import Path
from typing import Any

from tessera.detect._io import list_dir, note, read_int, read_text, try_run, which
from tessera.models import ProbeNote, StorageDevice, StorageInfo


def detect_storage() -> StorageInfo:
    notes: list[ProbeNote] = []
    devices: list[StorageDevice] = []
    lsblk = _lsblk_json()
    if lsblk:
        devices.extend(_from_lsblk(lsblk))
    else:
        notes.append(note("storage.lsblk", "lsblk assente o non JSON: fallback su /sys/block.", "info"))
        devices.extend(_from_sysfs())

    root_encrypted = any(d.encrypted and "/" in d.mountpoints for d in devices)
    if not root_encrypted:
        root_encrypted = _root_on_crypt()
    if not devices:
        notes.append(note("storage.none", "Nessun disco enumerato.", "warning"))
    return StorageInfo(devices=tuple(devices), root_encrypted=root_encrypted, notes=tuple(notes))


def _lsblk_json() -> dict[str, Any] | None:
    if not which("lsblk"):
        return None
    raw = try_run(["lsblk", "-J", "-O", "-b"])
    if not raw:
        raw = try_run(
            ["lsblk", "-J", "-b", "-o", "NAME,MODEL,SIZE,ROTA,TRAN,RM,MOUNTPOINT,FSTYPE,TYPE,SERIAL"]
        )
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _walk_lsblk(
    node: dict[str, Any],
    acc: list[StorageDevice],
    parent_crypt: bool = False,
) -> None:
    name = str(node.get("name") or "")
    typ = str(node.get("type") or "")
    fstype = node.get("fstype")
    mount = node.get("mountpoint") or node.get("mountpoints")
    mounts: tuple[str, ...] = ()
    if isinstance(mount, list):
        mounts = tuple(str(m) for m in mount if m)
    elif isinstance(mount, str) and mount:
        mounts = (mount,)
    encrypted = (
        parent_crypt
        or typ == "crypt"
        or str(fstype or "").lower() == "crypto_luks"
    )
    children = node.get("children") or []
    if typ in {"disk", "nvme", "rom", "crypt"} or (parent_crypt and "/" in mounts):
        size = int(node.get("size") or 0)
        rota = node.get("rota")
        rotational = bool(rota) if rota is not None else False
        acc.append(
            StorageDevice(
                name=name,
                model=str(node.get("model") or "").strip() or name,
                size_bytes=size,
                rotational=rotational,
                transport=str(node.get("tran") or typ or ""),
                removable=bool(node.get("rm") or False),
                mountpoints=mounts,
                fstype=str(fstype) if fstype else None,
                encrypted=encrypted or any(_child_crypt(c) for c in children),
                serial=str(node.get("serial") or "") or None,
            )
        )
    for child in children:
        if isinstance(child, dict):
            _walk_lsblk(child, acc, parent_crypt=encrypted)


def _child_crypt(node: dict[str, Any]) -> bool:
    if str(node.get("type") or "") == "crypt" or str(node.get("fstype") or "").lower() == "crypto_luks":
        return True
    return any(_child_crypt(c) for c in (node.get("children") or []) if isinstance(c, dict))


def _from_lsblk(payload: dict[str, Any]) -> list[StorageDevice]:
    acc: list[StorageDevice] = []
    for node in payload.get("blockdevices") or []:
        if isinstance(node, dict):
            _walk_lsblk(node, acc)
    # de-duplicate by name keeping the richer record
    uniq: dict[str, StorageDevice] = {}
    for dev in acc:
        prev = uniq.get(dev.name)
        if (
            prev is None
            or (dev.encrypted and not prev.encrypted)
            or (dev.mountpoints and not prev.mountpoints)
        ):
            uniq[dev.name] = dev
    return list(uniq.values())


def _from_sysfs() -> list[StorageDevice]:
    out: list[StorageDevice] = []
    for block in list_dir("/sys/block"):
        name = block.name
        if name.startswith(("loop", "ram", "zram", "dm-")):
            continue
        size_sectors = read_int(block / "size") or 0
        size = size_sectors * 512
        rota = (read_text(block / "queue" / "rotational", default="1") or "1") == "1"
        model = read_text(block / "device" / "model", default=name) or name
        rem = (read_text(block / "removable", default="0") or "0") == "1"
        out.append(
            StorageDevice(
                name=name,
                model=model.strip(),
                size_bytes=size,
                rotational=rota,
                transport="",
                removable=rem,
                mountpoints=_mounts_for(name),
                fstype=None,
                encrypted=False,
            )
        )
    return out


def _mounts_for(name: str) -> tuple[str, ...]:
    raw = read_text("/proc/mounts", default="") or ""
    found: list[str] = []
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        if parts[0].endswith(name) or f"/{name}" in parts[0]:
            found.append(parts[1])
    return tuple(found)


def _sysfs_block_is_crypt(
    dev_name: str,
    *,
    sys_block: Path = Path("/sys/class/block"),
    depth: int = 0,
) -> bool:
    """Recursively check dm/uuid of a block device and its slaves (handles LVM-on-LUKS)."""
    if depth > 6 or not dev_name:
        return False
    block_dir = sys_block / dev_name
    uuid = (read_text(block_dir / "dm" / "uuid", default="") or "").upper()
    if uuid.startswith("CRYPT"):
        return True
    for slave in list_dir(block_dir / "slaves"):
        if _sysfs_block_is_crypt(slave.name, sys_block=sys_block, depth=depth + 1):
            return True
    return False


def _root_on_crypt(
    *,
    mounts_text: str | None = None,
    sys_block: Path = Path("/sys/class/block"),
) -> bool:
    """Return True only when the actual '/' mount is backed by dm-crypt/LUKS."""
    mounts = mounts_text if mounts_text is not None else (read_text("/proc/mounts", default="") or "")
    for line in mounts.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1] != "/":
            continue
        src = parts[0]
        if not src.startswith("/dev/"):
            continue
        resolved = src
        with contextlib.suppress(OSError):
            resolved = str(Path(src).resolve())
        dev_name = Path(resolved).name
        if _sysfs_block_is_crypt(dev_name, sys_block=sys_block):
            return True
        if "crypt" in src.lower() or "luks" in src.lower():
            return True
    return False
