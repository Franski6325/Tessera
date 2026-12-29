"""Compare two serialized HardwareSnapshot dictionaries to surface drift."""

from __future__ import annotations

from typing import Any

from tessera.models import DiffChange, SnapshotDiff


def _get(obj: dict[str, Any], *keys: str, default: Any = None) -> Any:
    cur: Any = obj
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur


def _present_managers(snap: dict[str, Any]) -> list[str]:
    mgrs = snap.get("managers") or []
    if not isinstance(mgrs, list):
        return []
    return sorted(
        str(m.get("kind"))
        for m in mgrs
        if isinstance(m, dict) and m.get("present") and m.get("kind")
    )


def _gpu_summary(snap: dict[str, Any]) -> list[str]:
    devs = _get(snap, "gpu", "devices", default=[]) or []
    return [f"{d.get('vendor', '?')}:{d.get('name', '?')}" for d in devs if isinstance(d, dict)]


def _disk_summary(snap: dict[str, Any]) -> list[str]:
    devs = _get(snap, "storage", "devices", default=[]) or []
    return sorted(
        f"{d.get('name', '?')}:{d.get('size_bytes', 0)}:enc={bool(d.get('encrypted'))}"
        for d in devs
        if isinstance(d, dict)
    )


def diff_snapshots(before: dict[str, Any], after: dict[str, Any]) -> SnapshotDiff:
    changes: list[DiffChange] = []

    simple_fields: tuple[tuple[str, tuple[str, ...], str], ...] = (
        ("hostname", ("hostname",), "info"),
        ("chassis", ("chassis",), "info"),
        ("distro.pretty", ("distro", "pretty"), "info"),
        ("distro.kernel", ("distro", "kernel"), "info"),
        ("distro.init", ("distro", "init"), "info"),
        ("cpu.model", ("cpu", "model"), "info"),
        ("cpu.cores_logical", ("cpu", "cores_logical"), "info"),
        ("cpu.cores_physical", ("cpu", "cores_physical"), "info"),
        ("memory.total_bytes", ("memory", "total_bytes"), "info"),
        ("storage.root_encrypted", ("storage", "root_encrypted"), "warning"),
        ("battery.present", ("battery", "present"), "info"),
    )

    for label, path, default_sev in simple_fields:
        val_a = _get(before, *path)
        val_b = _get(after, *path)
        if val_a != val_b:
            sev = "warning" if label == "storage.root_encrypted" and val_a and not val_b else default_sev
            changes.append(DiffChange(field=label, before=val_a, after=val_b, severity=sev))

    gpus_a, gpus_b = _gpu_summary(before), _gpu_summary(after)
    if gpus_a != gpus_b:
        changes.append(DiffChange(field="gpu.devices", before=gpus_a, after=gpus_b))

    disks_a, disks_b = _disk_summary(before), _disk_summary(after)
    if disks_a != disks_b:
        changes.append(DiffChange(field="storage.devices", before=disks_a, after=disks_b))

    mgrs_a, mgrs_b = _present_managers(before), _present_managers(after)
    if mgrs_a != mgrs_b:
        changes.append(DiffChange(field="managers.present", before=mgrs_a, after=mgrs_b))

    return SnapshotDiff(
        before_host=str(before.get("hostname") or "?"),
        after_host=str(after.get("hostname") or "?"),
        before_at=str(before.get("collected_at") or ""),
        after_at=str(after.get("collected_at") or ""),
        changes=tuple(changes),
    )


__all__ = ["diff_snapshots"]
