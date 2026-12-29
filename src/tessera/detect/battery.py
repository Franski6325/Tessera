"""Battery and AC from /sys/class/power_supply, filtering out peripheral HID batteries."""

from __future__ import annotations

from pathlib import Path

from tessera.detect._io import list_dir, note, read_int, read_text
from tessera.models import BatteryInfo, ProbeNote

_PERIPHERAL_PREFIXES = ("hidpp_", "hid-", "wacom_", "sony_controller_", "bluez_")


def _is_system_battery(path: Path) -> bool:
    scope = (read_text(path / "scope", default="") or "").strip().lower()
    if scope == "device":
        return False
    lowered_name = path.name.lower()
    if lowered_name.startswith(_PERIPHERAL_PREFIXES):
        return False
    typ = (read_text(path / "type", default="") or "").strip().lower()
    if typ == "battery":
        return True
    return path.name.upper().startswith("BAT")


def detect_battery(base: Path | str = "/sys/class/power_supply") -> BatteryInfo:
    notes: list[ProbeNote] = []
    batteries = [path for path in list_dir(base) if _is_system_battery(path)]
    if not batteries:
        return BatteryInfo(
            present=False,
            name=None,
            status=None,
            capacity_percent=None,
            energy_full_uwh=None,
            energy_now_uwh=None,
            notes=tuple(notes),
        )

    names = [b.name for b in batteries]
    statuses = [
        s for b in batteries if (s := read_text(b / "status", default=None)) is not None
    ]
    full_vals = [
        v
        for b in batteries
        if (v := read_int(b / "energy_full") or read_int(b / "charge_full")) is not None
    ]
    now_vals = [
        v
        for b in batteries
        if (v := read_int(b / "energy_now") or read_int(b / "charge_now")) is not None
    ]

    full = sum(full_vals) if full_vals else None
    now = sum(now_vals) if now_vals else None

    if full and now is not None and full > 0 and len(batteries) > 1:
        cap: int | None = min(100, max(0, round((now / full) * 100)))
    else:
        caps = [c for b in batteries if (c := read_int(b / "capacity")) is not None]
        cap = round(sum(caps) / len(caps)) if caps else None

    status: str | None = None
    if any(s.lower() == "discharging" for s in statuses):
        status = "Discharging"
    elif any(s.lower() == "charging" for s in statuses):
        status = "Charging"
    elif statuses:
        status = statuses[0]

    if cap is not None and cap < 20:
        notes.append(note("bat.low", f"Batteria al {cap}%. Profilo battery consigliato.", "warning"))

    return BatteryInfo(
        present=True,
        name="+".join(names),
        status=status,
        capacity_percent=cap,
        energy_full_uwh=full,
        energy_now_uwh=now,
        notes=tuple(notes),
    )
