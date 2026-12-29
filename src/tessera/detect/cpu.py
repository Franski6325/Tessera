"""CPU from /proc/cpuinfo and /sys/devices/system/cpu (including hybrid P/E topology)."""

from __future__ import annotations

import os
import platform
import re
from pathlib import Path

from tessera.detect._io import list_dir, note, read_int, read_text
from tessera.models import CpuInfo, ProbeNote

_VIRT_FLAGS = ("vmx", "svm", "hypervisor")


def _sysfs_physical_cores(cpu_root: Path = Path("/sys/devices/system/cpu")) -> int | None:
    seen: set[tuple[str, str]] = set()
    for cpu in list_dir(cpu_root):
        if not (cpu.name.startswith("cpu") and cpu.name[3:].isdigit()):
            continue
        pkg = read_text(cpu / "topology" / "physical_package_id", default=None)
        core_list = read_text(cpu / "topology" / "core_cpus_list", default=None) or read_text(
            cpu / "topology" / "thread_siblings_list", default=None
        )
        if pkg is not None and core_list is not None:
            seen.add((pkg, core_list))
    return len(seen) if seen else None


def _max_cpufreq_mhz(cpu_root: Path = Path("/sys/devices/system/cpu")) -> float | None:
    best_khz = 0
    for cpu in list_dir(cpu_root):
        if not (cpu.name.startswith("cpu") and cpu.name[3:].isdigit()):
            continue
        khz = read_int(cpu / "cpufreq" / "cpuinfo_max_freq") or read_int(
            cpu / "cpufreq" / "scaling_max_freq"
        )
        if khz and khz > best_khz:
            best_khz = khz
    return best_khz / 1000.0 if best_khz > 0 else None


def detect_cpu() -> CpuInfo:
    notes: list[ProbeNote] = []
    cpuinfo = read_text("/proc/cpuinfo", default="") or ""
    if not cpuinfo:
        notes.append(note("cpu.proc", "/proc/cpuinfo illeggibile.", "error"))
    blocks = [b for b in cpuinfo.split("\n\n") if b.strip()]
    fields: dict[str, str] = {}
    if blocks:
        for line in blocks[0].splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            fields[k.strip().lower()] = v.strip()

    model = (
        fields.get("model name")
        or fields.get("cpu")
        or fields.get("hardware")
        or platform.processor()
        or "sconosciuto"
    )
    vendor = fields.get("vendor_id") or fields.get("cpu implementer") or "unknown"
    flags_raw = fields.get("flags") or fields.get("features") or ""
    flags = tuple(sorted(set(flags_raw.split())))
    virt = tuple(f for f in _VIRT_FLAGS if f in flags)

    logical = 0
    core_ids: set[tuple[str, str]] = set()
    for block in blocks:
        local: dict[str, str] = {}
        for line in block.splitlines():
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            local[k.strip().lower()] = v.strip()
        if "processor" in local:
            logical += 1
        phys = local.get("physical id", "0")
        core = local.get("core id", local.get("processor", "0"))
        core_ids.add((phys, core))

    if logical == 0:
        online = read_text("/sys/devices/system/cpu/online", default="0") or "0"
        logical = _parse_cpu_range(online)
        if logical == 0:
            logical = len(
                [
                    p
                    for p in list_dir("/sys/devices/system/cpu")
                    if p.name.startswith("cpu") and p.name[3:].isdigit()
                ]
            )
        if logical == 0:
            logical = os_cpu_count()
            notes.append(note("cpu.fallback", "Conteggio core da os.cpu_count().", "info"))

    sysfs_phys = _sysfs_physical_cores()
    physical = sysfs_phys if sysfs_phys else (len(core_ids) if core_ids else max(1, logical))
    physical = min(physical, logical) if logical > 0 else max(1, physical)
    tpc = max(1, round(logical / physical)) if physical else 1

    max_mhz: float | None = _max_cpufreq_mhz()
    if max_mhz is None:
        mhz_text = fields.get("cpu mhz")
        if mhz_text:
            try:
                max_mhz = float(mhz_text)
            except ValueError:
                max_mhz = None

    arch = platform.machine() or "unknown"
    return CpuInfo(
        model=re.sub(r"\s+", " ", model).strip(),
        vendor=vendor,
        cores_logical=logical,
        cores_physical=physical,
        threads_per_core=tpc,
        max_mhz=max_mhz,
        flags=flags,
        arch=arch,
        virtualization_flags=virt,
        notes=tuple(notes),
    )


def _parse_cpu_range(spec: str) -> int:
    total = 0
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                total += int(b) - int(a) + 1
            except ValueError:
                continue
        else:
            try:
                int(part)
                total += 1
            except ValueError:
                continue
    return total


def os_cpu_count() -> int:
    return os.cpu_count() or 1
