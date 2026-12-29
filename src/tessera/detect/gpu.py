"""GPUs from DRM sysfs, PCI class 03xx, and local pci.ids database. No vendor SDK required."""

from __future__ import annotations

import re
from pathlib import Path

from tessera.detect._io import first_existing, list_dir, note, read_int, read_text
from tessera.models import GpuDevice, GpuInfo, ProbeNote

_VENDOR = {
    "0x10de": "NVIDIA",
    "0x1002": "AMD",
    "0x1022": "AMD",
    "0x8086": "Intel",
    "0x1a03": "ASPEED",
    "0x1414": "Microsoft",
    "0x15ad": "VMware",
    "0x1234": "QEMU",
    "0x1af4": "Virtio",
}

_IGPU_HINTS = (
    "uhd",
    "iris",
    "hd graphics",
    "radeon graphics",
    "renoir",
    "cezanne",
    "barcelo",
    "rembrandt",
    "phoenix",
    "hawk point",
    "strix",
    "raphael",
    "picasso",
    "raven",
    "lucienne",
    "mendocino",
    "vangogh",
    "integrated",
    "qxl",
    "virtio",
    "vmware",
    "aspeed",
    "llvmpipe",
)

_PCI_IDS_PATHS = (
    Path("/usr/share/hwdata/pci.ids"),
    Path("/usr/share/misc/pci.ids"),
    Path("/usr/share/pci.ids"),
)


def _lookup_pci_name(vendor_hex: str, device_hex: str, pci_ids: Path | None = None) -> str | None:
    """Resolve a human-readable PCI device name from the system pci.ids database."""
    target = pci_ids or first_existing(_PCI_IDS_PATHS)
    if target is None or not target.is_file():
        return None
    v_want = vendor_hex.lower().removeprefix("0x").zfill(4)
    d_want = device_hex.lower().removeprefix("0x").zfill(4)
    if not (v_want and d_want):
        return None

    in_vendor = False
    try:
        with target.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line or line.startswith("#"):
                    continue
                if not line.startswith("\t"):
                    if in_vendor:
                        break
                    if line[:4].lower() == v_want and line[4:6] == "  ":
                        in_vendor = True
                elif in_vendor and not line.startswith("\t\t"):
                    stripped = line[1:]
                    if stripped[:4].lower() == d_want and stripped[4:6] == "  ":
                        return stripped[6:].strip()
    except OSError:
        return None
    return None


def _parse_uevent(path: Path) -> dict[str, str]:
    raw = read_text(path, default="") or ""
    data: dict[str, str] = {}
    for line in raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            data[k] = v
    return data


def detect_gpu() -> GpuInfo:
    notes: list[ProbeNote] = []
    devices: list[GpuDevice] = []
    seen: set[str] = set()
    pci_devs = list_dir("/sys/bus/pci/devices")
    pci_ids_file = first_existing(_PCI_IDS_PATHS)
    index = 0
    for dev in pci_devs:
        class_code = (read_text(dev / "class", default="") or "").lower()
        # Display controllers: 0x030000 VGA, 0x030200 3D, 0x038000 other
        if not class_code.startswith("0x03"):
            continue
        uevent = _parse_uevent(dev / "uevent")
        vendor_id = read_text(dev / "vendor", default="") or uevent.get("PCI_ID", ":").split(":")[0]
        device_id = read_text(dev / "device", default="") or ""
        pci_id = uevent.get("PCI_SLOT_NAME") or dev.name
        if pci_id in seen:
            continue
        seen.add(pci_id)
        driver = None
        driver_link = dev / "driver"
        try:
            if driver_link.exists():
                driver = driver_link.resolve().name
        except OSError:
            driver = uevent.get("DRIVER")
        vendor_name = _VENDOR.get((vendor_id or "").lower(), vendor_id or "unknown")
        name = _friendly_name(dev, vendor_id, vendor_name, device_id, driver, pci_ids_file)
        boot_vga = read_int(dev / "boot_vga")
        vram = _vram_bytes(dev)
        discrete = _is_discrete(name, vendor_name, class_code, boot_vga=boot_vga, vram_bytes=vram)
        devices.append(
            GpuDevice(
                index=index,
                vendor=vendor_name,
                name=name,
                driver=driver,
                pci_id=pci_id,
                discrete=discrete,
                vram_bytes=vram,
            )
        )
        index += 1

    if not devices:
        # drm cards without PCI (SoC / Raspberry Pi / ARM)
        for card in list_dir("/sys/class/drm"):
            if not re.fullmatch(r"card\d+", card.name):
                continue
            label = read_text(card / "device" / "uevent", default="") or card.name
            devices.append(
                GpuDevice(
                    index=len(devices),
                    vendor="SoC",
                    name=label.split("\n")[0][:80],
                    driver=None,
                    pci_id=None,
                    discrete=False,
                )
            )
        if not devices:
            notes.append(
                note(
                    "gpu.none",
                    "Nessuna GPU visibile in sysfs (headless, permessi o driver assente).",
                    "info",
                )
            )

    return GpuInfo(devices=tuple(devices), notes=tuple(notes))


def _friendly_name(
    dev: Path,
    vendor_id: str,
    vendor: str,
    device_id: str,
    driver: str | None,
    pci_ids_file: Path | None = None,
) -> str:
    label = read_text(dev / "label", default=None)
    if label:
        return f"{label} ({driver})" if driver else label

    pci_name = _lookup_pci_name(vendor_id, device_id, pci_ids_file)
    if pci_name:
        return f"{pci_name} ({driver})" if driver else pci_name

    bits = [vendor]
    if device_id:
        bits.append(device_id)
    if driver:
        bits.append(f"({driver})")
    return " ".join(bits)


def _is_discrete(
    name: str,
    vendor: str,
    class_code: str,
    *,
    boot_vga: int | None = None,
    vram_bytes: int | None = None,
) -> bool:
    lowered = name.lower()
    if any(h in lowered for h in _IGPU_HINTS):
        return False
    if vendor in {"QEMU", "VMware", "Virtio", "Microsoft", "ASPEED"}:
        return False
    # 3D controller class is almost always a discrete NVIDIA/AMD GPU
    if class_code.startswith("0x0302"):
        return True
    if vendor == "NVIDIA":
        return True
    if vendor == "AMD":
        # AMD APUs typically expose <= 1 GiB carved-out VRAM or have APU keywords;
        # discrete Radeon cards expose >= 2 GiB VRAM or are non-boot secondary GPUs.
        if vram_bytes is not None:
            return vram_bytes >= 2 * 1024**3
        if boot_vga == 0:
            return True
        return any(
            tag in lowered
            for tag in ("navi", "rx ", "radeon pro", "vega 56", "vega 64", "instinct")
        )
    if vendor == "Intel":
        return "arc" in lowered
    return False


def _vram_bytes(dev: Path) -> int | None:
    direct = read_int(dev / "mem_info_vram_total")
    if direct:
        return direct
    for card in list_dir(dev / "drm"):
        if re.fullmatch(r"card\d+", card.name):
            value = read_int(card / "device" / "mem_info_vram_total")
            if value:
                return value
    # NVIDIA sysfs often exposes none without nvidia-smi; we do not call proprietary tools.
    return None
