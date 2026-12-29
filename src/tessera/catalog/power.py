"""Power-profile actions: governors, TLP, tuned, thermald, NVIDIA/AMD hints — never blobs forced."""

from __future__ import annotations

from dataclasses import dataclass

from tessera.models import DistroFamily, HardwareSnapshot, PowerProfile


@dataclass(frozen=True)
class PowerAction:
    id: str
    title: str
    sysctl: dict[str, str] | None = None
    packages: tuple[str, ...] = ()
    service: str | None = None
    tuned_profile: str | None = None
    notes: str = ""


def actions_for(profile: PowerProfile, snapshot: HardwareSnapshot) -> tuple[PowerAction, ...]:
    family = snapshot.distro.family
    laptop = snapshot.battery.present
    is_intel = "intel" in snapshot.cpu.vendor.lower() or "intel" in snapshot.cpu.model.lower()
    out: list[PowerAction] = []

    if profile == PowerProfile.PERFORMANCE:
        out.append(
            PowerAction(
                "cpu_perf",
                "Governor performance (cpu0..n)",
                notes="Scrive /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor se esiste.",
            )
        )
        if laptop:
            out.append(
                PowerAction(
                    "tlp_ac",
                    "TLP: gestione AC/batteria (abilita servizio tlp)",
                    packages=_tlp(family),
                    service="tlp",
                )
            )
        if family in {DistroFamily.FEDORA, DistroFamily.RHEL}:
            out.append(
                PowerAction(
                    "tuned_tput",
                    "tuned-adm profile throughput-performance",
                    packages=("tuned",),
                    service="tuned",
                    tuned_profile="throughput-performance",
                )
            )
    elif profile == PowerProfile.BATTERY:
        out.append(PowerAction("cpu_powersave", "Governor powersave / conservative"))
        if laptop:
            out.append(
                PowerAction(
                    "tlp_bat",
                    "Installa TLP e abilita il servizio",
                    packages=_tlp(family),
                    service="tlp",
                )
            )
        has_sata = any(d.transport.lower() == "sata" for d in snapshot.storage.devices)
        if has_sata:
            out.append(
                PowerAction(
                    "sata_alpm",
                    "ALPM med_power_with_dipm sui SATA se supportato",
                    notes="Applicato ai link SATA; saltato su NVMe-only.",
                )
            )
        if snapshot.gpu.has_discrete and laptop:
            out.append(
                PowerAction(
                    "dgpu_hint",
                    "Suggerimento hybrid graphics (supergfxctl / envycontrol / PRIME offload)",
                    notes=(
                        "Tessera non scarica blob NVIDIA proprietari senza una scelta esplicita "
                        "nel piano pacchetti."
                    ),
                )
            )
    elif profile == PowerProfile.QUIET:
        out.append(PowerAction("cpu_schedutil", "Governor schedutil / powersave"))
        if is_intel:
            out.append(
                PowerAction(
                    "thermald",
                    "thermald per gestione termica Intel",
                    packages=_thermald(family),
                    service="thermald",
                )
            )
    elif profile == PowerProfile.SERVER:
        out.append(PowerAction("cpu_ondemand", "Governor ondemand / schedutil"))
        if family in {DistroFamily.FEDORA, DistroFamily.RHEL}:
            out.append(
                PowerAction(
                    "tuned_server",
                    "tuned-adm profile balanced",
                    packages=("tuned",),
                    service="tuned",
                    tuned_profile="balanced",
                )
            )
    else:  # balanced
        out.append(PowerAction("cpu_schedutil", "Governor schedutil (default kernel moderno)"))
        if laptop:
            out.append(
                PowerAction(
                    "tlp_balanced",
                    "TLP con default bilanciato",
                    packages=_tlp(family),
                    service="tlp",
                )
            )

    return tuple(out)


def _tlp(family: DistroFamily) -> tuple[str, ...]:
    if family in {DistroFamily.DEBIAN, DistroFamily.UBUNTU, DistroFamily.KALI}:
        return ("tlp", "tlp-rdw")
    if family in {DistroFamily.ARCH, DistroFamily.FEDORA, DistroFamily.RHEL, DistroFamily.SUSE}:
        return ("tlp",)
    return ()


def _thermald(family: DistroFamily) -> tuple[str, ...]:
    if family in {
        DistroFamily.DEBIAN,
        DistroFamily.UBUNTU,
        DistroFamily.KALI,
        DistroFamily.FEDORA,
        DistroFamily.ARCH,
    }:
        return ("thermald",)
    return ()
