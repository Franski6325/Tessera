"""Deterministic scoring. Same hardware snapshot always yields the same recommendation."""

from __future__ import annotations

from tessera.models import (
    ChassisKind,
    HardwareSnapshot,
    PowerProfile,
    Recommendation,
    RoleId,
    ScoreBreakdown,
    SecurityLevel,
)


def recommend(snapshot: HardwareSnapshot, *, lang: str = "it") -> Recommendation:
    en = lang == "en"
    scores = {p: 0 for p in PowerProfile}
    reasons: dict[PowerProfile, list[str]] = {p: [] for p in PowerProfile}

    def add(profile: PowerProfile, pts: int, why_it: str, why_en: str) -> None:
        scores[profile] += pts
        reasons[profile].append(f"{why_en if en else why_it} ({pts:+d})")

    # Baseline: balanced is the safe default on unknown hosts.
    add(PowerProfile.BALANCED, 40, "Punto di partenza conservativo", "Conservative baseline")

    laptop = snapshot.chassis in {ChassisKind.LAPTOP, ChassisKind.CONVERTIBLE}
    if laptop:
        add(PowerProfile.BATTERY, 28, "Telaio portatile", "Laptop chassis")
        add(PowerProfile.BALANCED, 8, "Portatile: il bilanciato resta valido", "Laptop: balanced fits")
        add(PowerProfile.QUIET, 10, "Portatile: rumore e termica contano", "Laptop: acoustics matter")
    elif snapshot.chassis == ChassisKind.DESKTOP:
        add(PowerProfile.PERFORMANCE, 18, "Desktop senza vincolo batteria", "Desktop on AC power")
        add(PowerProfile.BATTERY, -25, "Nessuna batteria da conservare", "No battery to save")
    elif snapshot.chassis == ChassisKind.SERVER:
        add(PowerProfile.SERVER, 35, "Telaio server", "Server chassis")
        add(PowerProfile.PERFORMANCE, 10, "Server: throughput", "Server throughput")
        add(PowerProfile.BATTERY, -40, "Irrilevante su server", "Irrelevant on server")
    elif snapshot.chassis in {ChassisKind.VM, ChassisKind.CONTAINER}:
        add(
            PowerProfile.BALANCED,
            12,
            "Ospite virtuale: evita governor aggressivi sull'host",
            "Virtual guest: avoid aggressive host governors",
        )
        add(PowerProfile.PERFORMANCE, -8, "CPU condivisa con l'hypervisor", "Shared hypervisor CPU")
        add(PowerProfile.SERVER, 6, "Spesso headless", "Often headless")

    if snapshot.battery.present:
        cap = snapshot.battery.capacity_percent
        add(PowerProfile.BATTERY, 12, "Batteria presente", "Battery present")
        if cap is not None and cap < 25:
            add(PowerProfile.BATTERY, 20, f"Carica al {cap}%", f"Low charge ({cap}%)")
            add(PowerProfile.PERFORMANCE, -20, "Carica bassa", "Low charge")
        if snapshot.battery.status and snapshot.battery.status.lower() == "discharging":
            add(PowerProfile.BATTERY, 10, "In scarica", "Discharging")
    else:
        add(PowerProfile.BATTERY, -30, "Nessuna batteria", "No battery")

    ram = snapshot.memory.total_gib
    cores = snapshot.cpu.cores_logical
    if ram >= 32 and cores >= 12 and snapshot.gpu.has_discrete:
        add(
            PowerProfile.PERFORMANCE,
            24,
            f"Macchina potente ({cores} thread, {ram:.0f} GiB, GPU discreta)",
            f"High-spec host ({cores} threads, {ram:.0f} GiB, discrete GPU)",
        )
    elif ram >= 16 and cores >= 8:
        add(PowerProfile.PERFORMANCE, 10, "Risorse medio-alte", "Mid-high resources")
        add(PowerProfile.BALANCED, 6, "Ancora adatta al bilanciato", "Still suits balanced")
    elif ram < 8:
        add(PowerProfile.BALANCED, 8, "RAM contenuta", "Modest RAM")
        add(PowerProfile.PERFORMANCE, -12, "Poca RAM per performance", "Low RAM for performance")
        add(PowerProfile.BATTERY, 6, "Meno turbo = meno pressione", "Less turbo reduces pressure")

    if snapshot.gpu.has_discrete and not laptop:
        add(PowerProfile.PERFORMANCE, 8, "GPU discreta su macchina fissa", "Discrete desktop GPU")
    if snapshot.gpu.has_discrete and laptop:
        add(PowerProfile.BALANCED, 6, "iGPU+dGPU: il bilanciato evita dreno", "Hybrid GPU: balanced")
        add(PowerProfile.BATTERY, 8, "Su portatile la dGPU va a comando", "Laptop dGPU on demand")

    hot = any(z.celsius is not None and z.celsius >= 85 for z in snapshot.thermals)
    warm = any(z.celsius is not None and z.celsius >= 75 for z in snapshot.thermals)
    if hot:
        add(PowerProfile.QUIET, 28, "Termiche alte (>=85°C)", "High thermals (>=85°C)")
        add(PowerProfile.PERFORMANCE, -22, "Turbo sconsigliato a caldo", "Avoid turbo while hot")
        add(PowerProfile.BATTERY, 8, "Ridurre il TDP", "Lower TDP")
    elif warm:
        add(PowerProfile.QUIET, 12, "Termiche elevate", "Elevated thermals")
        add(PowerProfile.BALANCED, 6, "Meglio non spingere", "Avoid pushing clocks")

    rotational = any(d.rotational and not d.removable for d in snapshot.storage.devices)
    if rotational:
        add(PowerProfile.QUIET, 6, "HDD meccanico: meno seek da carico", "Spinning HDD detected")
        add(PowerProfile.SERVER, 4, "I/O da calibrare", "I/O tuning helpful")

    if snapshot.virt.live_usb:
        add(PowerProfile.BALANCED, 15, "Live USB: niente tuning aggressivo", "Live USB: conservative")
        add(PowerProfile.PERFORMANCE, -10, "Live: persistenza limitata", "Live: volatile session")

    if snapshot.cpu.arch.startswith(("aarch64", "arm")):
        add(PowerProfile.BATTERY, 8, "SoC ARM: risparmio sano", "ARM SoC: efficiency default")
        add(PowerProfile.QUIET, 6, "Fanless / passivo frequente", "Often fanless/passive")

    # Security recommendation (deterministic, independent of roles).
    security = SecurityLevel.STANDARD
    sec_why = [
        "Standard: inbound firewall closed, updates, sound passwords."
        if en
        else "Standard: firewall in ingresso chiuso, aggiornamenti, password sane."
    ]
    if snapshot.storage.root_encrypted:
        sec_why.append(
            "Root already encrypted: safe to enable hardened/fortress without touching disks."
            if en
            else "Root già su disco cifrato: si può salire a rafforzato/fortezza senza LUKS distruttivo."
        )
        security = SecurityLevel.HARDENED
    elif snapshot.chassis in {ChassisKind.LAPTOP, ChassisKind.CONVERTIBLE}:
        sec_why.append(
            "Laptop: hardened/fortress recommended (encryption check, screen lock, USB)."
            if en
            else "Portatile: rafforzato/fortezza consigliata (verifica cifratura, lock schermo, USB)."
        )
        security = SecurityLevel.HARDENED
    if snapshot.virt.is_vm or snapshot.virt.is_container:
        security = SecurityLevel.STANDARD
        sec_why.append(
            "Virtualized: some kernel protections remain managed by the host."
            if en
            else "Virtualizzato: alcune protezioni kernel restano all'host."
        )
    if snapshot.virt.live_usb:
        security = SecurityLevel.RELAXED
        sec_why.append(
            "Live session: apply volatile rules only, never encrypt a live USB."
            if en
            else "Live: applica solo regole volatili, mai cifrare il disco live."
        )

    # Role hints — not auto-selected blindly, only suggestions.
    role_hint: list[RoleId] = [RoleId.DAILY]
    if snapshot.distro.id == "kali" or "blackarch" in snapshot.distro.id_like:
        role_hint.append(RoleId.CYBER)
    if ram >= 8 and cores >= 4:
        role_hint.append(RoleId.DEVELOPER)
    if snapshot.chassis == ChassisKind.SERVER or snapshot.virt.is_vm:
        role_hint.append(RoleId.OPS)

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0].value))
    winner = ranked[0][0]
    breakdown = tuple(
        ScoreBreakdown(profile=p, score=s, reasons=tuple(reasons[p])) for p, s in ranked
    )
    rationale = tuple(reasons[winner] + sec_why)
    return Recommendation(
        power=winner,
        scores=breakdown,
        security=security,
        roles_hint=tuple(dict.fromkeys(role_hint)),
        rationale=rationale,
    )
