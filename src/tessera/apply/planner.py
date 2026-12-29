"""Build a reversible-ish apply plan from snapshot + choices. No side effects."""

from __future__ import annotations

import hashlib
import json
import shlex
from datetime import UTC, datetime

from tessera.catalog.packages import Pkg, by_id, for_roles
from tessera.catalog.packages import n as pkg_names
from tessera.catalog.power import actions_for
from tessera.catalog.security import CONTROLS
from tessera.models import (
    ApplyPlan,
    DistroFamily,
    HardwareSnapshot,
    ManagerKind,
    PlanStep,
    PowerProfile,
    RoleId,
    UserChoices,
)
from tessera.pkg.query import installed_by_manager, is_spec_installed
from tessera.pkg.resolve import (
    is_nonroot_manager,
    pick_primary,
    refresh_argv,
    resolve_install,
    retire_helper_argv,
    upgrade_argv,
)


def _sid(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:10]


def build_plan(snapshot: HardwareSnapshot, choices: UserChoices) -> ApplyPlan:
    warnings: list[str] = []
    steps: list[PlanStep] = []
    journal_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")

    if snapshot.virt.live_usb:
        warnings.append(
            "Sessione live: i passi persistenti verranno comunque scritti nello script, "
            "ma il disco live potrebbe non tenerli."
        )
    if snapshot.virt.is_container:
        warnings.append("Container: sysctl, firewall host e governor CPU saranno marcati skip.")
    if snapshot.virt.wsl:
        warnings.append("WSL: systemd/firewall possono non essere disponibili.")

    primary_status = pick_primary(snapshot.managers, choices.primary_manager)
    primary = primary_status.kind if primary_status else None
    extra = tuple(choices.extra_managers)
    family = snapshot.distro.family

    if primary is None:
        warnings.append(
            "Nessun gestore pacchetti utilizzabile: solo file di hardening locali (se non container)."
        )
    else:
        if primary_status and primary_status.locked:
            warnings.append(
                f"Gestore {primary.value} in lock ({primary_status.lock_reason}). "
                "Sblocca prima di applicare."
            )

        ref = refresh_argv(primary)
        if ref:
            steps.append(
                PlanStep(
                    id=_sid("refresh", primary.value),
                    title=f"Aggiorna indici {primary.value}",
                    kind="package",
                    command=ref,
                    privileged=not is_nonroot_manager(primary),
                    reversible=True,
                    risk="low",
                    run_as_user=is_nonroot_manager(primary),
                )
            )
        up = upgrade_argv(primary)
        if up and not snapshot.virt.live_usb:
            steps.append(
                PlanStep(
                    id=_sid("upgrade", primary.value),
                    title=f"Aggiorna pacchetti già installati ({primary.value})",
                    kind="package",
                    command=up,
                    privileged=not is_nonroot_manager(primary),
                    reversible=False,
                    risk="medium",
                    notes="Upgrade sicuro senza dist-upgrade. I dati in $HOME restano intatti.",
                    run_as_user=is_nonroot_manager(primary),
                )
            )

    # Retire helpers — removes only the helper wrapper, never installed apps
    for helper in choices.retire_helpers:
        try:
            argv = retire_helper_argv(helper)
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            continue
        steps.append(
            PlanStep(
                id=_sid("retire", helper.value),
                title=f"Rimuovi solo l'helper {helper.value} (i pacchetti installati restano)",
                kind="manager",
                command=argv,
                privileged=True,
                reversible=True,
                risk="medium" if helper != ManagerKind.SNAP else "high",
                notes=(
                    "yay/paru sono wrapper: i pacchetti AUR restano nel database pacman. "
                    "Non viene usato -Rns, quindi le dipendenze condivise restano."
                ),
            )
        )

    if choices.enable_blackarch and family == DistroFamily.ARCH:
        steps.append(
            PlanStep(
                id=_sid("blackarch"),
                title="Istruzioni repo BlackArch (non esegue strap cieco)",
                kind="info",
                command=("true",),
                privileged=False,
                reversible=True,
                risk="low",
                notes=(
                    "Esegui solo lo strap ufficiale da blackarch.org dopo aver verificato "
                    "HTTPS/GPG. Tessera non scarica strap da mirror non verificati."
                ),
            )
        )

    has_flatpak = any(m.kind == ManagerKind.FLATPAK and m.present for m in snapshot.managers)
    if choices.enable_flatpak and not has_flatpak:
        if primary:
            dummy = Pkg("flatpak", (RoleId.DAILY,), "flatpak", "flatpak", pkg_names("flatpak"))
            spec = resolve_install(dummy, family, primary, extra=extra)
            if spec.argv:
                steps.append(
                    PlanStep(
                        id=_sid("flatpak-pkg"),
                        title="Installa flatpak",
                        kind="package",
                        command=spec.argv,
                        privileged=not spec.run_as_user,
                        reversible=True,
                        risk="low",
                        run_as_user=spec.run_as_user,
                    )
                )
        steps.append(
            PlanStep(
                id=_sid("flathub"),
                title="Aggiungi remote Flathub",
                kind="package",
                command=(
                    "flatpak",
                    "remote-add",
                    "--if-not-exists",
                    "flathub",
                    "https://flathub.org/repo/flathub.flatpakrepo",
                ),
                privileged=True,
                reversible=True,
                risk="low",
            )
        )

    # Power profile actions
    skip_container = "container" if snapshot.virt.is_container else None
    for action in actions_for(choices.power, snapshot):
        if action.id.startswith("cpu_"):
            gov = {
                "cpu_perf": "performance",
                "cpu_powersave": "powersave",
                "cpu_schedutil": "schedutil",
                "cpu_ondemand": "ondemand",
            }.get(action.id, "schedutil")
            steps.append(
                PlanStep(
                    id=_sid("gov", gov),
                    title=f"Imposta governor CPU → {gov}",
                    kind="file",
                    command=("tessera-internal", "governor", gov),
                    privileged=True,
                    reversible=True,
                    risk="low",
                    skip_if=skip_container,
                    notes=action.notes,
                )
            )
        elif action.id == "sata_alpm":
            steps.append(
                PlanStep(
                    id=_sid("sata-alpm"),
                    title=action.title,
                    kind="file",
                    command=("tessera-internal", "sata-alpm"),
                    privileged=True,
                    reversible=True,
                    risk="low",
                    skip_if=skip_container,
                    notes=action.notes,
                )
            )
        elif action.id == "dgpu_hint":
            steps.append(
                PlanStep(
                    id=_sid("dgpu-hint"),
                    title=action.title,
                    kind="info",
                    command=("true",),
                    privileged=False,
                    reversible=True,
                    risk="low",
                    notes=action.notes,
                )
            )

        for pkg_name in action.packages:
            cmd = _install_raw(primary, pkg_name) if primary else ()
            if cmd:
                steps.append(
                    PlanStep(
                        id=_sid("ppkg", pkg_name),
                        title=f"Pacchetto profilo energetico: {pkg_name}",
                        kind="package",
                        command=cmd,
                        privileged=not (primary is not None and is_nonroot_manager(primary)),
                        reversible=True,
                        risk="low",
                        run_as_user=primary is not None and is_nonroot_manager(primary),
                    )
                )
        if action.service:
            steps.append(
                PlanStep(
                    id=_sid("psvc", action.service),
                    title=f"Abilita servizio profilo energetico: {action.service}",
                    kind="service",
                    command=("tessera-internal", "service", action.service),
                    privileged=True,
                    reversible=True,
                    risk="low",
                    skip_if=skip_container,
                )
            )
        if action.tuned_profile:
            steps.append(
                PlanStep(
                    id=_sid("tuned", action.tuned_profile),
                    title=f"Imposta profilo tuned → {action.tuned_profile}",
                    kind="service",
                    command=("tessera-internal", "tuned", action.tuned_profile),
                    privileged=True,
                    reversible=True,
                    risk="low",
                    skip_if=skip_container,
                )
            )

    # Packages for roles (plus required security tooling like firejail if toggled on)
    enabled_controls = {t.id: t.enabled for t in choices.toggles}
    selected = set(choices.selected_packages)
    if enabled_controls.get("firejail", False):
        selected.add("firejail")
    if enabled_controls.get("fail2ban", False) and primary is not None:
        selected.add("fail2ban")

    available = {p.id: p for p in for_roles(choices.roles)}
    managers_to_query: list[ManagerKind] = []
    if primary:
        managers_to_query.append(primary)
    managers_to_query.extend(extra)
    if choices.enable_flatpak and ManagerKind.FLATPAK not in managers_to_query:
        managers_to_query.append(ManagerKind.FLATPAK)
    installed_map = installed_by_manager(managers_to_query)

    low_ram = snapshot.memory.total_gib < 8
    for pid in sorted(selected):
        pkg = available.get(pid) or by_id(pid)
        if pkg is None:
            warnings.append(f"Pacchetto catalogo sconosciuto: {pid}")
            continue
        if pkg.heavy and low_ram:
            warnings.append(
                f"{pkg.id} è pesante per {snapshot.memory.total_gib:.1f} GiB RAM: "
                "resta nel piano ma valuta di toglierlo."
            )
        if not primary:
            warnings.append(f"Salto {pkg.id}: niente gestore.")
            continue
        spec = resolve_install(
            pkg,
            family,
            primary,
            extra=extra,
            enable_blackarch=choices.enable_blackarch,
            enable_flatpak=choices.enable_flatpak or ManagerKind.FLATPAK in extra,
        )
        if spec.via == "missing":
            warnings.append(f"{pkg.id}: {spec.note}")
            steps.append(
                PlanStep(
                    id=_sid("miss", pkg.id),
                    title=f"NON installabile: {pkg.id}",
                    kind="info",
                    command=("true",),
                    privileged=False,
                    reversible=True,
                    risk="low",
                    notes=spec.note,
                )
            )
            continue
        already = installed_map.get(spec.manager, set())
        if is_spec_installed(spec.display_name, spec.pkg_id, already):
            steps.append(
                PlanStep(
                    id=_sid("have", pkg.id),
                    title=f"Già presente: {spec.display_name}",
                    kind="info",
                    command=("true",),
                    privileged=False,
                    reversible=True,
                    risk="low",
                )
            )
            continue
        steps.append(
            PlanStep(
                id=_sid("pkg", pkg.id),
                title=f"Installa {spec.display_name} [{spec.via}]",
                kind="package",
                command=spec.argv,
                privileged=not spec.run_as_user,
                reversible=True,
                risk="low" if spec.via == "native" else "medium",
                notes=spec.note,
                run_as_user=spec.run_as_user,
            )
        )

    # Security hardening steps (run AFTER package installs so fail2ban/firejail/ufw exist!)
    for ctrl in CONTROLS:
        if not enabled_controls.get(ctrl.id, False):
            continue
        steps.extend(_security_steps(ctrl.id, snapshot))

    if choices.power == PowerProfile.BATTERY and not snapshot.battery.present:
        warnings.append(
            "Profilo batteria su macchina senza batteria: verrà applicato solo il governor powersave."
        )

    if RoleId.CYBER in choices.roles:
        warnings.append(
            "Ruolo cyber: gli strumenti sono per laboratori e perimetri con autorizzazione scritta. "
            "Usarli altrove è illecito."
        )

    return ApplyPlan(
        hostname=snapshot.hostname,
        distro=snapshot.distro.pretty,
        steps=[s for s in steps if s.command],
        warnings=warnings,
        journal_id=journal_id,
    )


def _install_raw(primary: ManagerKind | None, name: str) -> tuple[str, ...]:
    if primary is None:
        return ()
    from tessera.pkg.resolve import _native_install

    try:
        return _native_install(primary, name, DistroFamily.UNKNOWN)
    except Exception:  # noqa: BLE001
        return ()


def _security_steps(cid: str, snapshot: HardwareSnapshot) -> list[PlanStep]:
    steps: list[PlanStep] = []
    skip = "container" if snapshot.virt.is_container else None

    if cid == "firewall_inbound_deny":
        steps.append(
            PlanStep(
                id=_sid("fw"),
                title="Firewall: policy ingresso deny + established",
                kind="firewall",
                command=("tessera-internal", "firewall", "baseline"),
                privileged=True,
                reversible=True,
                risk="medium",
                skip_if=skip,
                notes="Preferisce ufw, poi firewalld, poi nft. Preserva traffico forward docker/cni.",
            )
        )
    elif cid == "firewall_allow_ssh":
        steps.append(
            PlanStep(
                id=_sid("fw-ssh"),
                title="Firewall: allow 22/tcp",
                kind="firewall",
                command=("tessera-internal", "firewall", "allow-ssh"),
                privileged=True,
                reversible=True,
                risk="medium",
                skip_if=skip,
            )
        )
    elif cid == "unattended_updates":
        steps.append(
            PlanStep(
                id=_sid("unatt"),
                title="Abilita aggiornamenti di sicurezza automatici",
                kind="package",
                command=("tessera-internal", "unattended"),
                privileged=True,
                reversible=True,
                risk="low",
            )
        )
    elif cid == "pwquality":
        steps.append(
            PlanStep(
                id=_sid("pwq"),
                title="Configura libpwquality (minlen=12, minclass=3)",
                kind="file",
                command=("tessera-internal", "pwquality"),
                privileged=True,
                reversible=True,
                risk="low",
            )
        )
    elif cid == "password_store":
        steps.append(
            PlanStep(
                id=_sid("pstore"),
                title="Assicura keepassxc e/o pass nel piano pacchetti",
                kind="info",
                command=("true",),
                privileged=False,
                reversible=True,
                risk="low",
                notes="Se non selezionato in Strumenti, aggiungi keepassxc.",
            )
        )
    elif cid == "kernel_sysctl":
        steps.append(
            PlanStep(
                id=_sid("sysctl"),
                title="Scrive /etc/sysctl.d/90-tessera-hardening.conf",
                kind="sysctl",
                command=("tessera-internal", "sysctl"),
                privileged=True,
                reversible=True,
                risk="medium",
                skip_if=skip,
            )
        )
    elif cid == "apparmor":
        steps.append(
            PlanStep(
                id=_sid("aa"),
                title="Abilita AppArmor se la distro lo usa; non tocca SELinux enforcing",
                kind="service",
                command=("tessera-internal", "apparmor"),
                privileged=True,
                reversible=True,
                risk="medium",
                skip_if=skip,
            )
        )
    elif cid == "fail2ban":
        steps.append(
            PlanStep(
                id=_sid("f2b"),
                title="Configura fail2ban con jail sshd (90-tessera-sshd.local)",
                kind="service",
                command=("tessera-internal", "fail2ban"),
                privileged=True,
                reversible=True,
                risk="low",
                skip_if=skip,
            )
        )
    elif cid == "ssh_hardening":
        steps.append(
            PlanStep(
                id=_sid("ssh"),
                title="sshd: PasswordAuthentication no, PermitRootLogin no",
                kind="file",
                command=("tessera-internal", "ssh"),
                privileged=True,
                reversible=True,
                risk="high",
                notes=(
                    "Applicato solo se /etc/ssh/sshd_config esiste, authorized_keys è valido "
                    "e sshd -t passa."
                ),
                skip_if=skip,
            )
        )
    elif cid == "usbguard":
        steps.append(
            PlanStep(
                id=_sid("usb"),
                title="usbguard: genera policy dai device attuali (0600)",
                kind="service",
                command=("tessera-internal", "usbguard"),
                privileged=True,
                reversible=True,
                risk="high",
                skip_if=skip,
            )
        )
    elif cid == "auditd":
        steps.append(
            PlanStep(
                id=_sid("audit"),
                title="Abilita auditd",
                kind="service",
                command=("tessera-internal", "auditd"),
                privileged=True,
                reversible=True,
                risk="low",
                skip_if=skip,
            )
        )
    elif cid == "coredump_off":
        steps.append(
            PlanStep(
                id=_sid("core"),
                title="limits.d: * hard core 0",
                kind="file",
                command=("tessera-internal", "coredump"),
                privileged=True,
                reversible=True,
                risk="low",
            )
        )
    elif cid == "mac_random":
        steps.append(
            PlanStep(
                id=_sid("mac"),
                title="NetworkManager wifi.scan-rand-mac-address=yes",
                kind="file",
                command=("tessera-internal", "mac-random"),
                privileged=True,
                reversible=True,
                risk="low",
            )
        )
    elif cid == "dns_stub_privacy":
        steps.append(
            PlanStep(
                id=_sid("dns"),
                title="systemd-resolved DNSSEC=allow-downgrade se presente",
                kind="file",
                command=("tessera-internal", "dns"),
                privileged=True,
                reversible=True,
                risk="low",
                skip_if=skip,
            )
        )
    elif cid == "luks_check":
        msg = (
            "Root risulta cifrato (LUKS/dm-crypt)."
            if snapshot.storage.root_encrypted
            else (
                "Root NON cifrato. Tessera NON formatta. Per LUKS serve una reinstallazione "
                "o un migrate manuale documentato da cryptsetup."
            )
        )
        steps.append(
            PlanStep(
                id=_sid("luks"),
                title=msg,
                kind="info",
                command=("true",),
                privileged=False,
                reversible=True,
                risk="low",
            )
        )
    elif cid == "securetty_umask":
        steps.append(
            PlanStep(
                id=_sid("umask"),
                title="Drop-in umask 027 in /etc/profile.d/tessera-umask.sh",
                kind="file",
                command=("tessera-internal", "umask"),
                privileged=True,
                reversible=True,
                risk="low",
            )
        )
    elif cid == "tmp_tmpfs":
        if snapshot.memory.total_gib >= 8:
            steps.append(
                PlanStep(
                    id=_sid("tmp"),
                    title="Abilita tmpfs su /tmp (tmp.mount o /etc/fstab)",
                    kind="file",
                    command=("tessera-internal", "tmpfs"),
                    privileged=True,
                    reversible=True,
                    risk="medium",
                    skip_if=skip,
                )
            )
    elif cid == "firejail":
        steps.append(
            PlanStep(
                id=_sid("fj"),
                title="Verifica installazione firejail",
                kind="info",
                command=("tessera-internal", "firejail"),
                privileged=False,
                reversible=True,
                risk="low",
            )
        )
    return steps


def plan_to_script(plan: ApplyPlan, *, dry_run: bool) -> str:
    """Export a syntactically safe, shlex-quoted Bash script (verified against bash -n)."""
    safe_host = plan.hostname.replace("\n", " ")
    safe_distro = plan.distro.replace("\n", " ")
    lines = [
        "#!/usr/bin/env bash",
        "# Generated by Tessera. Review before running.",
        "set -euo pipefail",
        f"# host={safe_host} distro={safe_distro} journal={plan.journal_id} dry={dry_run}",
        f"export TESSERA_JOURNAL_ID={_bash_quote(plan.journal_id)}",
        "",
        'log() { printf \'%s %s\\n\' "$(date -Is)" "$*"; }',
        "run_as_operator() {",
        '  if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then',
        '    sudo -u "$SUDO_USER" -- "$@"',
        "  else",
        '    "$@"',
        "  fi",
        "}",
        "",
    ]
    for w in plan.warnings:
        lines.append(f"# WARN: {w.replace(chr(10), ' ')}")
    lines.append("")
    total = len(plan.steps)
    for i, step in enumerate(plan.steps, 1):
        quoted_cmd = " ".join(_bash_quote(p) for p in step.command)
        lines.append(f"log {_bash_quote(f'[{i}/{total}] {step.title}')}")
        if step.command == ("true",) or step.kind == "info":
            info_msg = f"info: {step.notes or step.title}"
            lines.append(f"log {_bash_quote(info_msg)}")
        elif step.command[0] == "tessera-internal":
            internal_args = " ".join(_bash_quote(p) for p in step.command[1:])
            dry_flag = " --dry-run" if dry_run else ""
            lines.append(f"tessera apply-internal {internal_args}{dry_flag}")
        elif dry_run:
            lines.append(f"log {_bash_quote(f'DRY {quoted_cmd}')}")
        elif step.run_as_user:
            lines.append(f"run_as_operator {quoted_cmd}")
        else:
            lines.append(quoted_cmd)
        lines.append("")
    return "\n".join(lines) + "\n"


def _bash_quote(part: str) -> str:
    return shlex.quote(part)


def plan_json(plan: ApplyPlan) -> str:
    payload = {
        "hostname": plan.hostname,
        "distro": plan.distro,
        "journal_id": plan.journal_id,
        "warnings": plan.warnings,
        "steps": [
            {
                "id": s.id,
                "title": s.title,
                "kind": s.kind,
                "command": list(s.command),
                "privileged": s.privileged,
                "reversible": s.reversible,
                "risk": s.risk,
                "notes": s.notes,
                "skip_if": s.skip_if,
                "run_as_user": s.run_as_user,
            }
            for s in plan.steps
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
