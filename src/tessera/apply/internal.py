"""Small, idempotent, atomic host mutations with backup and rollback support. Dry-run safe."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import pwd
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tessera.detect._io import list_dir, read_text, try_run, which
from tessera.exceptions import ApplyError, PermissionPlanError
from tessera.paths import backups_dir, ensure_layout

SYSCTL_PATH = Path("/etc/sysctl.d/90-tessera-hardening.conf")
UMASK_PATH = Path("/etc/profile.d/tessera-umask.sh")
CORE_PATH = Path("/etc/security/limits.d/90-tessera-coredump.conf")
NM_WIFI = Path("/etc/NetworkManager/conf.d/90-tessera-wifi-privacy.conf")
RESOLVED = Path("/etc/systemd/resolved.conf.d/90-tessera-dnssec.conf")
SSH_DROPIN = Path("/etc/ssh/sshd_config.d/90-tessera.conf")
PWQUALITY = Path("/etc/security/pwquality.conf.d/90-tessera.conf")
FAIL2BAN_JAIL = Path("/etc/fail2ban/jail.d/90-tessera-sshd.local")
NFT_DROPIN = Path("/etc/nftables.d/tessera.nft")
NFT_FALLBACK = Path("/etc/nftables-tessera.nft")

MANAGED_DROPINS: tuple[Path, ...] = (
    SYSCTL_PATH,
    UMASK_PATH,
    CORE_PATH,
    NM_WIFI,
    RESOLVED,
    SSH_DROPIN,
    PWQUALITY,
    FAIL2BAN_JAIL,
    NFT_DROPIN,
    NFT_FALLBACK,
)

_SSH_KEY_PREFIXES = (
    "ssh-ed25519 ",
    "ssh-rsa ",
    "ecdsa-sha2-",
    "sk-ssh-ed25519@",
    "sk-ecdsa-sha2-",
)

SYSCTL_BODY = """# Managed by Tessera. Safe to delete this file.
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.unprivileged_bpf_disabled = 1
kernel.yama.ptrace_scope = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
"""

UMASK_BODY = """# Managed by Tessera
umask 027
"""

CORE_BODY = """# Managed by Tessera
* hard core 0
"""

NM_BODY = """# Managed by Tessera
[device-mac-randomization]
wifi.scan-rand-mac-address=yes

[connection-mac-randomization]
wifi.cloned-mac-address=random
ethernet.cloned-mac-address=preserve
"""

RESOLVED_BODY = """# Managed by Tessera
[Resolve]
DNSSEC=allow-downgrade
"""

SSH_BODY = """# Managed by Tessera — requires an authorized_keys already in place
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
X11Forwarding no
AllowAgentForwarding no
"""

PWQ_BODY = """# Managed by Tessera
minlen = 12
minclass = 3
dictcheck = 1
enforcing = 1
"""

FAIL2BAN_BODY = """# Managed by Tessera
[sshd]
enabled = true
backend = systemd
maxretry = 5
findtime = 10m
bantime = 1h
"""

NFT_BASELINE_TEMPLATE = """# Managed by Tessera — does not flush Docker/CNI/libvirt tables
table inet tessera {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    ip protocol icmp accept
    ip6 nexthdr icmpv6 accept
  }
  chain forward {
    type filter hook forward priority 0; policy accept;
  }
  chain output {
    type filter hook output priority 0; policy accept;
  }
}
"""


@dataclass(frozen=True)
class RollbackAction:
    path: str
    action: str  # remove | restore | skip
    ok: bool
    detail: str


def _need_root(dry: bool) -> None:
    if dry:
        return
    if os.geteuid() != 0:
        raise PermissionPlanError(
            "Questo passo richiede root (sudo/pkexec).",
            code="apply.root",
            hint="Ri-lancia: sudo tessera apply-internal … oppure applica lo script esportato.",
        )


def _active_journal_id() -> str:
    return os.environ.get("TESSERA_JOURNAL_ID") or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def _record_backup(
    target: Path,
    *,
    existed: bool,
    previous_bytes: bytes | None,
    journal_id: str | None = None,
) -> None:
    """Persist pre-change state to XDG backups_dir so `tessera rollback` can undo cleanly."""
    ensure_layout()
    jid = journal_id or _active_journal_id()
    jdir = backups_dir() / jid
    jdir.mkdir(parents=True, exist_ok=True)
    manifest_path = jdir / "manifest.json"
    entries: list[dict[str, Any]] = []
    if manifest_path.exists():
        try:
            parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
            if isinstance(parsed, list):
                entries = parsed
        except (OSError, json.JSONDecodeError):
            entries = []

    # Avoid recording a second backup of the same file within the same journal run.
    if any(e.get("target") == str(target) for e in entries):
        return

    backup_rel: str | None = None
    sha256: str | None = None
    if existed and previous_bytes is not None:
        digest = hashlib.sha256(previous_bytes).hexdigest()
        sha256 = digest
        safe_name = f"{len(entries):03d}_{target.name}.bak"
        bak_path = jdir / safe_name
        bak_path.write_bytes(previous_bytes)
        os.chmod(bak_path, 0o600)
        backup_rel = safe_name

    entries.append(
        {
            "target": str(target),
            "existed": existed,
            "backup": backup_rel,
            "sha256": sha256,
            "recorded_at": datetime.now(UTC).isoformat(timespec="seconds"),
        }
    )
    manifest_path.write_text(json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8")


def _write(
    path: Path,
    body: str,
    *,
    dry: bool,
    mode: int = 0o644,
    require_root: bool = True,
    journal_id: str | None = None,
) -> str:
    """Atomically write `body` to `path` with explicit permissions and pre-write backup."""
    if dry:
        return f"DRY write {path} ({len(body)} bytes, mode {oct(mode)})"
    if require_root:
        _need_root(False)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        existed = path.exists()
        prev_bytes = path.read_bytes() if existed else None
        _record_backup(path, existed=existed, previous_bytes=prev_bytes, journal_id=journal_id)

        fd, tmp_name = tempfile.mkstemp(prefix=".tessera.", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.chmod(tmp_path, mode)
            os.replace(tmp_path, path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise
    except OSError as exc:
        raise ApplyError(f"Impossibile scrivere {path}: {exc}", code="apply.write") from exc
    return f"wrote {path}"


def _exec_checked(cmd: list[str], *, dry: bool, timeout: float = 30.0) -> str:
    """Run a host command, propagating real exit failures instead of swallowing them."""
    if dry:
        return "DRY " + " ".join(cmd)
    if not which(cmd[0]) and not shutil.which(cmd[0]):
        raise ApplyError(f"Comando non trovato: {cmd[0]}", code="apply.cmd_missing")
    try:
        proc = subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            timeout=timeout,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ApplyError(f"Errore eseguendo {' '.join(cmd)}: {exc}", code="apply.cmd") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        raise ApplyError(f"{cmd[0]} fallito ({proc.returncode}): {detail[-400:]}", code="apply.cmd")
    out = (proc.stdout or proc.stderr or "").strip()
    return out[:200] or f"ok {cmd[0]}"


def _run_many(cmds: list[list[str]], *, dry: bool) -> str:
    logs = [_exec_checked(cmd, dry=dry) for cmd in cmds]
    return " | ".join(logs)


def governor(name: str, *, dry: bool) -> str:
    cpus = [
        p
        for p in list_dir("/sys/devices/system/cpu")
        if p.name.startswith("cpu") and p.name[3:].isdigit()
    ]
    changed = 0
    for cpu in cpus:
        gov = cpu / "cpufreq" / "scaling_governor"
        avail_raw = read_text(cpu / "cpufreq" / "scaling_available_governors", default="") or ""
        available = avail_raw.split()
        pick = name if name in available else (available[0] if available else None)
        if not pick or not gov.exists():
            continue
        if dry:
            changed += 1
            continue
        _need_root(False)
        try:
            gov.write_text(pick + "\n", encoding="utf-8")
            changed += 1
        except OSError:
            continue
    if changed == 0:
        return "nessun cpufreq sysfs scrivibile (VM, container, o driver senza governor)"
    return f"{'DRY ' if dry else ''}governor {name} su {changed} CPU"


def sata_alpm(*, dry: bool) -> str:
    hosts = list_dir("/sys/class/scsi_host")
    changed = 0
    for host in hosts:
        policy = host / "link_power_management_policy"
        if not policy.exists():
            continue
        if dry:
            changed += 1
            continue
        _need_root(False)
        try:
            policy.write_text("med_power_with_dipm\n", encoding="utf-8")
            changed += 1
        except OSError:
            continue
    if changed == 0:
        return "nessun link SATA ALPM scrivibile (NVMe-only o VM)"
    return f"{'DRY ' if dry else ''}ALPM med_power_with_dipm su {changed} controller SATA"


def enable_service(service_name: str, *, dry: bool) -> str:
    if not service_name or not all(c.isalnum() or c in "-_.@" for c in service_name):
        raise ApplyError(f"Nome servizio non valido: {service_name}", code="apply.service")
    if dry:
        return f"DRY systemctl enable --now {service_name}"
    _need_root(False)
    if not which("systemctl"):
        return f"systemctl assente: abilita manualmente {service_name}"
    return _exec_checked(["systemctl", "enable", "--now", service_name], dry=False)


def tuned_profile(profile: str, *, dry: bool) -> str:
    if not profile or not all(c.isalnum() or c in "-_" for c in profile):
        raise ApplyError(f"Profilo tuned non valido: {profile}", code="apply.tuned")
    if dry:
        return f"DRY tuned-adm profile {profile}"
    _need_root(False)
    if not which("tuned-adm"):
        return f"tuned-adm assente: installa tuned per applicare {profile}"
    return _exec_checked(["tuned-adm", "profile", profile], dry=False)


def firewall(mode: str, *, dry: bool) -> str:
    _need_root(dry)
    if mode not in {"baseline", "allow-ssh"}:
        raise ApplyError(f"firewall mode sconosciuta: {mode}", code="apply.fw")
    if which("ufw"):
        if mode == "baseline":
            cmds = [
                ["ufw", "default", "deny", "incoming"],
                ["ufw", "default", "allow", "outgoing"],
                ["ufw", "--force", "enable"],
            ]
        else:
            cmds = [["ufw", "allow", "22/tcp"]]
        return _run_many(cmds, dry=dry)
    if which("firewall-cmd"):
        if mode == "baseline":
            cmds = [
                ["firewall-cmd", "--permanent", "--set-default-zone=public"],
                ["firewall-cmd", "--reload"],
            ]
        else:
            cmds = [["firewall-cmd", "--permanent", "--add-service=ssh"], ["firewall-cmd", "--reload"]]
        return _run_many(cmds, dry=dry)
    if which("nft"):
        if dry:
            return f"DRY nft {mode} (table inet tessera, preserva forward/docker/cni)"
        script = NFT_BASELINE_TEMPLATE
        if mode == "allow-ssh":
            script = script.replace("iif lo accept", "iif lo accept\n    tcp dport 22 accept")
        path = NFT_DROPIN if NFT_DROPIN.parent.exists() else NFT_FALLBACK
        _write(path, script, dry=False, mode=0o640)
        # Validate syntax before touching active ruleset
        _exec_checked(["nft", "-c", "-f", str(path)], dry=False)
        existing = try_run(["nft", "list", "tables"]) or ""
        if "inet tessera" in existing:
            _exec_checked(["nft", "delete", "table", "inet", "tessera"], dry=False)
        _exec_checked(["nft", "-f", str(path)], dry=False)
        # Persist include into /etc/nftables.conf if present and not yet included
        nft_conf = Path("/etc/nftables.conf")
        if nft_conf.exists():
            current = read_text(nft_conf, default="") or ""
            include_line = f'include "{path}"'
            if include_line not in current:
                _write(nft_conf, current.rstrip() + f"\n{include_line}\n", dry=False, mode=0o644)
        return f"nft table inet tessera active ({path})"
    return "nessun firewall (ufw/firewalld/nft) trovato: passo saltato"


def sysctl(*, dry: bool) -> str:
    msg = _write(SYSCTL_PATH, SYSCTL_BODY, dry=dry, mode=0o644)
    if not dry and which("sysctl"):
        _exec_checked(["sysctl", "--system"], dry=False)
    return msg


def umask(*, dry: bool) -> str:
    return _write(UMASK_PATH, UMASK_BODY, dry=dry, mode=0o644)


def coredump(*, dry: bool) -> str:
    return _write(CORE_PATH, CORE_BODY, dry=dry, mode=0o644)


def mac_random(*, dry: bool) -> str:
    if not Path("/etc/NetworkManager").exists():
        return "NetworkManager assente: MAC randomization saltata"
    return _write(NM_WIFI, NM_BODY, dry=dry, mode=0o644)


def dns(*, dry: bool) -> str:
    if not which("resolvectl") and not Path("/etc/systemd/resolved.conf").exists():
        return "systemd-resolved assente: DNSSEC saltato"
    return _write(RESOLVED, RESOLVED_BODY, dry=dry, mode=0o644)


def pwquality(*, dry: bool) -> str:
    if not Path("/etc/security").exists():
        return "PAM security/ assente"
    target = (
        PWQUALITY
        if Path("/etc/security/pwquality.conf.d").exists() or dry
        else Path("/etc/security/pwquality.conf")
    )
    if target.name == "pwquality.conf" and target.exists() and not dry:
        existing = target.read_text(encoding="utf-8", errors="replace")
        if "Managed by Tessera" in existing:
            return f"pwquality già configurato in {target}"
        return _write(target, existing.rstrip() + "\n" + PWQ_BODY, dry=dry, mode=0o644)
    return _write(target, PWQ_BODY, dry=dry, mode=0o644)


def _has_valid_authorized_keys(ssh_dir: Path) -> bool:
    """Return True only when authorized_keys exists and contains a valid SSH public key line."""
    auth_file = ssh_dir / "authorized_keys"
    try:
        if not auth_file.is_file() or auth_file.stat().st_size == 0:
            return False
        content = auth_file.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if any(prefix in stripped for prefix in _SSH_KEY_PREFIXES):
            return True
    return False


def _candidate_ssh_dirs() -> list[Path]:
    dirs: list[Path] = []
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        with contextlib.suppress(KeyError):
            dirs.append(Path(pwd.getpwnam(sudo_user).pw_dir) / ".ssh")
    dirs.append(Path.home() / ".ssh")
    dirs.append(Path("/root/.ssh"))
    unique: list[Path] = []
    for d in dirs:
        if d not in unique:
            unique.append(d)
    return unique


def ssh(*, dry: bool, ssh_dirs: list[Path] | None = None, sshd_config: Path | None = None) -> str:
    cfg = sshd_config or Path("/etc/ssh/sshd_config")
    if not cfg.exists():
        return "sshd non installato: salto"
    dirs = ssh_dirs if ssh_dirs is not None else _candidate_ssh_dirs()
    if not any(_has_valid_authorized_keys(d) for d in dirs):
        raise ApplyError(
            "Rifiuto ssh hardening: nessun file authorized_keys valido trovato "
            "(controllato utente sudo, $HOME e /root). Aggiungi prima la tua chiave in authorized_keys.",
            code="apply.ssh_keys",
        )
    drop_dir = SSH_DROPIN.parent
    if drop_dir.exists() or dry:
        msg = _write(SSH_DROPIN, SSH_BODY, dry=dry, mode=0o600)
        if not dry and which("sshd"):
            try:
                _exec_checked(["sshd", "-t"], dry=False)
            except ApplyError:
                SSH_DROPIN.unlink(missing_ok=True)
                raise
        return msg
    merged = _merge_ssh(cfg)
    msg = _write(cfg, merged, dry=dry, mode=0o600)
    if not dry and which("sshd"):
        _exec_checked(["sshd", "-t"], dry=False)
    return msg


def _merge_ssh(path: Path) -> str:
    raw = read_text(path, default="") or ""
    if "Managed by Tessera" in raw:
        return raw
    return raw.rstrip() + "\n" + SSH_BODY


def apparmor(*, dry: bool) -> str:
    selinux = read_text("/sys/fs/selinux/enforce", default=None)
    if selinux == "1":
        return "SELinux enforcing: Tessera non lo disabilita e non imposta AppArmor in parallelo"
    if which("aa-enforce") or Path("/sys/module/apparmor").exists() or which("apparmor_status"):
        if dry:
            return "DRY systemctl enable --now apparmor"
        _need_root(False)
        if which("systemctl"):
            return _exec_checked(["systemctl", "enable", "--now", "apparmor"], dry=False)
        return "apparmor presente (init non-systemd: abilita il servizio manualmente)"
    return "AppArmor non disponibile su questa distro"


def fail2ban(*, dry: bool) -> str:
    if dry:
        return f"DRY write {FAIL2BAN_JAIL} + systemctl enable --now fail2ban"
    _need_root(False)
    if not which("fail2ban-client") and not Path("/etc/fail2ban").exists():
        return "fail2ban non installato: installa il pacchetto fail2ban e riesegui"
    _write(FAIL2BAN_JAIL, FAIL2BAN_BODY, dry=False, mode=0o644)
    if which("systemctl"):
        return _exec_checked(["systemctl", "enable", "--now", "fail2ban"], dry=False)
    return f"wrote {FAIL2BAN_JAIL}"


def auditd(*, dry: bool) -> str:
    if dry:
        return "DRY systemctl enable --now auditd"
    _need_root(False)
    if not which("auditd") and not which("auditctl"):
        return "auditd non installato: installa il pacchetto auditd/audit e riesegui"
    if which("systemctl"):
        return _exec_checked(["systemctl", "enable", "--now", "auditd"], dry=False)
    return "auditd presente (init non-systemd: avvia il daemon manualmente)"


def usbguard(*, dry: bool) -> str:
    if dry:
        return "DRY usbguard generate-policy -> /etc/usbguard/rules.conf (0600) + enable"
    _need_root(False)
    if not which("usbguard"):
        return "usbguard non installato: installa il pacchetto e riesegui"
    policy = (try_run(["usbguard", "generate-policy"]) or "").strip()
    if not policy:
        raise ApplyError(
            "usbguard generate-policy ha restituito una policy vuota: "
            "abilitare usbguard ora bloccherebbe tastiera e mouse USB. Operazione annullata.",
            code="apply.usbguard_empty",
        )
    dest = Path("/etc/usbguard/rules.conf")
    _write(dest, policy + "\n", dry=False, mode=0o600)
    if which("systemctl"):
        _exec_checked(["systemctl", "enable", "--now", "usbguard"], dry=False)
    return f"usbguard policy ({len(policy.splitlines())} regole) → {dest}"


def tmpfs(*, dry: bool) -> str:
    # Prefer systemd's canonical tmp.mount unit rather than non-standard /etc/fstab.d/
    if which("systemctl") and Path("/usr/lib/systemd/system/tmp.mount").exists():
        if dry:
            return "DRY systemctl enable tmp.mount"
        _need_root(False)
        return _exec_checked(["systemctl", "enable", "tmp.mount"], dry=False)
    line = "tmpfs /tmp tmpfs defaults,noatime,mode=1777,nosuid,nodev 0 0\n"
    fstab = Path("/etc/fstab")
    current = read_text(fstab, default="") or ""
    if any(
        len(parts := row.split()) >= 3 and parts[1] == "/tmp" and parts[2] == "tmpfs"
        for row in current.splitlines()
        if row.strip() and not row.lstrip().startswith("#")
    ):
        return "/tmp già montato su tmpfs in /etc/fstab"
    if dry:
        return "DRY append tmpfs /tmp to /etc/fstab"
    _need_root(False)
    return _write(fstab, current.rstrip() + "\n# Managed by Tessera\n" + line, dry=False, mode=0o644)


def unattended(*, dry: bool) -> str:
    if which("dpkg"):
        cfg = Path("/etc/apt/apt.conf.d/20auto-upgrades")
        body = (
            "// Managed by Tessera\n"
            'APT::Periodic::Update-Package-Lists "1";\n'
            'APT::Periodic::Unattended-Upgrade "1";\n'
        )
        return _write(cfg, body, dry=dry, mode=0o644)
    if which("dnf"):
        if dry:
            return "DRY systemctl enable --now dnf-automatic.timer"
        _need_root(False)
        if which("systemctl"):
            return _exec_checked(["systemctl", "enable", "--now", "dnf-automatic.timer"], dry=False)
        return "dnf-automatic: init non-systemd"
    if which("pacman"):
        return "Arch: aggiornamenti non-interattivi non supportati ufficialmente; aggiorna con pacman -Syu"
    return "nessun meccanismo unattended-updates noto per questa distro"


def firejail(*, dry: bool) -> str:
    if dry:
        return "DRY verifica firejail"
    if which("firejail"):
        return "firejail già presente"
    return "firejail non trovato nel PATH: assicurati di averlo selezionato nel piano pacchetti"


def list_rollback_journals() -> list[str]:
    root = backups_dir()
    if not root.is_dir():
        return []
    return sorted(
        (d.name for d in root.iterdir() if d.is_dir() and (d / "manifest.json").is_file()),
        reverse=True,
    )


def rollback_journal(
    journal_id: str | None = None,
    *,
    dry: bool = True,
    require_root: bool = True,
) -> list[RollbackAction]:
    """Revert files recorded in a backup manifest, or remove Tessera drop-ins if none recorded."""
    if not dry and require_root:
        _need_root(False)
    journals = list_rollback_journals()
    chosen = journal_id or (journals[0] if journals else None)
    actions: list[RollbackAction] = []

    if chosen:
        if "/" in chosen or "\\" in chosen or ".." in chosen:
            raise ApplyError(f"Journal ID non valido: {chosen}", code="rollback.invalid_id")
        jdir = backups_dir() / chosen
        manifest = jdir / "manifest.json"
        if not manifest.is_file():
            raise ApplyError(f"Nessun manifest di backup per journal {chosen}.", code="rollback.missing")
        raw = json.loads(manifest.read_text(encoding="utf-8"))
        for entry in reversed(raw):
            target = Path(entry["target"])
            existed = bool(entry.get("existed", False))
            bak_rel = entry.get("backup")
            if existed and bak_rel:
                bak_path = jdir / bak_rel
                if not bak_path.is_file():
                    actions.append(RollbackAction(str(target), "skip", False, "backup file mancante"))
                    continue
                if dry:
                    actions.append(RollbackAction(str(target), "restore", True, f"DRY restore da {bak_rel}"))
                else:
                    shutil.copy2(bak_path, target)
                    actions.append(RollbackAction(str(target), "restore", True, f"ripristinato da {bak_rel}"))
            else:
                if not target.exists():
                    actions.append(RollbackAction(str(target), "skip", True, "già rimosso"))
                elif dry:
                    actions.append(RollbackAction(str(target), "remove", True, "DRY remove drop-in"))
                else:
                    target.unlink(missing_ok=True)
                    actions.append(RollbackAction(str(target), "remove", True, "drop-in rimosso"))
        return actions

    # No journal manifest found — inspect known Tessera drop-ins only
    for dropin in MANAGED_DROPINS:
        if not dropin.exists():
            continue
        if dry:
            actions.append(RollbackAction(str(dropin), "remove", True, "DRY remove drop-in Tessera"))
        else:
            dropin.unlink(missing_ok=True)
            actions.append(RollbackAction(str(dropin), "remove", True, "drop-in Tessera rimosso"))
    return actions


def dispatch(verb: str, extra: list[str], *, dry: bool) -> str:
    mapping = {
        "governor": lambda: governor(extra[0] if extra else "schedutil", dry=dry),
        "sata-alpm": lambda: sata_alpm(dry=dry),
        "service": lambda: enable_service(extra[0] if extra else "", dry=dry),
        "tuned": lambda: tuned_profile(extra[0] if extra else "balanced", dry=dry),
        "firewall": lambda: firewall(extra[0] if extra else "baseline", dry=dry),
        "sysctl": lambda: sysctl(dry=dry),
        "umask": lambda: umask(dry=dry),
        "coredump": lambda: coredump(dry=dry),
        "mac-random": lambda: mac_random(dry=dry),
        "dns": lambda: dns(dry=dry),
        "pwquality": lambda: pwquality(dry=dry),
        "ssh": lambda: ssh(dry=dry),
        "apparmor": lambda: apparmor(dry=dry),
        "fail2ban": lambda: fail2ban(dry=dry),
        "auditd": lambda: auditd(dry=dry),
        "usbguard": lambda: usbguard(dry=dry),
        "tmpfs": lambda: tmpfs(dry=dry),
        "unattended": lambda: unattended(dry=dry),
        "firejail": lambda: firejail(dry=dry),
    }
    fn = mapping.get(verb)
    if fn is None:
        raise ApplyError(f"Verbo interno sconosciuto: {verb}", code="apply.verb")
    return fn()
