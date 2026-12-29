"""Read-only, deterministic Linux security posture audit. Never modifies the host."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from tessera.detect._io import read_text, try_run, which
from tessera.models import AuditReport, HardwareSnapshot, SecurityCheck


def _sysctl(key: str) -> str | None:
    path = Path("/proc/sys") / key.replace(".", "/")
    return read_text(path, default=None)


def _grade(percent: int) -> str:
    if percent >= 92:
        return "A+"
    if percent >= 82:
        return "A"
    if percent >= 70:
        return "B"
    if percent >= 55:
        return "C"
    if percent >= 40:
        return "D"
    return "F"


def _check_luks(snapshot: HardwareSnapshot, *, lang: str) -> SecurityCheck:
    title = "Disk encryption (LUKS root)" if lang == "en" else "Cifratura disco (LUKS root)"
    if snapshot.virt.is_container:
        return SecurityCheck(
            "luks_root",
            title,
            "skip",
            15,
            "Container: encryption is managed by the host."
            if lang == "en"
            else "Container: cifratura gestita dall'host.",
        )
    if snapshot.storage.root_encrypted:
        return SecurityCheck(
            "luks_root",
            title,
            "pass",
            15,
            "Root filesystem is backed by LUKS/dm-crypt."
            if lang == "en"
            else "Il filesystem root è protetto da LUKS/dm-crypt.",
        )
    return SecurityCheck(
        "luks_root",
        title,
        "warn",
        15,
        "Root filesystem is not encrypted."
        if lang == "en"
        else "Il filesystem root non risulta cifrato.",
        "Plan a LUKS-encrypted installation or documented offline migration."
        if lang == "en"
        else "Pianifica una reinstallazione con LUKS o una migrazione offline documentata.",
    )


def _check_sysctl_group(
    cid: str,
    title: str,
    expected: dict[str, set[str]],
    weight: int,
    *,
    is_container: bool,
    remediation: str,
) -> SecurityCheck:
    if is_container:
        return SecurityCheck(cid, title, "skip", weight, "Container: kernel sysctl owned by host.")
    observed: dict[str, str | None] = {k: _sysctl(k) for k in expected}
    if all(v is None for v in observed.values()):
        return SecurityCheck(cid, title, "skip", weight, "/proc/sys unreadable")
    bad = [
        f"{k}={v if v is not None else '?'}"
        for k, v in observed.items()
        if v not in expected[k]
    ]
    if not bad:
        return SecurityCheck(cid, title, "pass", weight, "OK (" + ", ".join(expected) + ")")
    status = "warn" if len(bad) < len(expected) else "fail"
    return SecurityCheck(cid, title, status, weight, ", ".join(bad), remediation)


def _check_mac(snapshot: HardwareSnapshot, *, lang: str) -> SecurityCheck:
    title = "Mandatory Access Control (SELinux / AppArmor)"
    if snapshot.virt.is_container:
        return SecurityCheck("mac", title, "skip", 12, "Container: host-managed MAC.")
    selinux = read_text("/sys/fs/selinux/enforce", default=None)
    if selinux == "1":
        return SecurityCheck("mac", title, "pass", 12, "SELinux enforcing")
    aa = read_text("/sys/module/apparmor/parameters/enabled", default=None)
    if aa and aa.upper() in {"Y", "1"}:
        return SecurityCheck("mac", title, "pass", 12, "AppArmor active")
    if selinux == "0":
        return SecurityCheck(
            "mac",
            title,
            "warn",
            12,
            "SELinux permissive",
            "Set SELinux to enforcing or enable AppArmor."
            if lang == "en"
            else "Imposta SELinux in enforcing o abilita AppArmor.",
        )
    return SecurityCheck(
        "mac",
        title,
        "fail",
        12,
        "Neither SELinux enforcing nor AppArmor active"
        if lang == "en"
        else "Né SELinux enforcing né AppArmor attivo",
        "Enable AppArmor (or SELinux on Fedora/RHEL)."
        if lang == "en"
        else "Abilita AppArmor (o SELinux su Fedora/RHEL).",
    )


def _check_firewall(snapshot: HardwareSnapshot, *, lang: str) -> SecurityCheck:
    title = "Host firewall (ufw / firewalld / nftables)"
    if snapshot.virt.is_container:
        return SecurityCheck("firewall", title, "skip", 15, "Container: host-managed firewall.")
    if which("ufw"):
        out = (try_run(["ufw", "status"]) or "").lower()
        if "status: active" in out:
            return SecurityCheck("firewall", title, "pass", 15, "ufw active")
    if which("firewall-cmd"):
        out = (try_run(["firewall-cmd", "--state"]) or "").lower()
        if "running" in out:
            return SecurityCheck("firewall", title, "pass", 15, "firewalld running")
    if which("nft"):
        out = try_run(["nft", "list", "tables"]) or ""
        if "tessera" in out or out.strip():
            return SecurityCheck("firewall", title, "pass", 15, "nftables ruleset present")
    if Path("/etc/nftables.d/tessera.nft").exists() or Path("/etc/ufw/ufw.conf").exists():
        ufw_conf = read_text("/etc/ufw/ufw.conf", default="") or ""
        if "ENABLED=yes" in ufw_conf or Path("/etc/nftables.d/tessera.nft").exists():
            return SecurityCheck("firewall", title, "pass", 15, "firewall configured (drop-in/ufw.conf)")
    return SecurityCheck(
        "firewall",
        title,
        "warn",
        15,
        "Unable to confirm active host firewall (may need root or none enabled)"
        if lang == "en"
        else "Firewall attivo non confermato (serve root oppure non è abilitato)",
        "Enable default-deny inbound firewall with Tessera."
        if lang == "en"
        else "Abilita un firewall default-deny in ingresso con Tessera.",
    )


def _check_ssh(*, lang: str) -> SecurityCheck:
    title = "SSH daemon hardening" if lang == "en" else "Hardening daemon SSH"
    cfg = Path("/etc/ssh/sshd_config")
    if not cfg.exists():
        return SecurityCheck(
            "ssh",
            title,
            "pass",
            10,
            "sshd not installed (no exposed SSH surface)."
            if lang == "en"
            else "sshd non installato (nessuna superficie SSH esposta).",
        )
    parts = [read_text(cfg, default="") or ""]
    drop_dir = Path("/etc/ssh/sshd_config.d")
    if drop_dir.is_dir():
        for item in sorted(drop_dir.glob("*.conf")):
            parts.append(read_text(item, default="") or "")
    blob = "\n".join(parts).lower()
    no_pw = "passwordauthentication no" in blob
    no_root = "permitrootlogin no" in blob or "permitrootlogin prohibit-password" in blob
    if no_pw and no_root:
        return SecurityCheck(
            "ssh",
            title,
            "pass",
            10,
            "PasswordAuthentication no, PermitRootLogin restricted",
        )
    missing = []
    if not no_pw:
        missing.append("PasswordAuthentication no")
    if not no_root:
        missing.append("PermitRootLogin no")
    return SecurityCheck(
        "ssh",
        title,
        "warn",
        10,
        "Missing: " + ", ".join(missing),
        "Verify authorized_keys then apply Tessera ssh_hardening."
        if lang == "en"
        else "Verifica authorized_keys poi applica ssh_hardening con Tessera.",
    )


def _check_local_hygiene(*, lang: str) -> SecurityCheck:
    title = "Local hygiene (umask 027, core dumps, pwquality)"
    hits = []
    if Path("/etc/profile.d/tessera-umask.sh").exists():
        hits.append("umask")
    if Path("/etc/security/limits.d/90-tessera-coredump.conf").exists():
        hits.append("coredump")
    if Path("/etc/security/pwquality.conf.d/90-tessera.conf").exists():
        hits.append("pwquality")
    if len(hits) == 3:
        return SecurityCheck("hygiene", title, "pass", 8, "umask + coredump + pwquality")
    if hits:
        return SecurityCheck(
            "hygiene",
            title,
            "warn",
            8,
            f"Partial: {', '.join(hits)}",
            "Enable umask, coredump_off, and pwquality controls."
            if lang == "en"
            else "Abilita i controlli umask, coredump_off e pwquality.",
        )
    return SecurityCheck(
        "hygiene",
        title,
        "warn",
        8,
        "Default distro policy (no Tessera hardening drop-ins)"
        if lang == "en"
        else "Policy predefinita distro (nessun drop-in Tessera)",
        "Run Tessera with standard or hardened security profile."
        if lang == "en"
        else "Applica il profilo standard o rafforzato con Tessera.",
    )


def audit_host(snapshot: HardwareSnapshot, *, lang: str = "it") -> AuditReport:
    is_container = snapshot.virt.is_container
    remed_sysctl = (
        "Apply kernel_sysctl via Tessera (/etc/sysctl.d/90-tessera-hardening.conf)."
        if lang == "en"
        else "Applica kernel_sysctl con Tessera (/etc/sysctl.d/90-tessera-hardening.conf)."
    )
    checks: tuple[SecurityCheck, ...] = (
        _check_luks(snapshot, lang=lang),
        _check_firewall(snapshot, lang=lang),
        _check_mac(snapshot, lang=lang),
        _check_sysctl_group(
            "sysctl_aslr",
            "Kernel ASLR (randomize_va_space=2)",
            {"kernel.randomize_va_space": {"2"}},
            10,
            is_container=is_container,
            remediation=remed_sysctl,
        ),
        _check_sysctl_group(
            "sysctl_kernel",
            "Kernel info-leak guards (kptr_restrict, dmesg_restrict, bpf)",
            {
                "kernel.kptr_restrict": {"1", "2"},
                "kernel.dmesg_restrict": {"1"},
                "kernel.unprivileged_bpf_disabled": {"1", "2"},
            },
            10,
            is_container=is_container,
            remediation=remed_sysctl,
        ),
        _check_sysctl_group(
            "sysctl_net",
            "Network hardening (syncookies, rp_filter, no redirects)",
            {
                "net.ipv4.tcp_syncookies": {"1"},
                "net.ipv4.conf.all.rp_filter": {"1", "2"},
                "net.ipv4.conf.all.accept_redirects": {"0"},
            },
            10,
            is_container=is_container,
            remediation=remed_sysctl,
        ),
        _check_sysctl_group(
            "sysctl_fs",
            "Filesystem link guards (protected_hardlinks, protected_symlinks)",
            {
                "fs.protected_hardlinks": {"1"},
                "fs.protected_symlinks": {"1"},
            },
            10,
            is_container=is_container,
            remediation=remed_sysctl,
        ),
        _check_ssh(lang=lang),
        _check_local_hygiene(lang=lang),
    )

    max_score = sum(c.weight for c in checks if c.status != "skip")
    score = 0
    for c in checks:
        if c.status == "pass":
            score += c.weight
        elif c.status == "warn":
            score += c.weight // 2

    percent = round((score / max_score) * 100) if max_score > 0 else 100
    return AuditReport(
        hostname=snapshot.hostname,
        score=score,
        max_score=max_score,
        percent=percent,
        grade=_grade(percent),
        checks=checks,
        collected_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )


__all__ = ["audit_host"]
