# Security Policy

## Scope & Legal Guarantees

Tessera is an **original, MIT-licensed** Linux workstation profiler, read-only posture auditor, and declarative hardening planner.

- **Local machine only**: Tessera inspects and configures only the local host explicitly operated by the user.
- **Zero telemetry & zero untrusted downloads**: Tessera sends no analytics, never runs `curl | sh`, and never executes unsigned remote installer scripts.
- **Authorized use for cyber tooling**: The optional `cyber` role installs standard open-source security assessment tools from official distribution repositories, AUR (user-confirmed), or user-verified BlackArch repositories. These tools must be used **exclusively** in isolated labs or against systems and networks for which you hold explicit written authorization.
- **Non-destructive by design**:
  - Default mode is always `--dry-run`.
  - Live execution in the TUI requires confirmation through a dedicated modal (`ConfirmLiveModal`); in the CLI it requires `--live --yes`.
  - Disk encryption (`LUKS`) is **checked only** — Tessera never formats or repartitions disks.
  - Hardening file writes are **atomic** (`mkstemp` + `chmod` + `os.replace`) and create pre-change backups under `~/.local/state/tessera/backups/<journal_id>/` so `tessera rollback` can cleanly restore previous state or remove Tessera drop-ins.
  - SSH hardening verifies a valid `authorized_keys` entry (including `$SUDO_USER`) and validates configuration syntax with `sshd -t` before completing.
  - USBGuard aborts safely if `usbguard generate-policy` returns an empty policy, preventing accidental USB keyboard/mouse lockout.
  - Package manager retirement (`yay`, `paru`, `nala`) never removes native managers (`apt`, `pacman`, `dnf`, etc.) and never passes `-Rns`.

## Reporting a Vulnerability

If you discover a security vulnerability in Tessera (for example, shell escaping issues, privilege handling bugs, or unsafe file permissions):

1. Please **do not** open a public issue with exploit details.
2. Report it privately via GitHub Security Advisories on [Franski6325/Tessera](https://github.com/Franski6325/Tessera/security/advisories).
3. Include steps to reproduce, affected version, and Linux distribution details.

We aim to acknowledge reports promptly and release fixes with regression tests.
