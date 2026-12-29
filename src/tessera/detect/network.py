"""Network interfaces from sysfs + /proc/net with normalized IPv6 deduplication."""

from __future__ import annotations

import ipaddress
import socket

from tessera.detect._io import list_dir, note, read_int, read_text, try_run, which
from tessera.models import NetIface, NetworkInfo, ProbeNote


def detect_network() -> NetworkInfo:
    notes: list[ProbeNote] = []
    hostname = read_text("/proc/sys/kernel/hostname", default=None) or socket.gethostname()
    ifaces: list[NetIface] = []
    for path in list_dir("/sys/class/net"):
        name = path.name
        if name == "lo":
            continue
        mac = read_text(path / "address", default=None)
        oper = (read_text(path / "operstate", default="down") or "down").lower()
        wireless = (path / "wireless").exists() or (path / "phy80211").exists()
        # 802.11 has no meaningful sysfs speed; reading it raises EINVAL on many kernels.
        speed = None if wireless else read_int(path / "speed")
        ipv4, ipv6 = _addrs(name)
        ifaces.append(
            NetIface(
                name=name,
                mac=mac if mac and mac != "00:00:00:00:00:00" else None,
                ipv4=ipv4,
                ipv6=ipv6,
                wireless=wireless,
                up=oper == "up",
                speed_mbps=speed if speed and speed > 0 else None,
            )
        )
    if not ifaces:
        notes.append(note("net.none", "Nessuna interfaccia oltre lo.", "warning"))
    return NetworkInfo(interfaces=tuple(ifaces), hostname=hostname, notes=tuple(notes))


def _normalize_v6(raw: str) -> str:
    """Normalize an IPv6 address (with optional /prefix) to compressed RFC 5952 form."""
    addr_part, sep, prefix = raw.partition("/")
    try:
        compressed = str(ipaddress.IPv6Address(addr_part))
    except ValueError:
        return raw
    return f"{compressed}/{prefix}" if sep and prefix else compressed


def _addrs(iface: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    v4: list[str] = []
    v6: list[str] = []
    seen_v6_ips: set[str] = set()

    if which("ip"):
        raw = try_run(["ip", "-o", "addr", "show", "dev", iface])
        if raw:
            for line in raw.splitlines():
                if "inet " in line:
                    try:
                        addr4 = line.split("inet ")[1].split()[0]
                        if addr4 not in v4:
                            v4.append(addr4)
                    except IndexError:
                        continue
                if "inet6 " in line:
                    try:
                        addr6 = _normalize_v6(line.split("inet6 ")[1].split()[0])
                        bare = addr6.split("/", 1)[0]
                        if bare not in seen_v6_ips:
                            seen_v6_ips.add(bare)
                            v6.append(addr6)
                    except IndexError:
                        continue

    inet6 = read_text("/proc/net/if_inet6", default="") or ""
    for line in inet6.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[5] == iface:
            expanded = _expand_v6(parts[0])
            norm = _normalize_v6(expanded)
            bare = norm.split("/", 1)[0]
            if bare not in seen_v6_ips:
                seen_v6_ips.add(bare)
                v6.append(norm)

    return tuple(v4), tuple(v6)


def _expand_v6(hexaddr: str) -> str:
    hexaddr = hexaddr.zfill(32)
    chunks = [hexaddr[i : i + 4] for i in range(0, 32, 4)]
    return ":".join(chunks)
