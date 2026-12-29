"""Save, load, and list validated workstation profiles in ~/.config/tessera/profiles/."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tessera.catalog.security import defaults_for
from tessera.exceptions import CatalogError
from tessera.models import (
    ManagerKind,
    PowerProfile,
    RoleId,
    SecurityLevel,
    SecurityToggle,
    UserChoices,
)
from tessera.paths import ensure_layout, profiles_dir

_SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")
SCHEMA_VERSION = 1


def _validate_name(name: str) -> str:
    clean = name.strip()
    if not _SLUG_RE.fullmatch(clean):
        raise CatalogError(
            f"Nome profilo non valido: {name!r}. Usa lettere, numeri, '.', '_' o '-'.",
            code="profile.name",
        )
    return clean


def profile_path(name: str) -> Path:
    slug = _validate_name(name)
    return profiles_dir() / f"{slug}.json"


def save_profile(name: str, choices: UserChoices, *, description: str = "") -> Path:
    ensure_layout()
    dest = profile_path(name)
    payload: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "name": _validate_name(name),
        "description": description,
        "saved_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "choices": {
            "power": choices.power.value,
            "roles": [r.value for r in choices.roles],
            "security": choices.security.value,
            "toggles": [{"id": t.id, "enabled": t.enabled} for t in choices.toggles],
            "selected_packages": list(choices.selected_packages),
            "primary_manager": choices.primary_manager.value if choices.primary_manager else None,
            "extra_managers": [m.value for m in choices.extra_managers],
            "retire_helpers": [m.value for m in choices.retire_helpers],
            "enable_blackarch": choices.enable_blackarch,
            "enable_flatpak": choices.enable_flatpak,
            "dry_run": choices.dry_run,
            "language": choices.language,
        },
    }
    dest.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return dest


def load_profile(name_or_path: str) -> UserChoices:
    candidate = Path(name_or_path)
    path = candidate if candidate.is_file() else profile_path(name_or_path)
    if not path.is_file():
        raise CatalogError(f"Profilo non trovato: {name_or_path}", code="profile.missing")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        data = raw["choices"] if isinstance(raw, dict) and "choices" in raw else raw
        if not isinstance(data, dict):
            raise ValueError("struttura JSON non valida")
        sec = SecurityLevel(data.get("security", SecurityLevel.STANDARD.value))
        raw_toggles = data.get("toggles")
        if isinstance(raw_toggles, list) and raw_toggles:
            toggles = [
                SecurityToggle(id=str(t["id"]), enabled=bool(t["enabled"]))
                for t in raw_toggles
                if isinstance(t, dict) and "id" in t
            ]
        else:
            toggles = defaults_for(sec)
        primary_raw = data.get("primary_manager")
        return UserChoices(
            power=PowerProfile(data.get("power", PowerProfile.BALANCED.value)),
            roles=[RoleId(r) for r in data.get("roles", [])],
            security=sec,
            toggles=toggles,
            selected_packages=[str(p) for p in data.get("selected_packages", [])],
            primary_manager=ManagerKind(primary_raw) if primary_raw else None,
            extra_managers=[ManagerKind(m) for m in data.get("extra_managers", [])],
            retire_helpers=[ManagerKind(m) for m in data.get("retire_helpers", [])],
            enable_blackarch=bool(data.get("enable_blackarch", False)),
            enable_flatpak=bool(data.get("enable_flatpak", False)),
            dry_run=bool(data.get("dry_run", True)),
            language=str(data.get("language", "it")),
        )
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise CatalogError(f"Profilo corrotto ({path}): {exc}", code="profile.invalid") from exc


def list_profiles() -> list[str]:
    root = profiles_dir()
    if not root.is_dir():
        return []
    return sorted(p.stem for p in root.glob("*.json") if p.is_file())


__all__ = ["SCHEMA_VERSION", "list_profiles", "load_profile", "profile_path", "save_profile"]
