"""Execute a plan: journal every step, stream progress, handle user-scope helpers safely."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tessera.apply import internal
from tessera.apply.planner import plan_json, plan_to_script
from tessera.exceptions import ApplyError, UserAbort
from tessera.models import ApplyPlan, PlanStep
from tessera.paths import ensure_layout, journal_dir, plans_dir


@dataclass
class StepResult:
    id: str
    title: str
    ok: bool
    output: str
    skipped: bool = False
    duration_ms: int = 0


StepCallback = Callable[[StepResult, int, int], None]


def save_plan(plan: ApplyPlan, *, dry_run: bool) -> Path:
    ensure_layout()
    stamp = plan.journal_id or datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    dest = plans_dir() / f"{stamp}.sh"
    dest.write_text(plan_to_script(plan, dry_run=dry_run), encoding="utf-8")
    dest.chmod(0o750)
    json_path = plans_dir() / f"{stamp}.json"
    json_path.write_text(plan_json(plan), encoding="utf-8")
    return dest


def apply_plan(
    plan: ApplyPlan,
    *,
    dry_run: bool,
    confirm_live: bool,
    on_step: StepCallback | None = None,
    cancel_event: threading.Event | None = None,
) -> list[StepResult]:
    if not dry_run and not confirm_live:
        raise UserAbort("Applicazione reale senza conferma.", code="apply.noconfirm")
    ensure_layout()
    journal = journal_dir() / f"{plan.journal_id}.jsonl"
    results: list[StepResult] = []
    script = save_plan(plan, dry_run=dry_run)
    total = len(plan.steps)
    _log(journal, {"event": "start", "dry_run": dry_run, "script": str(script), "steps": total})

    prev_jid = os.environ.get("TESSERA_JOURNAL_ID")
    os.environ["TESSERA_JOURNAL_ID"] = plan.journal_id
    try:
        for idx, step in enumerate(plan.steps, 1):
            if cancel_event is not None and cancel_event.is_set():
                _log(journal, {"event": "cancelled", "at_step": idx})
                raise UserAbort(
                    f"Applicazione annullata dall'operatore prima del passo {idx}/{total}.",
                    code="apply.cancelled",
                )
            t0 = time.monotonic()
            if step.skip_if == "container" and _in_container():
                elapsed = int((time.monotonic() - t0) * 1000)
                res = StepResult(step.id, step.title, True, "skipped: container", True, elapsed)
                results.append(res)
                _log(journal, {"event": "skip", **_step_dict(res)})
                if on_step:
                    on_step(res, idx, total)
                continue
            try:
                output = _run_step(step, dry_run=dry_run)
                elapsed = int((time.monotonic() - t0) * 1000)
                res = StepResult(step.id, step.title, True, output, False, elapsed)
            except Exception as exc:  # noqa: BLE001
                elapsed = int((time.monotonic() - t0) * 1000)
                res = StepResult(step.id, step.title, False, str(exc), False, elapsed)
                results.append(res)
                _log(journal, {"event": "fail", **_step_dict(res)})
                if on_step:
                    on_step(res, idx, total)
                raise ApplyError(
                    f"Passo «{step.title}» fallito: {exc}",
                    code="apply.step",
                    hint=(
                        f"Journal: {journal}. Usa `tessera rollback {plan.journal_id}` "
                        "per ripristinare i file di hardening gestiti da Tessera."
                    ),
                ) from exc
            results.append(res)
            _log(journal, {"event": "ok", **_step_dict(res)})
            if on_step:
                on_step(res, idx, total)
        _log(journal, {"event": "done", "ok": True})
    finally:
        if prev_jid is None:
            os.environ.pop("TESSERA_JOURNAL_ID", None)
        else:
            os.environ["TESSERA_JOURNAL_ID"] = prev_jid
    return results


def _effective_argv(step: PlanStep) -> list[str]:
    argv = list(step.command)
    if step.run_as_user and os.geteuid() == 0:
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user and shutil.which("sudo"):
            return ["sudo", "-u", sudo_user, "--", *argv]
        raise ApplyError(
            f"{argv[0]} non può essere eseguito direttamente come root senza SUDO_USER.",
            code="apply.nonroot_required",
            hint="Lancia tramite `sudo` da un utente normale oppure esegui il comando dal tuo utente.",
        )
    return argv


def _run_step(step: PlanStep, *, dry_run: bool) -> str:
    if not step.command or step.command == ("true",) or step.kind == "info":
        return step.notes or "info"
    if step.command[0] == "tessera-internal":
        verb = step.command[1] if len(step.command) > 1 else ""
        extra = list(step.command[2:])
        return internal.dispatch(verb, extra, dry=dry_run)
    if dry_run:
        prefix = "DRY(user) " if step.run_as_user else "DRY "
        return prefix + " ".join(step.command)
    argv = _effective_argv(step)
    proc = subprocess.run(
        argv,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=1800,
        env={**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"},
    )
    if proc.returncode != 0:
        raise ApplyError(proc.stdout[-4000:] or f"exit {proc.returncode}", code="apply.cmd")
    return (proc.stdout or "ok")[-2000:]


def _in_container() -> bool:
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def _log(path: Path, payload: dict[str, Any]) -> None:
    payload = {**payload, "ts": time.time()}
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, ensure_ascii=False) + "\n")


def _step_dict(res: StepResult) -> dict[str, Any]:
    return {
        "id": res.id,
        "title": res.title,
        "ok": res.ok,
        "skipped": res.skipped,
        "duration_ms": res.duration_ms,
        "output": res.output[-500:],
    }


__all__ = ["StepCallback", "StepResult", "apply_plan", "save_plan"]
