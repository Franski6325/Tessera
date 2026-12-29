"""CLI: TUI by default, plus machine-readable subcommands for scripting and automation."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from tessera import __version__
from tessera.apply import apply_plan, save_plan
from tessera.apply.internal import dispatch, list_rollback_journals, rollback_journal
from tessera.apply.planner import build_plan, plan_json
from tessera.catalog.security import defaults_for
from tessera.detect import collect_snapshot
from tessera.engine.audit import audit_host
from tessera.engine.diff import diff_snapshots
from tessera.engine.recommend import recommend
from tessera.exceptions import TesseraError, UserAbort
from tessera.i18n import detect_lang
from tessera.models import (
    HardwareSnapshot,
    ManagerKind,
    PowerProfile,
    RoleId,
    SecurityLevel,
    UserChoices,
)
from tessera.profiles import list_profiles, load_profile, profile_path, save_profile
from tessera.serialize import dumps
from tessera.tui.brand import STAR_GLYPH, wordmark

app = typer.Typer(
    add_completion=False,
    no_args_is_help=False,
    pretty_exceptions_enable=False,
    help="Tessera — mosaico hardware, ruoli, sicurezza e pacchetti per Linux.",
)
profile_app = typer.Typer(help="Salva, elenca o ispeziona profili workstation riutilizzabili.")
app.add_typer(profile_app, name="profile")

console = Console(stderr=False)
err_console = Console(stderr=True)


def _emit_json(raw: str) -> None:
    """Write pure JSON to stdout without Rich wrapping or ANSI escapes."""
    sys.stdout.write(raw + "\n")
    sys.stdout.flush()


def _fail(exc: BaseException) -> None:
    if isinstance(exc, TesseraError):
        err_console.print(f"[red]{exc.render()}[/]")
    else:
        err_console.print(f"[red]{type(exc).__name__}: {exc}[/]")
    raise typer.Exit(1)


def _parse_roles(raw: str | None) -> list[RoleId]:
    if not raw:
        return []
    out: list[RoleId] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        out.append(RoleId(part))
    return out


def _parse_csv(raw: str | None) -> list[str]:
    if not raw:
        return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _build_choices(
    snap: HardwareSnapshot,
    *,
    power: str | None,
    roles: str | None,
    security: str | None,
    packages: str | None,
    blackarch: bool,
    flatpak: bool,
    dry_run: bool,
    profile_name: str | None,
    lang: str,
) -> UserChoices:
    from tessera.tui.state import Session

    reco = recommend(snap, lang=lang)
    if profile_name:
        choices = load_profile(profile_name)
        choices.dry_run = dry_run
        choices.language = lang
        if power:
            choices.power = PowerProfile(power)
        if roles:
            choices.roles = _parse_roles(roles)
        if security:
            sec = SecurityLevel(security)
            choices.security = sec
            choices.toggles = defaults_for(sec)
        if blackarch:
            choices.enable_blackarch = True
        if flatpak:
            choices.enable_flatpak = True
            if ManagerKind.FLATPAK not in choices.extra_managers:
                choices.extra_managers.append(ManagerKind.FLATPAK)
        if packages:
            choices.selected_packages = _parse_csv(packages)
        sess = Session(lang=lang, snapshot=snap, reco=reco, choices=choices)
        sess.ensure_managers()
        if not sess.choices.selected_packages and sess.choices.roles:
            sess.seed_packages()
        return sess.choices

    sec = SecurityLevel(security) if security else reco.security
    extra_mgrs = [ManagerKind.FLATPAK] if flatpak else []
    choices = UserChoices(
        power=PowerProfile(power) if power else reco.power,
        roles=_parse_roles(roles) or list(reco.roles_hint),
        security=sec,
        toggles=defaults_for(sec),
        extra_managers=extra_mgrs,
        enable_blackarch=blackarch,
        enable_flatpak=flatpak,
        dry_run=dry_run,
        language=lang,
    )
    sess = Session(lang=lang, snapshot=snap, reco=reco, choices=choices)
    sess.ensure_managers()
    if packages:
        sess.choices.selected_packages = _parse_csv(packages)
    else:
        sess.seed_packages()
    return sess.choices


@app.callback(invoke_without_command=True)
def _root(
    ctx: typer.Context,
    version: Annotated[bool, typer.Option("--version", "-V", help="Versione")] = False,
    lang: Annotated[str | None, typer.Option("--lang", help="it|en")] = None,
) -> None:
    if version:
        console.print(wordmark(__version__))
        raise typer.Exit(0)
    if ctx.invoked_subcommand is None:
        from tessera.tui.app import TesseraApp

        TesseraApp(lang=detect_lang(lang)).run()


@app.command("detect")
def cmd_detect(
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
) -> None:
    """Scansiona hardware, distro e gestori pacchetti."""
    try:
        snap = collect_snapshot()
    except TesseraError as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(dumps(snap))
        return
    _print_snapshot(snap)


@app.command("recommend")
def cmd_recommend(
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
    lang: Annotated[str | None, typer.Option("--lang", help="it|en")] = None,
) -> None:
    """Profilo energetico e sicurezza deterministici."""
    try:
        snap = collect_snapshot()
        reco = recommend(snap, lang=detect_lang(lang))
    except TesseraError as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(dumps(reco))
        return
    table = Table(title="punteggi profilo", show_header=True, header_style="bold")
    table.add_column("profilo")
    table.add_column("score", justify="right")
    table.add_column("perché")
    for br in reco.scores:
        mark = "► " if br.profile == reco.power else "  "
        table.add_row(mark + br.profile.value, str(br.score), "; ".join(br.reasons[:3]))
    console.print(table)
    console.print(f"sicurezza consigliata: [bold]{reco.security.value}[/]")
    console.print("ruoli suggeriti: " + ", ".join(r.value for r in reco.roles_hint))


@app.command("audit")
def cmd_audit(
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
    lang: Annotated[str | None, typer.Option("--lang", help="it|en")] = None,
) -> None:
    """Audit read-only della postura di sicurezza locale (non modifica nulla)."""
    try:
        snap = collect_snapshot()
        report = audit_host(snap, lang=detect_lang(lang))
    except TesseraError as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(dumps(report))
        return
    color = "green" if report.percent >= 80 else ("yellow" if report.percent >= 55 else "red")
    console.print(
        Panel(
            f"[bold {color}]Grado {report.grade} — {report.percent}% "
            f"({report.score}/{report.max_score})[/]\n"
            f"[dim]{report.hostname} · {report.collected_at}[/]",
            title=f"{STAR_GLYPH} tessera audit",
            border_style=color,
        )
    )
    table = Table(show_header=True, header_style="bold")
    table.add_column("stato")
    table.add_column("controllo")
    table.add_column("dettaglio")
    table.add_column("azione consigliata")
    for chk in report.checks:
        st_color = {
            "pass": "green",
            "warn": "yellow",
            "fail": "red",
            "skip": "dim",
        }.get(chk.status, "white")
        table.add_row(
            f"[{st_color}]{chk.status.upper()}[/]",
            chk.title,
            chk.detail,
            chk.remediation or "—",
        )
    console.print(table)


@app.command("managers")
def cmd_managers(
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
) -> None:
    """Elenca gestori visibili, extra repo attivi e stato dei lock."""
    try:
        snap = collect_snapshot()
    except TesseraError as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(dumps(list(snap.managers)))
        return
    table = Table(title="gestori")
    table.add_column("kind")
    table.add_column("presente")
    table.add_column("nativo")
    table.add_column("helper")
    table.add_column("lock")
    table.add_column("repos")
    for m in snap.managers:
        if not m.present:
            continue
        table.add_row(
            m.kind.value,
            "sì",
            "sì" if m.native else "",
            "sì" if m.helper else "",
            m.lock_reason or "",
            ",".join(m.extra_repos),
        )
    console.print(table)
    console.print(
        "[dim]yay/paru non sono un catalogo completo: wrapper AUR sopra pacman. "
        "I pacchetti cyber extra su Arch stanno in BlackArch o in AUR, non «dentro yay».[/]"
    )


@app.command("plan")
def cmd_plan(
    power: Annotated[str | None, typer.Option("--power")] = None,
    roles: Annotated[str | None, typer.Option("--roles", help="csv: cyber,developer")] = None,
    security: Annotated[str | None, typer.Option("--security")] = None,
    packages: Annotated[str | None, typer.Option("--packages", help="csv: nmap,git,ripgrep")] = None,
    profile: Annotated[str | None, typer.Option("--profile", help="Nome o percorso profilo")] = None,
    blackarch: Annotated[bool, typer.Option("--blackarch", help="Abilita risoluzione BlackArch")] = False,
    flatpak: Annotated[bool, typer.Option("--flatpak", help="Abilita extra Flatpak/Flathub")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run/--live")] = True,
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
    export: Annotated[bool, typer.Option("--export", help="Scrive script in XDG data dir")] = False,
    lang: Annotated[str | None, typer.Option("--lang", help="it|en")] = None,
) -> None:
    """Costruisce il piano senza eseguirlo."""
    try:
        snap = collect_snapshot()
        choices = _build_choices(
            snap,
            power=power,
            roles=roles,
            security=security,
            packages=packages,
            blackarch=blackarch,
            flatpak=flatpak,
            dry_run=dry_run,
            profile_name=profile,
            lang=detect_lang(lang),
        )
        plan = build_plan(snap, choices)
    except (TesseraError, ValueError) as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(plan_json(plan))
        return
    for w in plan.warnings:
        console.print(f"[yellow]![/] {w}")
    table = Table(title=f"piano {plan.journal_id}")
    table.add_column("#", justify="right")
    table.add_column("rischio")
    table.add_column("passo")
    table.add_column("comando")
    for i, s in enumerate(plan.steps, 1):
        table.add_row(str(i), s.risk, s.title, " ".join(s.command[:6]))
    console.print(table)
    if export:
        path = save_plan(plan, dry_run=dry_run)
        console.print(f"script → {path}")


@app.command("apply")
def cmd_apply(
    power: Annotated[str | None, typer.Option("--power")] = None,
    roles: Annotated[str | None, typer.Option("--roles", help="csv: cyber,developer")] = None,
    security: Annotated[str | None, typer.Option("--security")] = None,
    packages: Annotated[str | None, typer.Option("--packages", help="csv: nmap,git")] = None,
    profile: Annotated[str | None, typer.Option("--profile", help="Nome o percorso profilo")] = None,
    blackarch: Annotated[bool, typer.Option("--blackarch")] = False,
    flatpak: Annotated[bool, typer.Option("--flatpak")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run/--live")] = True,
    yes: Annotated[bool, typer.Option("--yes", help="Conferma applicazione live")] = False,
    lang: Annotated[str | None, typer.Option("--lang", help="it|en")] = None,
) -> None:
    """Esegue il piano (default: simulazione)."""
    try:
        snap = collect_snapshot()
        choices = _build_choices(
            snap,
            power=power,
            roles=roles,
            security=security,
            packages=packages,
            blackarch=blackarch,
            flatpak=flatpak,
            dry_run=dry_run,
            profile_name=profile,
            lang=detect_lang(lang),
        )
        plan = build_plan(snap, choices)
        results = apply_plan(plan, dry_run=dry_run, confirm_live=yes or dry_run)
    except (TesseraError, ValueError) as exc:
        _fail(exc)
        return
    for r in results:
        style = "dim" if r.skipped else ("green" if r.ok else "red")
        label = "skip" if r.skipped else ("ok" if r.ok else "fail")
        console.print(f"[{style}]{label}[/] {r.title} [dim]({r.duration_ms}ms)[/]")


@app.command("apply-internal")
def cmd_apply_internal(
    verb: Annotated[str, typer.Argument()],
    extra: Annotated[list[str] | None, typer.Argument()] = None,
    dry_run: Annotated[bool, typer.Option("--dry-run")] = False,
) -> None:
    """Passi di hardening idempotenti (usati dallo script esportato)."""
    try:
        msg = dispatch(verb, extra or [], dry=dry_run)
    except TesseraError as exc:
        _fail(exc)
        return
    console.print(msg)


@app.command("rollback")
def cmd_rollback(
    journal_id: Annotated[str | None, typer.Argument(help="ID journal di backup (opzionale)")] = None,
    list_only: Annotated[bool, typer.Option("--list", help="Elenca i journal ripristinabili")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run/--live")] = True,
    yes: Annotated[bool, typer.Option("--yes", help="Conferma rollback reale")] = False,
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
) -> None:
    """Ripristina file modificati o rimuove i drop-in di hardening gestiti da Tessera."""
    try:
        if list_only:
            journals = list_rollback_journals()
            if json_out:
                _emit_json(dumps(journals))
                return
            if not journals:
                console.print("[dim]Nessun manifest di backup salvato.[/]")
                return
            for jid in journals:
                console.print(f"• {jid}")
            return
        if not dry_run and not yes:
            raise UserAbort(
                "Rollback reale senza conferma: passa --yes dopo aver verificato --dry-run.",
                code="rollback.noconfirm",
            )
        actions = rollback_journal(journal_id, dry=dry_run)
    except TesseraError as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(dumps(actions))
        return
    if not actions:
        console.print("[dim]Nessun file gestito da Tessera da ripristinare.[/]")
        return
    table = Table(title="rollback" + (" (dry-run)" if dry_run else ""))
    table.add_column("azione")
    table.add_column("percorso")
    table.add_column("dettaglio")
    for act in actions:
        color = "green" if act.ok else "red"
        table.add_row(f"[{color}]{act.action}[/]", act.path, act.detail)
    console.print(table)


@app.command("diff")
def cmd_diff(
    before: Annotated[Path, typer.Argument(help="Snapshot JSON precedente")],
    after: Annotated[Path, typer.Argument(help="Snapshot JSON successivo")],
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
) -> None:
    """Confronta due snapshot generati da `tessera detect --json`."""
    try:
        data_a = json.loads(before.read_text(encoding="utf-8"))
        data_b = json.loads(after.read_text(encoding="utf-8"))
        if not isinstance(data_a, dict) or not isinstance(data_b, dict):
            raise ValueError("Entrambi i file devono contenere un oggetto JSON snapshot.")
        result = diff_snapshots(data_a, data_b)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(dumps(result))
        return
    if not result.changes:
        console.print("[green]Nessuna differenza rilevata tra i due snapshot.[/]")
        return
    table = Table(title=f"diff {result.before_host} → {result.after_host}")
    table.add_column("campo")
    table.add_column("prima")
    table.add_column("dopo")
    for ch in result.changes:
        style = "yellow" if ch.severity == "warning" else ""
        table.add_row(f"[{style}]{ch.field}[/]" if style else ch.field, str(ch.before), str(ch.after))
    console.print(table)


@profile_app.command("save")
def cmd_profile_save(
    name: Annotated[str, typer.Argument(help="Nome profilo (es. cyber-dev)")],
    power: Annotated[str | None, typer.Option("--power")] = None,
    roles: Annotated[str | None, typer.Option("--roles", help="csv: cyber,developer")] = None,
    security: Annotated[str | None, typer.Option("--security")] = None,
    packages: Annotated[str | None, typer.Option("--packages", help="csv: nmap,git")] = None,
    blackarch: Annotated[bool, typer.Option("--blackarch")] = False,
    flatpak: Annotated[bool, typer.Option("--flatpak")] = False,
    description: Annotated[str, typer.Option("--description", "-d")] = "",
) -> None:
    """Salva un profilo riutilizzabile in ~/.config/tessera/profiles/."""
    try:
        snap = collect_snapshot()
        choices = _build_choices(
            snap,
            power=power,
            roles=roles,
            security=security,
            packages=packages,
            blackarch=blackarch,
            flatpak=flatpak,
            dry_run=True,
            profile_name=None,
            lang=detect_lang(),
        )
        dest = save_profile(name, choices, description=description)
    except (TesseraError, ValueError) as exc:
        _fail(exc)
        return
    console.print(f"profilo salvato → {dest}")


@profile_app.command("list")
def cmd_profile_list(
    json_out: Annotated[bool, typer.Option("--json", help="JSON puro sullo stdout")] = False,
) -> None:
    """Elenca i profili salvati."""
    names = list_profiles()
    if json_out:
        _emit_json(dumps(names))
        return
    if not names:
        console.print("[dim]Nessun profilo salvato.[/]")
        return
    for item in names:
        console.print(f"• {item}  [dim]{profile_path(item)}[/]")


@profile_app.command("show")
def cmd_profile_show(
    name: Annotated[str, typer.Argument(help="Nome profilo")],
) -> None:
    """Stampa il JSON di un profilo salvato."""
    try:
        choices = load_profile(name)
    except TesseraError as exc:
        _fail(exc)
        return
    _emit_json(dumps(choices))


def _print_snapshot(snap: HardwareSnapshot) -> None:
    head = Text()
    head.append(snap.hostname + "\n", style="bold cyan")
    head.append(f"{snap.distro.pretty} · {snap.chassis.value} · {snap.cpu.arch}\n", style="dim")
    console.print(Panel(head, title=f"{STAR_GLYPH} tessera detect", border_style="cyan"))
    t = Table(show_header=False)
    t.add_row("cpu", f"{snap.cpu.model} ({snap.cpu.cores_physical}c/{snap.cpu.cores_logical}t)")
    t.add_row("ram", f"{snap.memory.total_gib:.1f} GiB")
    t.add_row(
        "gpu",
        ", ".join(f"{g.vendor} {g.name}" for g in snap.gpu.devices) or "—",
    )
    t.add_row(
        "dischi",
        ", ".join(d.name for d in snap.storage.devices) or "—",
    )
    t.add_row("luks root", "sì" if snap.storage.root_encrypted else "no")
    t.add_row(
        "batteria",
        f"{snap.battery.capacity_percent}%" if snap.battery.present else "no",
    )
    console.print(t)
    if snap.notes:
        console.print("[yellow]note[/]")
        for n in snap.notes[:15]:
            console.print(f"  • {n.message}")


def main() -> None:
    try:
        app()
    except KeyboardInterrupt:
        console.print("\n[dim]interrotto[/]")
        sys.exit(130)


if __name__ == "__main__":
    main()
