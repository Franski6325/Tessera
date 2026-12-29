"""In-process translations. Follows LANG/TESSERA_LANG with complete Italian and English copy."""

from __future__ import annotations

import os
from collections.abc import Mapping

IT: dict[str, str] = {
    "app.title": "Tessera",
    "app.tagline": "Profila l'hardware. Scegli ruoli. Rafforza il sistema.",
    "app.subtitle": "mosaico tastiera-first",
    "app.banner_sub": "mosaico del tuo linux",
    "app.legal": (
        "Tessera configura SOLO questa macchina, con strumenti dei repository ufficiali "
        "o AUR/Flathub scelti da te. Uso cyber: esclusivamente su sistemi e reti per cui "
        "hai autorizzazione scritta. Nessun exploit, nessun accesso non autorizzato."
    ),
    "nav.welcome": "ingresso",
    "nav.hardware": "hardware",
    "nav.power": "profilo",
    "nav.roles": "ruoli",
    "nav.security": "sicurezza",
    "nav.packages": "strumenti",
    "nav.managers": "gestori",
    "nav.review": "revisione",
    "nav.apply": "applica",
    "welcome.body": (
        "[#d7e0ea]Tessera legge l'hardware di [bold]questa[/] macchina, calcola un audit "
        "di sicurezza read-only, propone un profilo energetico deterministico e ti fa scegliere "
        "ruoli combinabili (cyber di laboratorio, sviluppo, ops, dati, creativo, quotidiano, "
        "privacy, server).\n\n"
        "La sicurezza è a livelli, tutti [bold]modificabili[/] e con rollback dei drop-in: "
        "firewall, sysctl, politica password, cifratura [italic]verificata ma mai imposta "
        "formattando un disco in uso[/].\n\n"
        "[#e2b36a]Uso cyber: solo su sistemi e reti per cui hai autorizzazione scritta. "
        "Nessun exploit è incluso, nessun accesso non autorizzato.[/]\n\n"
        "[dim]Invio o [bold]n[/] per scansionare. Funziona su Debian, Ubuntu, Kali, Arch, "
        "EndeavourOS, Fedora, openSUSE, Alpine, Void e famiglie vicine.[/]"
    ),
    "welcome.continue": "scansiona hardware",
    "welcome.quit": "esci",
    "status.waiting": "in attesa della scansione",
    "rail.help": "ctrl+p cmd\n? aiuto\nn/p passi",
    "hw.scanning": "lettura di /sys, /proc, os-release e audit postura…",
    "hw.none": "nessuna scansione. premi n oppure il pulsante.",
    "hw.scan_btn": "scansiona",
    "hw.audit_hdr": "audit postura",
    "power.title": "profilo energetico",
    "power.reco": "consiglio deterministico: {profile}",
    "roles.title": "ruoli combinabili",
    "roles.desc": (
        "Spunta tutte le vite che questa macchina deve fare. "
        "cyber + developer è una workstation da lab perfettamente lecita sulla [bold]tua[/] rete."
    ),
    "role.cyber": "cyber — lab autorizzato, pentest, forensics, blue/red team",
    "role.developer": "developer — compilatori, git, container, linguaggi",
    "role.ops": "ops / sre — ansible, kubectl, firewall, audit",
    "role.data": "dati — jupyter, numpy, R",
    "role.creative": "creativo — gimp, obs, blender, kdenlive",
    "role.daily": "quotidiano — browser, vlc, snapshot, password manager",
    "role.privacy": "privacy — firejail, tor launcher, unbound, MAC random",
    "role.server": "server — sshd opzionale, cron, headless",
    "sec.title": "livello di sicurezza",
    "sec.reco": "consiglio: {level}",
    "sec.sub": "— ogni controllo è modificabile. LUKS non formatta mai un disco già in uso.",
    "sec.relaxed": "rilassato — cofanetto password, poco altro",
    "sec.standard": "standard — firewall, aggiornamenti, pwquality, MAC wifi",
    "sec.hardened": "rafforzato — + sysctl, apparmor, auditd, ssh ristretto",
    "sec.fortress": "fortezza — + usbguard, /tmp tmpfs, firejail, deny default totale",
    "sec.custom": "personalizzato — parti dal rafforzato e spunta a mano",
    "pkg.title": "strumenti per {roles}",
    "pkg.none": "nessun ruolo: torna indietro e scegline almeno uno.",
    "pkg.desc": (
        "{count} voci di catalogo ({selected} selezionate). I pesanti sono auto-esclusi "
        "sotto gli 8 GiB. Solo repository ufficiali / AUR / Flathub / pipx."
    ),
    "pkg.filter_placeholder": "filtra strumenti per nome o descrizione…",
    "pkg.btn_recommended": "consigliati",
    "pkg.btn_all": "tutti",
    "pkg.btn_none": "nessuno",
    "pkg.badge_installed": "installato",
    "pkg.badge_heavy": "pesante",
    "pkg.badge_missing": "n/d",
    "mgr.title": "gestori pacchetti",
    "mgr.desc": (
        "yay/paru sono helper AUR: non sostituiscono pacman e non «hanno tutti» i pacchetti "
        "cyber/developer. Dipendono da extra/multilib, da BlackArch (opt-in) e da ciò che esiste "
        "in AUR. Se un tool manca, Tessera propone helper diversi o Flatpak [bold]senza toccare[/] "
        "i programmi già installati."
    ),
    "mgr.primary_prefix": "primario: {kind}",
    "mgr.opt_blackarch": "abilita extra BlackArch (solo Arch, strap ufficiale verificato)",
    "mgr.opt_flatpak": "usa Flatpak/Flathub come extra (non rimuove nulla)",
    "mgr.opt_pipx": "usa pipx come extra per tool Python isolati",
    "mgr.ret_yay": "dismetti yay (i pacchetti AUR restano in pacman; non usa -Rns)",
    "mgr.ret_paru": "dismetti paru (stesso trattamento: solo l'helper, non le app)",
    "mgr.ret_nala": "dismetti nala (apt resta, i .deb restano)",
    "review.title": "revisione piano",
    "review.no_warn": "nessun warning",
    "review.dry_label": "dry-run (nessuna modifica reale) — lascia acceso finché non sei sicuro",
    "review.export": "esporta script",
    "apply.title": "applica",
    "apply.desc": (
        "Il default è la [bold]simulazione[/]. L'esecuzione reale richiede conferma esplicita "
        "e, per i passi privileged, sudo/root. Ogni modifica di hardening crea un backup per "
        "`tessera rollback`.\n"
        "[dim]Journal: ~/.local/state/tessera/journal · Piani: ~/.local/share/tessera/plans.[/]"
    ),
    "apply.btn_dry": "simula",
    "apply.btn_live": "applica sul serio",
    "apply.btn_cancel": "interrompi",
    "apply.btn_export": "esporta script",
    "apply.running": "esecuzione in corso…",
    "apply.already_running": "un'esecuzione è già attiva",
    "confirm.live_title": "Conferma esecuzione reale",
    "confirm.live_body": (
        "Stai per applicare [bold]{total}[/] passi reali su [bold]{host}[/] "
        "([bold #e2b36a]{privileged}[/] con privilegi elevati).\n"
        "{high_risk}\n"
        "Ogni file /etc gestito da Tessera viene salvato in backup per `tessera rollback`.\n"
        "Vuoi procedere?"
    ),
    "confirm.high_risk_hdr": "Passi ad alto rischio:\n{items}",
    "confirm.no_high_risk": "Nessun passo classificato ad alto rischio.",
    "confirm.proceed": "conferma e applica",
    "confirm.cancel": "annulla",
    "confirm.quit_title": "Applicazione in corso",
    "confirm.quit_body": "Un'esecuzione è in corso. Vuoi interrompere e uscire?",
    "confirm.quit_yes": "interrompi ed esci",
    "confirm.quit_no": "continua",
    "palette.title": "comandi",
    "palette.placeholder": "filtra…",
    "help.title": "tasti",
    "help.body": (
        "[bold #e2b36a]tasti[/]\n\n"
        "[bold]j / k[/]  o frecce     sposta selezione / scorre\n"
        "[bold]tab[/]                 cambia pannello\n"
        "[bold]enter / spazio[/]      conferma / toggle\n"
        "[bold]n / p[/]               passo successivo / precedente\n"
        "[bold]ctrl+p[/]              palette comandi\n"
        "[bold]r[/]                   ri-scansiona hardware e audit\n"
        "[bold]?[/]                   questo aiuto\n"
        "[bold]q[/]                   esci (chiede conferma se applica è in corso)\n\n"
        "[dim]TUI originale MIT. Nessun codice copiato da altri prodotti.[/]"
    ),
    "notify.scan_first": "esegui prima la scansione",
    "notify.lang_changed": "lingua → {lang}",
    "notify.exported": "piano esportato → {path}",
    "notify.done_dry": "simulati {count} passi",
    "notify.done_live": "eseguiti {count} passi",
    "notify.cancelling": "richiesta interruzione dopo il passo corrente…",
}

EN: dict[str, str] = {
    "app.title": "Tessera",
    "app.tagline": "Profile the hardware. Pick roles. Harden the system.",
    "app.subtitle": "keyboard-first mosaic",
    "app.banner_sub": "mosaic of your linux",
    "app.legal": (
        "Tessera configures THIS machine only, using official repositories or AUR/Flathub "
        "packages you select. Cyber tooling is for systems and networks you are written-authorized "
        "to test. No exploits, no unauthorized access."
    ),
    "nav.welcome": "welcome",
    "nav.hardware": "hardware",
    "nav.power": "profile",
    "nav.roles": "roles",
    "nav.security": "security",
    "nav.packages": "tools",
    "nav.managers": "managers",
    "nav.review": "review",
    "nav.apply": "apply",
    "welcome.body": (
        "[#d7e0ea]Tessera reads [bold]this[/] machine's hardware, runs a read-only security "
        "posture audit, computes a deterministic power profile, and lets you combine roles "
        "(authorized cyber lab, developer, ops, data, creative, daily, privacy, server).\n\n"
        "Security is tiered, fully [bold]editable[/], and drop-in reversible via rollback: "
        "firewall, sysctl, password policy, and disk encryption [italic]checked but never "
        "forced by formatting an in-use disk[/].\n\n"
        "[#e2b36a]Cyber role: strictly for systems and networks with written authorization. "
        "No custom exploits included, no unauthorized access.[/]\n\n"
        "[dim]Press Enter or [bold]n[/] to scan. Works on Debian, Ubuntu, Kali, Arch, "
        "EndeavourOS, Fedora, openSUSE, Alpine, Void, and related families.[/]"
    ),
    "welcome.continue": "scan hardware",
    "welcome.quit": "quit",
    "status.waiting": "waiting for scan",
    "rail.help": "ctrl+p cmd\n? help\nn/p steps",
    "hw.scanning": "reading /sys, /proc, os-release and running posture audit…",
    "hw.none": "no scan yet. press n or click scan.",
    "hw.scan_btn": "scan",
    "hw.audit_hdr": "security posture",
    "power.title": "power profile",
    "power.reco": "deterministic recommendation: {profile}",
    "roles.title": "combinable roles",
    "roles.desc": (
        "Check every role this workstation serves. "
        "cyber + developer is a first-class authorized lab setup on [bold]your[/] network."
    ),
    "role.cyber": "cyber — authorized lab, pentest, forensics, blue/red team",
    "role.developer": "developer — compilers, git, containers, languages",
    "role.ops": "ops / sre — ansible, kubectl, firewall, audit",
    "role.data": "data — jupyter, numpy, R",
    "role.creative": "creative — gimp, obs, blender, kdenlive",
    "role.daily": "daily — browser, vlc, snapshots, password manager",
    "role.privacy": "privacy — firejail, tor launcher, unbound, MAC randomization",
    "role.server": "server — optional sshd, cron, headless",
    "sec.title": "security level",
    "sec.reco": "recommended: {level}",
    "sec.sub": "— every control is editable. LUKS never formats an in-use disk.",
    "sec.relaxed": "relaxed — password vault, minimal hardening",
    "sec.standard": "standard — firewall, security updates, pwquality, Wi-Fi MAC",
    "sec.hardened": "hardened — + sysctl, apparmor, auditd, locked-down ssh",
    "sec.fortress": "fortress — + usbguard, /tmp tmpfs, firejail, strict deny default",
    "sec.custom": "custom — start from hardened and toggle individually",
    "pkg.title": "tools for {roles}",
    "pkg.none": "no roles selected: go back and pick at least one.",
    "pkg.desc": (
        "{count} catalog entries ({selected} selected). Heavy tools are auto-excluded "
        "below 8 GiB RAM. Official repositories / AUR / Flathub / pipx only."
    ),
    "pkg.filter_placeholder": "filter tools by name or summary…",
    "pkg.btn_recommended": "recommended",
    "pkg.btn_all": "all",
    "pkg.btn_none": "none",
    "pkg.badge_installed": "installed",
    "pkg.badge_heavy": "heavy",
    "pkg.badge_missing": "n/a",
    "mgr.title": "package managers",
    "mgr.desc": (
        "yay/paru are AUR helpers: they wrap pacman and do not contain 'every' cyber/developer "
        "package. Availability depends on extra/multilib, opt-in BlackArch, and AUR. "
        "Tessera can add helpers or Flatpak [bold]without touching[/] already installed apps."
    ),
    "mgr.primary_prefix": "primary: {kind}",
    "mgr.opt_blackarch": "enable BlackArch extra (Arch only, official verified strap)",
    "mgr.opt_flatpak": "use Flatpak/Flathub as extra (removes nothing)",
    "mgr.opt_pipx": "use pipx as extra for isolated Python tools",
    "mgr.ret_yay": "retire yay (AUR packages remain in pacman; never uses -Rns)",
    "mgr.ret_paru": "retire paru (helper only, installed apps stay)",
    "mgr.ret_nala": "retire nala (apt remains, .deb packages stay)",
    "review.title": "plan review",
    "review.no_warn": "no warnings",
    "review.dry_label": "dry-run (no host changes) — keep enabled until ready",
    "review.export": "export script",
    "apply.title": "apply",
    "apply.desc": (
        "Default mode is [bold]dry-run[/]. Live execution requires explicit confirmation "
        "and sudo/root for privileged steps. Every hardening file is backed up for "
        "`tessera rollback`.\n"
        "[dim]Journal: ~/.local/state/tessera/journal · Plans: ~/.local/share/tessera/plans.[/]"
    ),
    "apply.btn_dry": "dry run",
    "apply.btn_live": "apply live",
    "apply.btn_cancel": "cancel",
    "apply.btn_export": "export script",
    "apply.running": "running…",
    "apply.already_running": "an apply run is already active",
    "confirm.live_title": "Confirm live execution",
    "confirm.live_body": (
        "You are about to run [bold]{total}[/] live steps on [bold]{host}[/] "
        "([bold #e2b36a]{privileged}[/] privileged).\n"
        "{high_risk}\n"
        "Every Tessera-managed /etc file is backed up for `tessera rollback`.\n"
        "Do you want to proceed?"
    ),
    "confirm.high_risk_hdr": "High-risk steps:\n{items}",
    "confirm.no_high_risk": "No steps classified as high risk.",
    "confirm.proceed": "confirm and apply",
    "confirm.cancel": "cancel",
    "confirm.quit_title": "Apply in progress",
    "confirm.quit_body": "An apply job is currently running. Cancel and quit?",
    "confirm.quit_yes": "cancel and quit",
    "confirm.quit_no": "keep running",
    "palette.title": "commands",
    "palette.placeholder": "filter…",
    "help.title": "keys",
    "help.body": (
        "[bold #e2b36a]keys[/]\n\n"
        "[bold]j / k[/]  or arrows    move selection / scroll\n"
        "[bold]tab[/]                 switch pane\n"
        "[bold]enter / space[/]       confirm / toggle\n"
        "[bold]n / p[/]               next / previous step\n"
        "[bold]ctrl+p[/]              command palette\n"
        "[bold]r[/]                   rescan hardware & audit\n"
        "[bold]?[/]                   this help\n"
        "[bold]q[/]                   quit (confirms if apply is running)\n\n"
        "[dim]Original MIT TUI. Zero code copied from other products.[/]"
    ),
    "notify.scan_first": "run hardware scan first",
    "notify.lang_changed": "language → {lang}",
    "notify.exported": "plan exported → {path}",
    "notify.done_dry": "simulated {count} steps",
    "notify.done_live": "executed {count} steps",
    "notify.cancelling": "cancellation requested after current step…",
}

_TABLES: dict[str, Mapping[str, str]] = {"it": IT, "en": EN}


def detect_lang(override: str | None = None) -> str:
    if override in _TABLES:
        return override
    lang = os.environ.get("TESSERA_LANG") or os.environ.get("LANG") or "it"
    lang = lang.lower()
    if lang.startswith("it"):
        return "it"
    return "en"


class I18n:
    def __init__(self, lang: str | None = None) -> None:
        self.lang = detect_lang(lang)

    def set_lang(self, lang: str) -> str:
        self.lang = detect_lang(lang)
        return self.lang

    def t(self, key: str, **kwargs: object) -> str:
        table = _TABLES.get(self.lang, EN)
        raw = table.get(key) or EN.get(key) or key
        if kwargs:
            try:
                return raw.format(**kwargs)
            except (KeyError, IndexError, ValueError):
                return raw
        return raw
