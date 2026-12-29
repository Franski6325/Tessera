# Tessera

TUI e CLI originali per **profilare l’hardware** di una macchina Linux open source, **eseguire un audit di sicurezza read-only**, **scegliere ruoli combinabili**, **applicare hardening reversibile con rollback** e **installare solo gli strumenti che vuoi** — tramite il gestore pacchetti della tua distro.

Tessera è 100% originale (licenza MIT). La navigazione è tastiera-first (`j`/`k`, `tab`, palette `ctrl+p`, passi `n`/`p`), con chrome a mosaico pensato per sessioni lunghe e cambio lingua live IT/EN. Non è un fork e non contiene codice copiato da altri prodotti.

Funziona su **EndeavourOS, Arch, Ubuntu, Debian, Kali, Fedora, RHEL/Rocky/Alma, openSUSE, Alpine, Void, Gentoo, NixOS** e famiglie vicine. Dove un nodo `/sys` manca (VM, container, live USB, permessi DMI) il probe continua e annota il buco invece di crashare.

## Cosa fa

1. **Hardware** — CPU (inclusa topologia hybrid P/E via sysfs), RAM, GPU (PCI/DRM con risoluzione nomi da `pci.ids` locale e distinzione accurata iGPU/dGPU), dischi e LUKS root reale, rete (IPv6 normalizzato senza duplicati), batteria (filtra periferiche HID come mouse wireless), DMI/devicetree, USB, audio, termiche, virtualizzazione/container/WSL/live.
2. **Audit di postura sicurezza (read-only)** — `tessera audit` assegna un punteggio 0–100 (grado `A+`–`F`) verificando LUKS, firewall attivo, AppArmor/SELinux, sysctl kernel/rete/fs, configurazione SSH e igiene locale, senza modificare nulla.
3. **Profilo energetico deterministico** — stesso snapshot ⇒ stessa raccomandazione: `performance`, `balanced`, `battery`, `quiet`, `server`. Abilita anche i servizi reali (`tlp`, `tuned`, `thermald`, SATA ALPM) invece di soli suggerimenti.
4. **Ruoli combinabili** — `cyber` (lab autorizzato), `developer`, `ops`, `data`, `creative`, `daily`, `privacy`, `server`. `cyber + developer` è una scelta di primo livello.
5. **Sicurezza a livelli**, tutti modificabili e con **backup + rollback**:
   - *rilassato* · *standard* · *rafforzato* · *fortezza* · *personalizzato*
   - firewall (`ufw` / `firewalld` / `nft`, validato con `nft -c -f` e preservando il forwarding Docker/CNI/libvirt)
   - sysctl di hardening, AppArmor (non tocca SELinux enforcing), fail2ban con drop-in `90-tessera-sshd.local`
   - politica password PAM (`pwquality`), KeePassXC/pass (Tessera **non** vede i segreti)
   - SSH ristretto **solo se** esiste un `authorized_keys` valido (controllando anche `$SUDO_USER`) e dopo verifica `sshd -t`
   - USBGuard in fortezza con permessi `0600` e blocco di sicurezza se la policy generata è vuota (evita lockout tastiera/mouse)
   - `/tmp` su `tmpfs` tramite `tmp.mount` systemd o `/etc/fstab` idempotente
   - **LUKS: verifica, non formatta**. Cifrare un root già in uso è un migrate manuale; Tessera lo spiega e si ferma.
6. **Catalogo strumenti e gestori pacchetti** — filtrabile in tempo reale nella TUI, con badge di stato (`[installato]`, `[AUR]`, `[BlackArch]`, `[Flatpak]`, `[pesante]`, `[n/d]`). Previene partial upgrade su Arch (`pacman -Syu` atomico), esegue `yay`/`paru`/`pipx` come utente non-root (`$SUDO_USER`), e dismette solo l’helper (`pacman -R`, mai `-Rns`).
7. **Profili riutilizzabili & Diff** — salva blueprint in `~/.config/tessera/profiles/*.json` (`tessera profile save`) e confronta due snapshot hardware (`tessera diff old.json new.json`).

## Legalità e Sicurezza

Il ruolo **cyber** installa strumenti da repository ufficiali (`nmap`, `wireshark`, `sqlmap`, `hashcat`, …) pensati esclusivamente per **laboratori e perimetri con autorizzazione scritta**. Usarli contro sistemi o reti senza permesso è illecito. Tessera non include exploit, non invia telemetria e non scarica script non verificati (`curl | sh`). Vedi [SECURITY.md](SECURITY.md).

## Installazione

Richiede **Python 3.11+**.

```bash
git clone https://github.com/Franski6325/Tessera.git
cd Tessera

# Con uv (consigliato)
uv sync --extra dev
uv run tessera

# Oppure con venv standard
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
tessera
```

Su **EndeavourOS / Arch**:

```bash
sudo pacman -S --needed python git
```

## Uso

```bash
tessera                                                # Avvia la TUI interattiva
tessera --lang en                                      # Avvia la TUI in inglese
tessera detect                                         # Hardware in tabella
tessera detect --json | jq .                           # JSON puro su stdout
tessera audit                                          # Audit postura sicurezza (read-only)
tessera audit --json                                   # Audit in JSON
tessera recommend                                      # Profilo energetico/sicurezza consigliato
tessera managers                                       # Gestori, repo attivi e lock
tessera plan --roles cyber,developer --security hardened --export
tessera apply --roles cyber,developer --dry-run        # Simulazione (default)
sudo tessera apply --roles cyber,developer --live --yes
tessera rollback --list                                # Elenca backup dei drop-in Tessera
tessera rollback --dry-run                             # Anteprima rollback file di hardening
sudo tessera rollback --live --yes                     # Ripristina backup / rimuove drop-in
tessera profile save cyber-dev --roles cyber,developer --security hardened
tessera plan --profile cyber-dev                       # Usa un profilo salvato
tessera diff before.json after.json                    # Confronta due snapshot hardware
```

**Tasti TUI**: `n`/`p` passi · `j`/`k` selezione · `enter`/`spazio` conferma/toggle · `tab` pannelli · `ctrl+p` comandi (incluso cambio lingua live `lang:it`/`lang:en`) · `r` ri-scan · `?` aiuto · `q` esci.

Percorsi XDG:
- Profili: `~/.config/tessera/profiles/`
- Piani esportati (script bash `shlex.quote` + JSON): `~/.local/share/tessera/plans/`
- Journal ed eventuali backup per rollback: `~/.local/state/tessera/journal/` e `~/.local/state/tessera/backups/`

## Test e qualità del codice

```bash
uv run --extra dev pytest -v
ruff check src tests scripts
uv run --extra dev mypy src
```

## Architettura

```text
src/tessera/
  detect/     probe /sys /proc os-release pci.ids (errori isolati)
  engine/     scoring deterministico, audit postura read-only, diff snapshot
  catalog/    ruoli, pacchetti per distro, controlli di sicurezza e potenza
  pkg/        risoluzione gestore, query installed multi-manager, retire helper
  apply/      planner (shlex-safe), mutazioni atomiche + backup/rollback, journal
  profiles.py profili workstation JSON validati
  tui/        chrome a mosaico, styles.tcss, modali di conferma, worker async
  cli.py      Typer CLI + output JSON puro
```

Licenza **MIT** — vedi [LICENSE](LICENSE).
