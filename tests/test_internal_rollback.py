import pytest

from tessera.apply import internal
from tessera.exceptions import ApplyError


def test_atomic_write_and_rollback_restore_and_remove(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    existing_cfg = tmp_path / "etc_existing.conf"
    existing_cfg.write_text("original=1\n", encoding="utf-8")
    new_dropin = tmp_path / "90-tessera-dropin.conf"

    jid = "20261229T120000Z"
    internal._write(existing_cfg, "updated=2\n", dry=False, require_root=False, journal_id=jid)
    internal._write(new_dropin, "managed=1\n", dry=False, require_root=False, journal_id=jid)

    assert existing_cfg.read_text(encoding="utf-8") == "updated=2\n"
    assert new_dropin.exists()
    assert jid in internal.list_rollback_journals()

    # Dry-run rollback must leave files untouched
    dry_actions = internal.rollback_journal(jid, dry=True, require_root=False)
    assert len(dry_actions) == 2
    assert existing_cfg.read_text(encoding="utf-8") == "updated=2\n"
    assert new_dropin.exists()

    # Live rollback restores existing file and removes new drop-in
    live_actions = internal.rollback_journal(jid, dry=False, require_root=False)
    assert all(a.ok for a in live_actions)
    assert existing_cfg.read_text(encoding="utf-8") == "original=1\n"
    assert not new_dropin.exists()


def test_ssh_rejects_outbound_pubkey_without_authorized_keys(tmp_path):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("Port 22\n", encoding="utf-8")
    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    # Outbound key ONLY — must NOT allow disabling PasswordAuthentication!
    (ssh_dir / "id_ed25519.pub").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test@host\n")

    with pytest.raises(ApplyError) as ei:
        internal.ssh(dry=True, ssh_dirs=[ssh_dir], sshd_config=cfg)
    assert ei.value.code == "apply.ssh_keys"

    # Once a valid authorized_keys entry exists, dry-run passes
    (ssh_dir / "authorized_keys").write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI test@host\n")
    msg = internal.ssh(dry=True, ssh_dirs=[ssh_dir], sshd_config=cfg)
    assert "DRY write" in msg


def test_usbguard_aborts_on_empty_policy(monkeypatch):
    monkeypatch.setattr(internal, "_need_root", lambda dry: None)
    monkeypatch.setattr(internal, "which", lambda name: "/usr/bin/usbguard" if name == "usbguard" else None)
    monkeypatch.setattr(internal, "try_run", lambda args, **kw: "")

    with pytest.raises(ApplyError) as ei:
        internal.usbguard(dry=False)
    assert ei.value.code == "apply.usbguard_empty"


def test_nftables_template_preserves_forward_traffic():
    assert "hook forward priority 0; policy accept;" in internal.NFT_BASELINE_TEMPLATE
    assert "hook input priority 0; policy drop;" in internal.NFT_BASELINE_TEMPLATE


def test_fail2ban_dry_mentions_dropin():
    msg = internal.fail2ban(dry=True)
    assert "90-tessera-sshd.local" in msg


def test_rollback_rejects_path_traversal():
    with pytest.raises(ApplyError) as ei:
        internal.rollback_journal("../etc", dry=True, require_root=False)
    assert ei.value.code == "rollback.invalid_id"
