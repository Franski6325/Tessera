from tessera.detect._io import redact_serial
from tessera.detect.battery import detect_battery
from tessera.detect.distro import _family, _parse_os_release
from tessera.detect.gpu import _is_discrete, _lookup_pci_name
from tessera.detect.managers import _pacman_section_enabled
from tessera.detect.network import _normalize_v6
from tessera.detect.storage import _root_on_crypt
from tessera.i18n import I18n, detect_lang
from tessera.models import DistroFamily


def test_os_release_endeavouros():
    parsed = _parse_os_release(
        'NAME="EndeavourOS"\nID=endeavouros\nID_LIKE=arch\nPRETTY_NAME="EndeavourOS"\n'
    )
    assert parsed["ID"] == "endeavouros"
    fam = _family(parsed["ID"], ("arch",))
    assert fam == DistroFamily.ARCH


def test_kali_family():
    assert _family("kali", ("debian",)) == DistroFamily.KALI


def test_ubuntu_like():
    assert _family("linuxmint", ("ubuntu", "debian")) == DistroFamily.UBUNTU


def test_redact_serial():
    assert redact_serial("ABC123XYZ") == "AB…YZ"
    assert redact_serial("None") is None
    assert redact_serial("") is None


def test_lang_from_env(monkeypatch):
    monkeypatch.setenv("LANG", "en_US.UTF-8")
    monkeypatch.delenv("TESSERA_LANG", raising=False)
    assert detect_lang() == "en"
    monkeypatch.setenv("LANG", "it_IT.UTF-8")
    assert detect_lang() == "it"


def test_i18n_fallback():
    i = I18n("it")
    assert "Tessera" in i.t("app.title")
    assert i.t("does.not.exist") == "does.not.exist"


def test_battery_ignores_peripheral_hid_devices(tmp_path):
    mouse = tmp_path / "hidpp_battery_0"
    mouse.mkdir()
    (mouse / "type").write_text("Battery\n")
    (mouse / "scope").write_text("Device\n")
    (mouse / "capacity").write_text("85\n")
    info = detect_battery(base=tmp_path)
    assert info.present is False


def test_battery_aggregates_dual_system_batteries(tmp_path):
    for name, full, now, status in (("BAT0", 40000, 20000, "Discharging"), ("BAT1", 40000, 40000, "Full")):
        b = tmp_path / name
        b.mkdir()
        (b / "type").write_text("Battery\n")
        (b / "scope").write_text("System\n")
        (b / "energy_full").write_text(f"{full}\n")
        (b / "energy_now").write_text(f"{now}\n")
        (b / "status").write_text(f"{status}\n")
    info = detect_battery(base=tmp_path)
    assert info.present is True
    assert info.name == "BAT0+BAT1"
    assert info.capacity_percent == 75
    assert info.status == "Discharging"


def test_pacman_section_enabled_ignores_commented_sections():
    conf = "#[blackarch]\n#Include = /etc/pacman.d/blackarch\n[extra]\n#[multilib]\n"
    assert _pacman_section_enabled(conf, "extra") is True
    assert _pacman_section_enabled(conf, "blackarch") is False
    assert _pacman_section_enabled(conf, "multilib") is False


def test_ipv6_normalization_dedupes_expanded_and_compressed():
    assert _normalize_v6("fe80:0000:0000:0000:0000:0000:0000:0001") == "fe80::1"
    assert _normalize_v6("fe80::1/64") == "fe80::1/64"


def test_pci_ids_lookup_and_amd_igpu_classification(tmp_path):
    pci_ids = tmp_path / "pci.ids"
    pci_ids.write_text(
        "# sample\n"
        "1002  Advanced Micro Devices, Inc. [AMD/ATI]\n"
        "\t15bf  Phoenix1\n"
        "\t744c  Navi 31 [Radeon RX 7900 XT/7900 XTX]\n"
        "10de  NVIDIA Corporation\n"
        "\t2704  AD103 [GeForce RTX 4080]\n"
    )
    assert _lookup_pci_name("0x1002", "0x15bf", pci_ids) == "Phoenix1"
    assert _lookup_pci_name("0x10de", "0x2704", pci_ids) == "AD103 [GeForce RTX 4080]"
    assert _is_discrete("Phoenix1 (amdgpu)", "AMD", "0x030000", boot_vga=1) is False
    assert _is_discrete("Navi 31 [Radeon RX 7900 XT] (amdgpu)", "AMD", "0x030000", boot_vga=0) is True


def test_root_on_crypt_handles_lvm_on_luks_and_plain_root(tmp_path):
    # Plain root /dev/nvme0n1p2 must NOT be marked encrypted
    assert _root_on_crypt(mounts_text="/dev/nvme0n1p2 / ext4 rw 0 0\n", sys_block=tmp_path) is False

    # LVM-on-LUKS: dm-1 (root) -> slave dm-0 with CRYPT-LUKS2 uuid
    (tmp_path / "dm-1" / "slaves" / "dm-0").mkdir(parents=True)
    (tmp_path / "dm-0" / "dm").mkdir(parents=True)
    (tmp_path / "dm-0" / "dm" / "uuid").write_text("CRYPT-LUKS2-123456\n")
    assert _root_on_crypt(mounts_text="/dev/dm-1 / ext4 rw 0 0\n", sys_block=tmp_path) is True
