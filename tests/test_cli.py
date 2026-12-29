import json

from typer.testing import CliRunner

from tessera.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "tessera" in result.stdout.lower()


def test_detect_runs_and_json_is_valid():
    result = runner.invoke(app, ["detect"])
    assert result.exit_code == 0
    assert "cpu" in result.stdout.lower()

    res_json = runner.invoke(app, ["detect", "--json"])
    assert res_json.exit_code == 0
    parsed = json.loads(res_json.stdout)
    assert "hostname" in parsed
    assert "cpu" in parsed
    assert "managers" in parsed


def test_recommend_and_audit_json():
    rec = runner.invoke(app, ["recommend", "--json"])
    assert rec.exit_code == 0
    parsed_rec = json.loads(rec.stdout)
    assert "power" in parsed_rec

    aud = runner.invoke(app, ["audit", "--json", "--lang", "en"])
    assert aud.exit_code == 0
    parsed_aud = json.loads(aud.stdout)
    assert "grade" in parsed_aud
    assert "checks" in parsed_aud


def test_plan_json_and_invalid_option_exits_cleanly():
    res = runner.invoke(app, ["plan", "--roles", "developer", "--security", "standard", "--json"])
    assert res.exit_code == 0
    parsed = json.loads(res.stdout)
    assert "steps" in parsed

    bad = runner.invoke(app, ["apply", "--power", "nonexistent", "--dry-run"])
    assert bad.exit_code == 1


def test_profile_cli_and_diff_and_rollback(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))

    save = runner.invoke(
        app,
        ["profile", "save", "dev-box", "--roles", "developer", "--packages", "git,jq"],
    )
    assert save.exit_code == 0

    lst = runner.invoke(app, ["profile", "list", "--json"])
    assert lst.exit_code == 0
    assert json.loads(lst.stdout) == ["dev-box"]

    show = runner.invoke(app, ["profile", "show", "dev-box"])
    assert show.exit_code == 0
    assert json.loads(show.stdout)["selected_packages"] == ["git", "jq"]

    plan = runner.invoke(app, ["plan", "--profile", "dev-box", "--json"])
    assert plan.exit_code == 0
    assert "steps" in json.loads(plan.stdout)

    # Diff two snapshots
    snap_out = runner.invoke(app, ["detect", "--json"]).stdout
    f1 = tmp_path / "s1.json"
    f2 = tmp_path / "s2.json"
    data = json.loads(snap_out)
    f1.write_text(json.dumps(data), encoding="utf-8")
    data2 = {**data, "hostname": "changed-host"}
    f2.write_text(json.dumps(data2), encoding="utf-8")
    diff_res = runner.invoke(app, ["diff", str(f1), str(f2), "--json"])
    assert diff_res.exit_code == 0
    diff_data = json.loads(diff_res.stdout)
    assert any(c["field"] == "hostname" for c in diff_data["changes"])

    # Rollback dry-run & list
    rb_list = runner.invoke(app, ["rollback", "--list", "--json"])
    assert rb_list.exit_code == 0
    assert json.loads(rb_list.stdout) == []
