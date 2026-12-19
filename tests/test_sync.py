import argparse
import json

import pytest


def settings_from(hc, render, make_config, **crowdsec):
    return json.loads(render("havora.json.j2", make_config(crowdsec)))


def resolver(entry):
    table = {"198.51.100.5:51820": ["198.51.100.5"], "http://tang.example.org": ["203.0.113.30"],
             "backup.example.org": ["203.0.113.50", "2001:db8::50"]}
    return table[entry["value"]]


def test_allowlist_soll(hc, render, make_config):
    settings = settings_from(hc, render, make_config, allowlist=["198.51.100.20", "2001:db8:5::/48"])
    wanted, complete = hc.desired_allowlist(settings, resolver)
    assert complete
    assert sorted(wanted) == sorted([
        "10.77.0.0/24", "10.77.0.10", "10.77.0.20", "192.168.10.0/24", "198.51.100.20", "2001:db8:5::/48",
        "198.51.100.5", "203.0.113.30", "203.0.113.50", "2001:db8::50"])
    assert wanted["10.77.0.0/24"] == "WireGuard-Netz"
    assert wanted["198.51.100.20"] == "crowdsec.allowlist"


def test_allowlist_abgleich(hc, fake_run, render, make_config):
    settings = settings_from(hc, render, make_config)
    fake_run.respond(["cscli", "allowlists", "inspect"], json.dumps(
        {"name": "havora", "items": [{"value": "10.77.0.0/24"}, {"value": "198.51.100.99"}]}))
    assert hc.sync_allowlist(settings, resolver)
    added = [c[4] for c in fake_run.commands("cscli", "allowlists", "add")]
    assert "10.77.0.0/24" not in added and "10.77.0.10" in added
    assert fake_run.commands("cscli", "allowlists", "remove") == [["cscli", "allowlists", "remove", "havora", "198.51.100.99"]]
    assert fake_run.commands("cscli", "allowlists", "create") == []


def test_allowlist_neu_anlegen(hc, fake_run, render, make_config):
    fake_run.respond(["cscli", "allowlists", "inspect"], rc=1)
    hc.sync_allowlist(settings_from(hc, render, make_config), resolver)
    assert fake_run.commands("cscli", "allowlists", "create")


def test_allowlist_name_nicht_aufloesbar_entfernt_nichts(hc, fake_run, render, make_config):
    def broken(entry):
        raise hc.Error("nicht auflösbar")
    fake_run.respond(["cscli", "allowlists", "inspect"], json.dumps({"items": [{"value": "203.0.113.30"}]}))
    hc.sync_allowlist(settings_from(hc, render, make_config), broken)
    assert fake_run.commands("cscli", "allowlists", "remove") == []


def test_aufloesen_ohne_dns(hc):
    assert hc.resolve({"value": "198.51.100.5:51820", "kind": "endpoint"}) == ["198.51.100.5"]
    assert hc.resolve({"value": "[2001:db8::1]:51820", "kind": "endpoint"}) == ["2001:db8::1"]
    assert hc.resolve({"value": "http://10.91.0.20", "kind": "url"}) == ["10.91.0.20"]


def test_erfassung_aus_cscli_setup_entfernen(hc, tmp_path):
    acquis = tmp_path / "etc/crowdsec/acquis.d"
    acquis.mkdir(parents=True)
    for name in ("setup.linux.yaml", "setup.sshd.yaml", "havora-host.yaml"):
        (acquis / name).write_text("x")
    assert hc.sync_acquisition()
    assert [p.name for p in acquis.iterdir()] == ["havora-host.yaml"]
    assert not hc.sync_acquisition()


def test_central_api_aus_leert_zugangsdaten(hc, fake_run, tmp_path):
    online = tmp_path / "etc/crowdsec/online_api_credentials.yaml"
    online.parent.mkdir(parents=True)
    online.write_text("url: https://api.crowdsec.net/\nlogin: x\npassword: y\n")
    assert hc.sync_central_api({"central_api": False}) is False
    assert online.read_text() == ""
    assert fake_run.calls == []


def test_central_api_an_meldet_nie_selbst_an(hc, fake_run, tmp_path, capsys):
    online = tmp_path / "etc/crowdsec/online_api_credentials.yaml"
    online.parent.mkdir(parents=True)
    online.write_text("")
    assert hc.sync_central_api({"central_api": True}) is False
    assert fake_run.calls == []
    assert "havora-crowdsec enroll" in capsys.readouterr().out


def settings(tmp_path, **values):
    p = tmp_path / "etc/havora/crowdsec/havora.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"central_api": False, "console": False, **values}))


def test_enroll_nur_mit_central_api(hc, fake_run, tmp_path):
    settings(tmp_path)
    with pytest.raises(hc.Error, match="central_api ist false"):
        hc.cmd_enroll(argparse.Namespace(console=None, name=None))
    assert fake_run.calls == []


def test_enroll_console_nur_mit_console(hc, fake_run, tmp_path):
    settings(tmp_path, central_api=True)
    with pytest.raises(hc.Error, match="crowdsec.console"):
        hc.cmd_enroll(argparse.Namespace(console="KEY", name=None))


def test_enroll(hc, fake_run, tmp_path, monkeypatch):
    settings(tmp_path, central_api=True, console=True)
    monkeypatch.setattr(hc, "wait_lapi", lambda timeout=120: None)
    assert hc.cmd_enroll(argparse.Namespace(console="KEY", name="kunde-1")) == 0
    assert fake_run.commands("cscli", "capi", "register")
    assert fake_run.commands("cscli", "console", "enroll", "--name", "kunde-1", "KEY")


def test_maschine(hc, fake_run, tmp_path):
    creds = tmp_path / "etc/crowdsec/local_api_credentials.yaml"
    creds.parent.mkdir(parents=True)
    creds.write_text("url: http://127.0.0.1:8080\nlogin: abc\npassword: x\n")
    fake_run.respond(["cscli", "machines", "list"], json.dumps([{"machineId": "abc"}]))
    assert hc.sync_machine() is True
    assert fake_run.commands("cscli", "machines", "add")[0][3:] == [
        "havora", "--auto", "--force", "-f", "/etc/crowdsec/local_api_credentials.yaml",
        "--url", "http://127.0.0.1:8180"]
    creds.write_text("url: http://127.0.0.1:8180/\nlogin: havora\npassword: x\n")
    fake_run.respond(["cscli", "machines", "list"], json.dumps([{"machineId": "havora"}]))
    assert hc.sync_machine() is False


def test_bouncer_schluessel(hc, fake_run, tmp_path):
    conf = tmp_path / "etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local"
    conf.parent.mkdir(parents=True)
    (tmp_path / "srv/hv/crowdsec").mkdir(parents=True)
    conf.write_text("api_url: http://127.0.0.1:8180/\napi_key: SCHLUESSEL1\n")
    fake_run.respond(["cscli", "bouncers", "list"], "[]")
    assert hc.sync_bouncer() is True
    assert fake_run.commands("cscli", "bouncers", "add") == [["cscli", "bouncers", "add", "havora-firewall", "-k", "SCHLUESSEL1"]]
    fake_run.respond(["cscli", "bouncers", "list"], json.dumps([{"name": "havora-firewall"}]))
    assert hc.sync_bouncer() is False
    # Neuer Schlüssel: alten Eintrag ersetzen
    conf.write_text("api_key: SCHLUESSEL2\n")
    assert hc.sync_bouncer() is True
    assert fake_run.commands("cscli", "bouncers", "delete")
    assert "SCHLUESSEL2" not in (tmp_path / "srv/hv/crowdsec/bouncer.sha256").read_text()


def test_hub_eintraege_der_module(hc, fake_run, tmp_path):
    from conftest import ROOT
    modules = tmp_path / "usr/share/havora/modules/crowdsec/crowdsec"
    modules.mkdir(parents=True)
    (modules / "hub.txt").write_text((ROOT / "module/crowdsec/hub.txt").read_text())
    other = tmp_path / "usr/share/havora/modules/mail/crowdsec"
    other.mkdir(parents=True)
    (other / "hub.txt").write_text("collections crowdsecurity/linux\nscenarios havora/stalwart-bf\n")
    assert hc.hub_wanted() == [("collections", "crowdsecurity/linux"), ("collections", "crowdsecurity/sshd"),
                               ("scenarios", "havora/stalwart-bf")]
    (tmp_path / "etc/crowdsec/hub").mkdir(parents=True)
    (tmp_path / "etc/crowdsec/hub/.index.json").write_text("{}")
    fake_run.respond(["cscli", "collections", "list"], json.dumps({"collections": [{"name": "crowdsecurity/linux"}]}))
    fake_run.respond(["cscli", "scenarios", "list"], json.dumps({"scenarios": []}))
    assert hc.sync_hub() is True
    assert fake_run.commands("cscli", "collections", "install") == [["cscli", "collections", "install", "crowdsecurity/sshd"]]
    assert fake_run.commands("cscli", "hub", "update") == []


def test_hub_entfernt_abgeloeste(hc, fake_run, tmp_path):
    """remove <typ> <name>: ein Modul ersetzt einen Hub-Eintrag (ab 0.7.0)."""
    ident = tmp_path / "usr/share/havora/modules/identity/crowdsec"
    ident.mkdir(parents=True)
    (ident / "hub.txt").write_text("remove collections LePresidente/authelia\nremove scenarios crowdsecurity/x\n")
    other = tmp_path / "usr/share/havora/modules/mail/crowdsec"
    other.mkdir(parents=True)
    # Wünscht ein anderes Modul den Eintrag, bleibt er
    (other / "hub.txt").write_text("scenarios crowdsecurity/x\n")
    assert hc.hub_entries() == ([("scenarios", "crowdsecurity/x")], [("collections", "LePresidente/authelia")])
    (tmp_path / "etc/crowdsec/hub").mkdir(parents=True)
    (tmp_path / "etc/crowdsec/hub/.index.json").write_text("{}")
    fake_run.respond(["cscli", "collections", "list"], json.dumps({"collections": [{"name": "LePresidente/authelia"}]}))
    fake_run.respond(["cscli", "scenarios", "list"], json.dumps({"scenarios": [{"name": "crowdsecurity/x"}]}))
    assert hc.sync_hub() is True
    assert fake_run.commands("cscli", "collections", "remove") == [["cscli", "collections", "remove", "LePresidente/authelia"]]
    assert fake_run.commands("cscli", "scenarios", "remove") == []
    # Schon entfernt: nichts zu tun
    fake_run.calls.clear()
    fake_run.respond(["cscli", "collections", "list"], json.dumps({"collections": []}))
    assert hc.sync_hub() is False
    assert fake_run.commands("cscli", "collections", "remove") == []


def test_hub_txt_fehlerhaft(hc, tmp_path):
    modules = tmp_path / "usr/share/havora/modules/x/crowdsec"
    modules.mkdir(parents=True)
    (modules / "hub.txt").write_text("crowdsecurity/linux\n")
    with pytest.raises(hc.Error, match="typ"):
        hc.hub_wanted()
    (modules / "hub.txt").write_text("remove crowdsecurity/linux\n")
    with pytest.raises(hc.Error, match="typ"):
        hc.hub_wanted()


def _hub_fail(hc, monkeypatch, messages):
    """cscli scheitert nacheinander mit den Meldungen, danach gelingt es."""
    calls = []

    def cscli(*args, check=True):
        calls.append(args)
        if len(calls) <= len(messages):
            raise hc.Error(messages[len(calls) - 1])
        return None

    monkeypatch.setattr(hc, "cscli", cscli)
    return calls


def test_hub_wiederholt_bei_dns_fehler(hc, monkeypatch, capsys):
    msg = ("cscli hub update …: lookup cdn-hub.crowdsec.net on 127.0.0.53:53: "
           "server misbehaving")
    calls = _hub_fail(hc, monkeypatch, [msg, msg])
    waits = []
    hc.hub_cscli("hub", "update", sleep=waits.append)
    assert len(calls) == 3
    assert waits == [5, 10]
    assert "neuer Versuch" in capsys.readouterr().err


def test_hub_gibt_nach_backoff_auf(hc, monkeypatch):
    msg = "dial tcp: lookup cdn-hub.crowdsec.net: no such host"
    calls = _hub_fail(hc, monkeypatch, [msg] * 20)
    waits = []
    with pytest.raises(hc.Error, match="nicht erreichbar"):
        hc.hub_cscli("hub", "update", sleep=waits.append)
    assert len(calls) == len(hc.HUB_BACKOFF) + 1
    assert 120 <= sum(waits) <= 180


def test_hub_anderer_fehler_sofort(hc, monkeypatch):
    calls = _hub_fail(hc, monkeypatch, ["item crowdsecurity/x not found"])
    with pytest.raises(hc.Error, match="not found"):
        hc.hub_cscli("collections", "install", "crowdsecurity/x", sleep=lambda s: None)
    assert len(calls) == 1
