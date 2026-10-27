import json

import pytest


def settings_from(hc, render, make_config, **crowdsec):
    return json.loads(render("havora.json.j2", make_config(crowdsec)))


def resolver(entry):
    table = {"198.51.100.5:51820": ["198.51.100.5"], "http://tang.example.org": ["203.0.113.30"],
             "monitor.example.org": ["203.0.113.40", "2001:db8::40"], "backup.example.org": ["203.0.113.50"]}
    return table[entry["value"]]


def test_allowlist_soll(hc, render, make_config):
    settings = settings_from(hc, render, make_config, allowlist=["198.51.100.20", "2001:db8:5::/48"])
    wanted, complete = hc.desired_allowlist(settings, resolver)
    assert complete
    assert sorted(wanted) == sorted([
        "10.77.0.0/24", "10.77.0.10", "10.77.0.20", "192.168.10.0/24", "198.51.100.20", "2001:db8:5::/48",
        "198.51.100.5", "203.0.113.30", "203.0.113.40", "2001:db8::40", "203.0.113.50"])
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


def test_capi_aus_leert_zugangsdaten(hc, fake_run, tmp_path):
    online = tmp_path / "etc/crowdsec/online_api_credentials.yaml"
    online.parent.mkdir(parents=True)
    online.write_text("url: https://api.crowdsec.net/\nlogin: x\npassword: y\n")
    assert hc.sync_capi({"capi": False}) is False
    assert online.read_text() == ""
    assert fake_run.calls == []


def test_capi_an_meldet_an(hc, fake_run, tmp_path):
    online = tmp_path / "etc/crowdsec/online_api_credentials.yaml"
    online.parent.mkdir(parents=True)
    online.write_text("")
    assert hc.sync_capi({"capi": True}) is True
    assert fake_run.commands("cscli", "capi", "register")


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


def test_hub_txt_fehlerhaft(hc, tmp_path):
    modules = tmp_path / "usr/share/havora/modules/x/crowdsec"
    modules.mkdir(parents=True)
    (modules / "hub.txt").write_text("crowdsecurity/linux\n")
    with pytest.raises(hc.Error, match="typ"):
        hc.hub_wanted()
