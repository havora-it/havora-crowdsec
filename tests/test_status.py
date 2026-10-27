import json
import time


def prepare(hc, tmp_path, render, make_config, **crowdsec):
    settings = tmp_path / "etc/havora/crowdsec/havora.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(render("havora.json.j2", make_config(crowdsec)))


def state(tmp_path, name, **values):
    d = tmp_path / "srv/hv/crowdsec/lists"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{name}.json").write_text(json.dumps(values))


def bouncer(fake_run, pulled):
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(pulled))
    fake_run.respond(["cscli", "bouncers", "list"], json.dumps([{"name": "havora-firewall", "last_pull": stamp}]))


def test_alles_gruen(hc, fake_run, tmp_path, render, make_config):
    now = time.time()
    prepare(hc, tmp_path, render, make_config)
    bouncer(fake_run, now - 20)
    state(tmp_path, "spamhaus-drop", success=now - 3600, count=1500)
    state(tmp_path, "spamhaus-dropv6", success=now - 3600, count=90)
    line = hc.status_line(now)
    assert line.startswith('0 "Havora CrowdSec" list_entries=1590 ')
    assert "The Spamhaus Project" in line


def test_liste_veraltet(hc, fake_run, tmp_path, render, make_config):
    now = time.time()
    prepare(hc, tmp_path, render, make_config)
    bouncer(fake_run, now)
    state(tmp_path, "spamhaus-drop", success=now - 4 * 86400, count=1500)
    state(tmp_path, "spamhaus-dropv6", success=now - 50 * 3600, count=90, error="HTTP 503")
    line = hc.status_line(now)
    assert line.startswith("2 ")
    assert "Sperren ausgelaufen" in line and "HTTP 503" in line


def test_dienst_aus(hc, fake_run, tmp_path, render, make_config):
    prepare(hc, tmp_path, render, make_config)
    bouncer(fake_run, time.time())
    fake_run.respond(["systemctl", "is-active", "-q", "crowdsec-firewall-bouncer.service"], rc=3)
    line = hc.status_line()
    assert line.startswith("2 ") and "crowdsec-firewall-bouncer.service nicht aktiv" in line


def test_noch_kein_import_ist_kein_fehler(hc, fake_run, tmp_path, render, make_config):
    prepare(hc, tmp_path, render, make_config)
    bouncer(fake_run, time.time())
    assert hc.status_line().startswith("0 ")
