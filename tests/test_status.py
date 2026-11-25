import json
import time


def prepare(hc, tmp_path, render, make_config, **crowdsec):
    settings = tmp_path / "etc/havora/crowdsec/havora.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(render("havora.json.j2", make_config(crowdsec)))
    source = tmp_path / "etc/apt/sources.list.d/havora-thirdparty.sources"
    source.parent.mkdir(parents=True)
    source.write_text(render("apt.sources.j2", make_config(crowdsec)))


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


POLICY = """crowdsec:
  Installed: 1.8.1
  Candidate: 1.8.2
  Version table:
     1.8.2 990
        990 https://repo.bashclub.org/havora/thirdparty-stable default/all amd64 Packages
 *** 1.8.1 990
        100 /var/lib/dpkg/status
crowdsec-firewall-bouncer-nftables:
  Installed: 0.0.36
  Candidate: 0.0.36
"""


def test_schalter_und_update_im_status(hc, fake_run, tmp_path, render, make_config):
    prepare(hc, tmp_path, render, make_config)
    bouncer(fake_run, time.time())
    fake_run.respond(["env", "LC_ALL=C", "apt-cache", "policy"], POLICY)
    line = hc.status_line()
    assert line.startswith("0 ")
    assert "Update bereit: crowdsec 1.8.1 → 1.8.2" in line
    assert "bouncer" not in line.split("Update bereit:")[1].split(";")[0]
    assert "Hub-Updates an, Versionsprüfung aus, Central API aus" in line


def test_central_api_ohne_anmeldung_warnt(hc, fake_run, tmp_path, render, make_config):
    prepare(hc, tmp_path, render, make_config, central_api=True)
    bouncer(fake_run, time.time())
    line = hc.status_line()
    assert line.startswith("1 ") and "havora-crowdsec enroll" in line
    assert "Central API nicht angemeldet" in line


def test_paketquelle_fehlt_warnt(hc, fake_run, tmp_path, render, make_config):
    prepare(hc, tmp_path, render, make_config)
    (tmp_path / "etc/apt/sources.list.d/havora-thirdparty.sources").unlink()
    bouncer(fake_run, time.time())
    line = hc.status_line()
    assert line.startswith("1 ") and "keine CrowdSec-Updates" in line


def test_mounted_bind_mount_im_selben_dateisystem(tmp_path, monkeypatch):
    """Modus hypervisor (ADR 0043): Bind-Mount im selben Dateisystem zählt wie unter systemd (mountinfo)."""
    from conftest import load_tool
    monkeypatch.delenv("HAVORA_CROWDSEC_ROOT", raising=False)
    module = load_tool()
    data = tmp_path / "srv/hv/crowdsec"
    data.mkdir(parents=True)
    info = tmp_path / "mountinfo"
    info.write_text("29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
                    f"40 29 8:16 /crowdsec {data} rw,relatime shared:20 - ext4 /dev/sdb rw\n")
    assert module.mounted(str(data), mountinfo=str(info))
    info.write_text("29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n")
    assert not module.mounted(str(data), mountinfo=str(info))
