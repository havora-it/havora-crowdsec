import configparser
import json

import jsonschema
import pytest
import yaml

from conftest import ROOT

MODULE = ROOT / "module"


def meta():
    return yaml.safe_load((MODULE / "module.yaml").read_text())


def test_module_yaml(fragment):
    m = meta()
    assert m["name"] == "crowdsec" and m["package"] == "havora-crowdsec" and m["tier"] == "required"
    assert "user" not in m, "kein rootless Dienstnutzer (ADR 0023)"
    assert m["datasets"] == [{"name": "crowdsec", "properties": {"recordsize": "16K"}}]
    for entry in m["files"]:
        assert (MODULE / "templates" / entry["template"]).is_file(), entry["template"]
    used = {e["template"] for e in m["files"]}
    # _*.j2: nur per import (z. B. _apt.j2)
    assert used == {p.name for p in (MODULE / "templates").iterdir() if not p.name.startswith("_")}, \
        "jede Vorlage wird benutzt"
    # sync vor dem Bouncer: Der Schlüssel muss in der LAPI stehen
    assert m["enable"].index("havora-crowdsec-sync.service") < m["enable"].index("crowdsec-firewall-bouncer.service")


def test_schema_beispiele(fragment):
    validator = jsonschema.Draft202012Validator(fragment)
    jsonschema.Draft202012Validator.check_schema(fragment)
    good = {"crowdsec": {"central_api": False, "hub_update": True, "version_check": False,
                         "apt": {"uri": "https://apt.havora-it.de/thirdparty", "suite": "trixie"}, "allowlist": ["198.51.100.20", "2001:db8::/48"],
                         "default_blocklists": {"spamhaus-drop": True, "feodo": False},
                         "blocklists": [{"name": "kunde-extra", "url": "https://example.org/bad.txt",
                                         "format": "spamhaus", "interval": "1h", "duration": "4h",
                                         "auth": "secret:kunde_extra_token"},
                                        {"name": "lokal", "url": "file:///var/lib/havora/liste.txt"}]}}
    assert list(validator.iter_errors(good)) == []


@pytest.mark.parametrize("crowdsec", [
    {"console": True},
    {"console": True, "central_api": False},
    {"capi": False},
    {"hub_auto_update": True},
    {"apt": {"uri": "http://repo.example.org/x"}},
    {"apt": {"signed_by": "keyring.asc"}},
    {"apt": {"source": "bashclub"}},
    {"blocklists": [{"name": "x", "url": "http://example.org/x"}]},
    {"blocklists": [{"name": "X", "url": "https://example.org/x"}]},
    {"blocklists": [{"name": "x", "url": "https://example.org/x", "interval": "1d"}]},
    {"default_blocklists": {"firehol": True}},
    {"ban_duration": "4"},
    {"login_ban_duration": "10"},
    {"allowlist": ["büro"]},
])
def test_schema_ungueltig(fragment, crowdsec):
    assert list(jsonschema.Draft202012Validator(fragment).iter_errors({"crowdsec": crowdsec}))


def test_config_central_api_aus(render, make_config):
    text = render("config.yaml.local.j2", make_config())
    data = yaml.safe_load(text)
    assert data["api"]["server"]["listen_uri"] == "127.0.0.1:8180"
    assert data["api"]["server"]["online_client"]["credentials_path"] == "/etc/havora/crowdsec/online_api_credentials.yaml"
    assert data["prometheus"]["listen_addr"] == "127.0.0.1"
    assert data["db_config"]["db_path"].startswith("/srv/hv/crowdsec/")
    assert render("online_api_credentials.yaml.j2", make_config()) == ""
    console = yaml.safe_load(render("console.yaml.j2", make_config()))
    assert not any(console.values())


def test_config_central_api_an(render, make_config):
    data = yaml.safe_load(render("config.yaml.local.j2", make_config({"central_api": True})))
    assert data["api"]["server"]["online_client"]["credentials_path"] == "/etc/crowdsec/online_api_credentials.yaml"


def test_versionspruefung(render, make_config):
    # Vorgabe aus: fester Hub-Zweig, cscli fragt version.crowdsec.net nicht
    data = yaml.safe_load(render("config.yaml.local.j2", make_config()))
    assert data["cscli"] == {"hub_branch": "master"}
    data = yaml.safe_load(render("config.yaml.local.j2", make_config({"version_check": True})))
    assert "cscli" not in data


def test_hub_spiegel(render, make_config, fragment):
    # Vorgabe upstream: keine Vorlage, cscli nimmt cdn-hub.crowdsec.net
    data = yaml.safe_load(render("config.yaml.local.j2", make_config()))
    assert "__hub_url_template__" not in data["cscli"]
    url = "http://192.168.221.6:8080/pulp/content/havora/testing-hub"
    data = yaml.safe_load(render("config.yaml.local.j2", make_config({"hub_url": url})))
    assert data["cscli"] == {"hub_branch": "master", "__hub_url_template__": url + "/%s/%s"}
    data = yaml.safe_load(render("config.yaml.local.j2", make_config({"hub_url": url, "version_check": True})))
    assert data["cscli"] == {"__hub_url_template__": url + "/%s/%s"}
    validator = jsonschema.Draft202012Validator(fragment)
    assert list(validator.iter_errors({"crowdsec": {"hub_url": url}})) == []
    for bad in (url + "/", url + "/%s/%s", "ftp://x", "spiegel"):
        assert list(validator.iter_errors({"crowdsec": {"hub_url": bad}})), bad


def test_paketquelle(render, make_config):
    sources = render("apt.sources.j2", make_config())
    fields = dict(line.split(": ", 1) for line in sources.splitlines() if line and not line.startswith("#"))
    assert fields == {"Types": "deb", "URIs": "https://repo.bashclub.org/havora/thirdparty-stable",
                      "Suites": "default", "Components": "all",
                      "Signed-By": "/usr/share/keyrings/havora-thirdparty.asc"}
    assert (ROOT / "share/keyrings/havora-thirdparty.asc").is_file()
    pref = render("apt.pref.j2", make_config())
    blocks = [dict(line.split(": ", 1) for line in b.splitlines() if not line.startswith("#"))
              for b in pref.strip().split("\n\n")]
    assert blocks == [{"Package": "*", "Pin": 'origin "repo.bashclub.org"', "Pin-Priority": "-1"},
                      {"Package": "crowdsec crowdsec-firewall-bouncer-nftables",
                       "Pin": 'origin "repo.bashclub.org"', "Pin-Priority": "990"}]
    uu = render("apt.unattended.j2", make_config())
    assert '"site=repo.bashclub.org,codename=default";' in uu


def test_paketquelle_umstellbar(render, make_config):
    config = make_config({"apt": {"uri": "https://mirror.example.org/havora", "suite": "trixie"}})
    assert "URIs: https://mirror.example.org/havora\nSuites: trixie\n" in render("apt.sources.j2", config)
    assert 'Pin: origin "mirror.example.org"' in render("apt.pref.j2", config)
    assert '"site=mirror.example.org,codename=trixie";' in render("apt.unattended.j2", config)
    # Eigene Adresse gilt auch auf Servern mit Kanal
    facts = {"havora_apt_channel": "beta"}
    assert "URIs: https://mirror.example.org/havora\n" in render("apt.sources.j2", config, facts=facts)


def _fields(text):
    return [dict(line.split(": ", 1) for line in b.splitlines() if not line.startswith(("#", "//")))
            for b in text.strip().split("\n\n")]


@pytest.mark.parametrize("channel", ["beta", "stable"])
def test_paketquelle_havora_kanal(render, make_config, channel):
    """Entscheidung 2026-12-04: beta/stable beziehen crowdsec aus der Havora-Quelle des Kanals."""
    facts = {"havora_apt_channel": channel}
    # auch mit der früheren Vorgabe in der Antwortdatei (Umstellung durch apply)
    for crowdsec in ({}, {"apt": {"uri": "https://repo.bashclub.org/havora/thirdparty-stable"}}):
        config = make_config(crowdsec)
        sources = render("apt.sources.j2", config, facts=facts)
        assert all(line.startswith("#") for line in sources.splitlines() if line), "keine eigene Quelle"
        assert _fields(render("apt.pref.j2", config, facts=facts)) == [
            {"Package": "crowdsec crowdsec-firewall-bouncer-nftables", "Pin": "release o=Havora",
             "Pin-Priority": "990"},
            {"Package": "crowdsec crowdsec-firewall-bouncer-nftables", "Pin": "release o=Debian",
             "Pin-Priority": "-1"}]
        uu = render("apt.unattended.j2", config, facts=facts)
        assert "Origins-Pattern" not in uu, "Updates folgen updates.apply (51havora-updates, apply-auto window)"
    # source: havora auch ohne Kanal, source: mirror auch mit Kanal
    assert "Types:" not in render("apt.sources.j2", make_config({"apt": {"source": "havora"}}))
    mirror = render("apt.sources.j2", make_config({"apt": {"source": "mirror"}}), facts=facts)
    assert "URIs: https://repo.bashclub.org/havora/thirdparty-stable\n" in mirror


def test_paketquelle_testing_kanal(render, make_config):
    """Testserver auf apt.havora-it.de/testing: thirdparty-testing mit dem Havora-Schlüssel."""
    facts = {"havora_apt_channel": "testing"}
    config = make_config({"apt": {"uri": "https://repo.bashclub.org/havora/thirdparty-testing"}})
    fields = _fields(render("apt.sources.j2", config, facts=facts))[0]
    assert fields == {"Types": "deb", "URIs": "https://apt.havora-it.de/thirdparty-testing",
                      "Suites": "trixie-testing", "Components": "main",
                      "Signed-By": "/usr/share/keyrings/havora-archive-keyring.gpg"}
    # Pin per Release, nicht per Host: sonst sperrte -1 auch die Havora-Pakete aus /testing
    pin = "release o=Havora,l=havora-thirdparty-testing"
    assert _fields(render("apt.pref.j2", config, facts=facts)) == [
        {"Package": "*", "Pin": pin, "Pin-Priority": "-1"},
        {"Package": "crowdsec crowdsec-firewall-bouncer-nftables", "Pin": pin, "Pin-Priority": "990"}]
    assert "Origins-Pattern" not in render("apt.unattended.j2", config, facts=facts)
    # Übergangs-Pulp (kein Kanal): bisheriger Spiegel
    assert "URIs: https://repo.bashclub.org/havora/thirdparty-testing\n" in render("apt.sources.j2", config)


def _bootstrap(tmp_path, env, sources=None):
    import os
    import subprocess
    root = tmp_path / "root"
    (root / "usr/share/keyrings").mkdir(parents=True)
    (root / "usr/share/keyrings/havora-archive-keyring.gpg").write_bytes(b"")
    if sources:
        (root / "etc/apt/sources.list.d").mkdir(parents=True)
        (root / "etc/apt/sources.list.d/havora.sources").write_text(sources)
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "debconf-set-selections").write_text("#!/bin/sh\ncat >/dev/null\n")
    (stub / "debconf-set-selections").chmod(0o755)
    run_env = {"PATH": f"{stub}:/usr/bin:/bin", "HAVORA_ROOT": str(root), **env}
    subprocess.run(["sh", str(ROOT / "upstream/apt-source.sh")], env=run_env, check=True,
                   capture_output=True, text=True)
    files = {}
    for template, dest in (("apt.sources.j2", "etc/apt/sources.list.d/havora-thirdparty.sources"),
                           ("apt.pref.j2", "etc/apt/preferences.d/havora-thirdparty.pref"),
                           ("apt.unattended.j2", "etc/apt/apt.conf.d/51havora-thirdparty")):
        files[template] = (root / dest).read_text()
    assert os.path.isfile(root / "usr/share/keyrings/havora-thirdparty.asc")
    return files


@pytest.mark.parametrize("env,sources,crowdsec,facts", [
    ({}, None, {}, {}),
    ({"CROWDSEC_APT_URI": "https://repo.bashclub.org/havora/thirdparty-testing"}, None,
     {"apt": {"uri": "https://repo.bashclub.org/havora/thirdparty-testing"}}, {}),
    ({}, "Types: deb\nURIs: https://apt.havora-it.de/beta\nSuites: trixie-beta\n", {},
     {"havora_apt_channel": "beta"}),
    ({}, "Types: deb\nURIs: https://apt.havora-it.de/stable/\n", {}, {"havora_apt_channel": "stable"}),
    ({}, "Types: deb\nURIs: https://apt.havora-it.de/testing\n", {}, {"havora_apt_channel": "testing"}),
    ({"CROWDSEC_APT_SOURCE": "havora"}, None, {"apt": {"source": "havora"}}, {}),
    ({"CROWDSEC_APT_URI": "https://mirror.example.org/x"},
     "Types: deb\nURIs: https://apt.havora-it.de/beta\n", {"apt": {"uri": "https://mirror.example.org/x"}},
     {"havora_apt_channel": "beta"}),
])
def test_bootstrap_wie_vorlagen(render, make_config, tmp_path, env, sources, crowdsec, facts):
    """upstream/apt-source.sh schreibt vor der ersten Installation dieselben
    Dateien wie apply (sonst meldete apply -n danach Änderungen)."""
    written = _bootstrap(tmp_path, env, sources)
    for template, text in written.items():
        assert text == render(template, make_config(crowdsec), facts=facts), template


def test_profile_sperrdauer(render, make_config):
    docs = list(yaml.safe_load_all(render("profiles.yaml.j2", make_config({"ban_duration": "12h"}))))
    assert [d["decisions"][0]["duration"] for d in docs] == ["10m", "12h", "12h"]
    assert [d["decisions"][0]["duration"] for d in yaml.safe_load_all(render("profiles.yaml.j2", make_config()))] == ["10m", "4h", "4h"]
    docs = list(yaml.safe_load_all(render("profiles.yaml.j2", make_config({"login_ban_duration": "15m"}))))
    assert docs[0]["name"] == "havora_login_remediation" and docs[0]["decisions"][0]["duration"] == "15m"
    # Fehlanmeldungen vor dem Standardprofil, nur Szenarien havora/*-login-bf
    assert docs[0]["on_success"] == "break"
    assert 'startsWith "havora/"' in docs[0]["filters"][0] and 'endsWith "-login-bf"' in docs[0]["filters"][0]


def test_bouncer(render, make_config):
    data = yaml.safe_load(render("bouncer.yaml.local.j2", make_config()))
    assert data["api_url"] == "http://127.0.0.1:8180/" and data["api_key"] == "SCHLUESSEL"
    assert data["mode"] == "nftables"
    # Anmeldesperren nur im Caddy-Bouncer (Sperrseite), nicht in der Firewall
    assert data["scenarios_not_containing"] == ["-login-bf"]


def test_bouncer_pruefung_eigener_netz_namespace():
    # -t sucht im Modus set-only die Tabelle und leert beim Beenden ihre
    # Sets: nie im Netz des Hosts, sonst verschwinden die Sperren des
    # laufenden Bouncers. Im eigenen Namespace erst die Tabelle laden.
    entry = next(e for e in meta()["files"] if e["template"] == "bouncer.yaml.local.j2")
    check = entry["check"]
    assert check[:4] == ["unshare", "--net", "sh", "-c"]
    assert check[4] == ("nft -f /etc/havora/crowdsec/bouncer.nft && exec crowdsec-firewall-bouncer -c "
                        "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml -t")
    assert all(e.get("check", [""])[0] != "crowdsec-firewall-bouncer" for e in meta()["files"])


def test_bouncer_wartet_auf_apply():
    # Drop-in des Pakets: Bouncer erst mit dem Overlay, das apply schreibt
    # (sonst Neustart-Schleife mit „access forbidden“ bis zum ersten apply)
    dropin = configparser.ConfigParser()
    dropin.read(ROOT / "systemd" / "havora-wait-apply.conf")
    entry = next(e for e in meta()["files"] if e["template"] == "bouncer.yaml.local.j2")
    assert dropin["Unit"]["ConditionPathExists"] == entry["dest"]
    install = (ROOT / "debian" / "havora-crowdsec.install").read_text().splitlines()
    assert ("systemd/havora-wait-apply.conf usr/lib/systemd/system/crowdsec-firewall-bouncer.service.d"
            in install)
    # apply startet den Bouncer nach dem Schreiben des Overlays
    assert "crowdsec-firewall-bouncer.service" in meta()["enable"]


def test_erfassung(render, make_config):
    data = yaml.safe_load(render("acquis-host.yaml.j2", make_config()))
    assert data == {"source": "journalctl", "journalctl_filter": ["_SYSTEMD_UNIT=ssh.service"],
                    "labels": {"type": "syslog"}}


def unit(text):
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read_string(text)
    return parser


def test_dropins(render, make_config):
    engine = unit(render("crowdsec.service.conf.j2", make_config()))
    assert engine["Unit"]["Requires"] == "havora-unlock.service"
    assert engine["Unit"]["ConditionPathIsMountPoint"] == "/srv/hv/crowdsec"
    # nach einem Paket-Update (stop/start der Engine) läuft der Bouncer wieder
    assert engine["Unit"]["Wants"] == "crowdsec-firewall-bouncer.service"
    assert engine["Service"]["MemoryMax"] == "384M" and engine["Service"]["ProtectSystem"] == "strict"
    bouncer = unit(render("bouncer.service.conf.j2", make_config()))
    assert bouncer["Service"]["CapabilityBoundingSet"] == "CAP_NET_ADMIN"
    unlock = unit(render("unlock.service.conf.j2", make_config()))
    assert "crowdsec.service" in unlock["Service"]["ExecStartPost"]


def test_hub_update(render, make_config):
    # Vorgabe an: Timer des Pakets, nur mit entsperrten Daten
    on = unit(render("hubupdate.service.conf.j2", make_config()))
    assert not on.has_section("Service")
    assert on["Unit"]["ConditionPathIsMountPoint"] == "/srv/hv/crowdsec"
    off = unit(render("hubupdate.service.conf.j2", make_config({"hub_update": False})))
    assert off["Service"]["ExecCondition"] == "/bin/false"
    assert "crowdsec-hubupdate.timer" in meta()["enable"]


def test_einstellungen(render, make_config):
    config = make_config({"allowlist": ["198.51.100.20"], "blocklists": [
        {"name": "kunde", "url": "https://example.org/x", "auth": "secret:kunde_token"}]})
    data = json.loads(render("havora.json.j2", config, {"kunde_token": "TOKEN"}))
    assert data["central_api"] is False and data["console"] is False and data["ban_duration"] == "4h"
    assert data["hub_update"] is True and data["version_check"] is False
    assert data["apt_uri"] == "https://repo.bashclub.org/havora/thirdparty-stable"
    assert data["apt_source"] == "mirror"
    assert data["default_blocklists"] == {"spamhaus-drop": True, "spamhaus-dropv6": True,
                                          "feodo": False, "blocklist-de": False}
    assert data["blocklists"] == [{"name": "kunde", "url": "https://example.org/x", "format": "values",
                                   "interval": "1h", "duration": "4h", "token": "TOKEN"}]
    values = [n["value"] for n in data["allowlist"]["networks"]]
    assert values == ["10.77.0.0/24", "10.77.0.10/32", "10.77.0.20/32", "192.168.10.0/24", "198.51.100.20"]
    kinds = [(h["kind"], h["value"]) for h in data["allowlist"]["hosts"]]
    assert kinds == [("endpoint", "198.51.100.5:51820"), ("url", "http://tang.example.org"),
                     ("host", "backup.example.org")]


def test_einstellungen_ohne_optionale_abschnitte(render, make_config):
    config = make_config()
    del config["backup"]
    config["storage"]["encryption"] = {"method": "keyfile"}
    data = json.loads(render("havora.json.j2", config))
    assert [h["kind"] for h in data["allowlist"]["hosts"]] == ["endpoint"]


def test_katalog():
    catalog = json.loads((ROOT / "share" / "blocklists.json").read_text())
    schema = json.loads((MODULE / "schema.json").read_text())
    defaults = schema["properties"]["crowdsec"]["properties"]["default_blocklists"]["properties"]
    assert set(catalog) == set(defaults)
    assert [n for n, d in defaults.items() if d["default"]] == ["spamhaus-drop", "spamhaus-dropv6"]
    for name, entry in catalog.items():
        assert entry["url"].startswith("https://"), name
        assert entry["attribution"] and entry["terms"], name


def test_tang_allowlist_follows_unlock_pins(render, make_config):
    """storage.unlock (ADR 0005, Nachtrag 2026-11-04): Tang nur mit Pin tang; ohne storage.encryption kein Fehler."""
    def hosts(config, facts):
        data = json.loads(render("havora.json.j2", config, facts=facts))
        return [h["value"] for h in data["allowlist"]["hosts"] if h["kind"] == "url"]
    config = make_config()
    tang = config["storage"]["encryption"]["tang"]
    config["storage"]["encryption"] = {"tang": tang}
    assert hosts(config, {"unlock": {"pins": ["tpm", "tang"]}}) == ["http://tang.example.org"]
    assert hosts(config, {"unlock": {"pins": ["keyfile"]}}) == []
    del config["storage"]["encryption"]
    assert hosts(config, {"unlock": {"pins": ["keyfile"]}}) == []


def test_tang_allowlist_hypervisor_mode(render, make_config):
    """Modus hypervisor (ADR 0043): havora-core setzt facts.unlock = None; kein Fehler, kein Tang.

    Vorher brach havora apply ab: 'None' has no attribute 'pins' (E2E havora-ws 2026-11-25)."""
    config = make_config()
    config["storage"] = {"mode": "hypervisor", "pool": "rpool"}
    data = json.loads(render("havora.json.j2", config, facts={"unlock": None}))
    assert [h for h in data["allowlist"]["hosts"] if h["kind"] == "url"] == []
