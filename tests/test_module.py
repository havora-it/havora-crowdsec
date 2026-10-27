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
    assert m["name"] == "crowdsec" and m["package"] == "havora-crowdsec" and m["tier"] == "base"
    assert "user" not in m, "kein rootless Dienstnutzer (ADR 0023)"
    assert m["datasets"] == [{"name": "crowdsec", "properties": {"recordsize": "16K"}}]
    for entry in m["files"]:
        assert (MODULE / "templates" / entry["template"]).is_file(), entry["template"]
    used = {e["template"] for e in m["files"]}
    assert used == {p.name for p in (MODULE / "templates").iterdir()}, "jede Vorlage wird benutzt"
    # sync vor dem Bouncer: Der Schlüssel muss in der LAPI stehen
    assert m["enable"].index("havora-crowdsec-sync.service") < m["enable"].index("crowdsec-firewall-bouncer.service")


def test_schema_beispiele(fragment):
    validator = jsonschema.Draft202012Validator(fragment)
    jsonschema.Draft202012Validator.check_schema(fragment)
    good = {"crowdsec": {"capi": False, "allowlist": ["198.51.100.20", "2001:db8::/48"],
                         "default_blocklists": {"spamhaus-drop": True, "feodo": False},
                         "blocklists": [{"name": "kunde-extra", "url": "https://example.org/bad.txt",
                                         "format": "spamhaus", "interval": "1h", "duration": "4h",
                                         "auth": "secret:kunde_extra_token"},
                                        {"name": "lokal", "url": "file:///var/lib/havora/liste.txt"}]}}
    assert list(validator.iter_errors(good)) == []


@pytest.mark.parametrize("crowdsec", [
    {"console": True},
    {"console": True, "capi": False},
    {"blocklists": [{"name": "x", "url": "http://example.org/x"}]},
    {"blocklists": [{"name": "X", "url": "https://example.org/x"}]},
    {"blocklists": [{"name": "x", "url": "https://example.org/x", "interval": "1d"}]},
    {"default_blocklists": {"firehol": True}},
    {"ban_duration": "4"},
    {"allowlist": ["büro"]},
])
def test_schema_ungueltig(fragment, crowdsec):
    assert list(jsonschema.Draft202012Validator(fragment).iter_errors({"crowdsec": crowdsec}))


def test_config_capi_aus(render, make_config):
    text = render("config.yaml.local.j2", make_config())
    data = yaml.safe_load(text)
    assert data["api"]["server"]["listen_uri"] == "127.0.0.1:8180"
    assert data["api"]["server"]["online_client"]["credentials_path"] == "/etc/havora/crowdsec/online_api_credentials.yaml"
    assert data["prometheus"]["listen_addr"] == "127.0.0.1"
    assert data["db_config"]["db_path"].startswith("/srv/hv/crowdsec/")
    assert render("online_api_credentials.yaml.j2", make_config()) == ""
    console = yaml.safe_load(render("console.yaml.j2", make_config()))
    assert not any(console.values())


def test_config_capi_an(render, make_config):
    data = yaml.safe_load(render("config.yaml.local.j2", make_config({"capi": True})))
    assert data["api"]["server"]["online_client"]["credentials_path"] == "/etc/crowdsec/online_api_credentials.yaml"


def test_profile_sperrdauer(render, make_config):
    docs = list(yaml.safe_load_all(render("profiles.yaml.j2", make_config({"ban_duration": "12h"}))))
    assert [d["decisions"][0]["duration"] for d in docs] == ["12h", "12h"]
    assert [d["decisions"][0]["duration"] for d in yaml.safe_load_all(render("profiles.yaml.j2", make_config()))] == ["4h", "4h"]


def test_bouncer(render, make_config):
    data = yaml.safe_load(render("bouncer.yaml.local.j2", make_config()))
    assert data["api_url"] == "http://127.0.0.1:8180/" and data["api_key"] == "SCHLUESSEL"
    assert data["mode"] == "nftables"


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
    assert engine["Service"]["MemoryMax"] == "384M" and engine["Service"]["ProtectSystem"] == "strict"
    bouncer = unit(render("bouncer.service.conf.j2", make_config()))
    assert bouncer["Service"]["CapabilityBoundingSet"] == "CAP_NET_ADMIN"
    unlock = unit(render("unlock.service.conf.j2", make_config()))
    assert "crowdsec.service" in unlock["Service"]["ExecStartPost"]


def test_hub_update(render, make_config):
    off = unit(render("hubupdate.service.conf.j2", make_config()))
    assert off["Service"]["ExecCondition"] == "/bin/false"
    on = unit(render("hubupdate.service.conf.j2", make_config({"hub_auto_update": True})))
    assert not on.has_section("Service")


def test_einstellungen(render, make_config):
    config = make_config({"allowlist": ["198.51.100.20"], "blocklists": [
        {"name": "kunde", "url": "https://example.org/x", "auth": "secret:kunde_token"}]})
    data = json.loads(render("havora.json.j2", config, {"kunde_token": "TOKEN"}))
    assert data["capi"] is False and data["hub_auto_update"] is False and data["ban_duration"] == "4h"
    assert data["default_blocklists"] == {"spamhaus-drop": True, "spamhaus-dropv6": True,
                                          "feodo": False, "blocklist-de": False}
    assert data["blocklists"] == [{"name": "kunde", "url": "https://example.org/x", "format": "values",
                                   "interval": "1h", "duration": "4h", "token": "TOKEN"}]
    values = [n["value"] for n in data["allowlist"]["networks"]]
    assert values == ["10.77.0.0/24", "10.77.0.10/32", "10.77.0.20/32", "192.168.10.0/24", "198.51.100.20"]
    kinds = [(h["kind"], h["value"]) for h in data["allowlist"]["hosts"]]
    assert kinds == [("endpoint", "198.51.100.5:51820"), ("url", "http://tang.example.org"),
                     ("host", "monitor.example.org"), ("host", "backup.example.org")]


def test_einstellungen_ohne_optionale_abschnitte(render, make_config):
    config = make_config()
    del config["monitoring"], config["backup"]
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
