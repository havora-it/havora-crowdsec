"""mirror/havora-hub-mirror: Prüfen und Umschreiben des Hub-Index (ohne Netz)."""
import base64
import hashlib
import importlib.machinery
import importlib.util

import pytest

from conftest import ROOT

MIRROR = "http://spiegel.example/pulp/content/havora/testing-hub"
GEOIP = """filter: "evt.Meta.ip != ''"
data:
  - source_url: https://hub-data.crowdsec.net/mmdb_update/GeoLite2-City.mmdb
    dest_file: GeoLite2-City.mmdb
    type: regexp
  - source_url: "https://www.arvancloud.ir/en/ips.txt"
    dest_file: arvan.txt
"""


def load():
    loader = importlib.machinery.SourceFileLoader("havora_hub_mirror", str(ROOT / "mirror" / "havora-hub-mirror"))
    spec = importlib.util.spec_from_loader("havora_hub_mirror", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def index(content=GEOIP, b64=False, digest=None):
    stored = base64.b64encode(content.encode()).decode() if b64 else content
    return {"parsers": {"crowdsecurity/geoip-enrich": {
        "path": "parsers/s02-enrich/crowdsecurity/geoip-enrich.yaml", "version": "0.5",
        "versions": {"0.4": {"digest": "alt", "deprecated": False},
                     "0.5": {"digest": digest or sha(content), "deprecated": False}},
        "content": stored}},
        "scenarios": {"crowdsecurity/ssh-bf": {
            "path": "scenarios/crowdsecurity/ssh-bf.yaml", "version": "0.1",
            "versions": {"0.1": {"digest": sha("type: leaky\n")}}, "content": "type: leaky\n"}}}


@pytest.mark.parametrize("b64", [False, True])
def test_umschreiben(b64):
    m = load()
    out, digests, urls, warnings = m.transform(index(b64=b64), MIRROR, {})
    item = out["parsers"]["crowdsecurity/geoip-enrich"]
    text, was_b64 = m.decode(item["content"])
    assert was_b64 == b64
    text = text.decode()
    assert f"{MIRROR}/data/mmdb_update/GeoLite2-City.mmdb" in text
    assert "hub-data.crowdsec.net" not in text
    # andere Quellen bleiben, mit Hinweis
    assert '"https://www.arvancloud.ir/en/ips.txt"' in text
    assert any("arvancloud" in w for w in warnings)
    # cscli prüft den Inhalt gegen die Prüfsumme der neuesten Version
    assert item["versions"]["0.5"]["digest"] == sha(text)
    assert item["versions"]["0.4"]["digest"] == "alt"
    assert digests == {"parsers/crowdsecurity/geoip-enrich": {"0.5": sha(text)}}
    assert urls == ["https://hub-data.crowdsec.net/mmdb_update/GeoLite2-City.mmdb"]
    # Einträge ohne Datenquellen bleiben unverändert
    assert out["scenarios"]["crowdsecurity/ssh-bf"]["versions"]["0.1"]["digest"] == sha("type: leaky\n")


def test_fruehere_pruefsummen_bleiben():
    # Version 0.4 wurde früher umgeschrieben gespiegelt: installierte Dateien
    # dieser Version gelten nicht als verändert
    m = load()
    old = {"parsers/crowdsecurity/geoip-enrich": {"0.4": "umgeschrieben-0.4"}}
    out, digests, _, _ = m.transform(index(), MIRROR, old)
    versions = out["parsers"]["crowdsecurity/geoip-enrich"]["versions"]
    assert versions["0.4"]["digest"] == "umgeschrieben-0.4"
    assert set(digests["parsers/crowdsecurity/geoip-enrich"]) == {"0.4", "0.5"}


def test_falsche_pruefsumme():
    m = load()
    with pytest.raises(m.Error, match="Prüfsumme"):
        m.transform(index(digest="0" * 64), MIRROR, {})


@pytest.mark.parametrize("url", [
    "https://hub-data.crowdsec.net/",
    "https://hub-data.crowdsec.net/a/../../etc/passwd",
    "https://hub-data.crowdsec.net/a//b",
])
def test_datenpfad_ohne_ausbruch(url):
    m = load()
    with pytest.raises(m.Error):
        m.data_path(url)


def test_datenpfad():
    m = load()
    assert m.data_path("https://hub-data.crowdsec.net/mmdb_update/GeoLite2-City.mmdb") == \
        "data/mmdb_update/GeoLite2-City.mmdb"


def test_gleicher_stand():
    m = load()
    a = {"mirror_url": MIRROR, "synced": "1", "branches": {"master": {"sha256": "x", "upstream_etag": "1"}},
         "data": {"u": {"sha256": "d", "etag": "1"}}}
    b = {"mirror_url": MIRROR, "synced": "2", "branches": {"master": {"sha256": "x", "upstream_etag": "2"}},
         "data": {"u": {"sha256": "d", "etag": "2"}}}
    assert m.same(a, b)
    b["data"]["u"]["sha256"] = "e"
    assert not m.same(a, b)
    assert not m.same(a, {})
