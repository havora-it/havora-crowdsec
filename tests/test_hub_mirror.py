"""mirror/havora-hub-mirror: Prüfen und Umschreiben des Hub-Index (ohne Netz)."""
import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import types
from pathlib import Path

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


class FakePulp:
    """Pulp mit RBAC wie für den CI-Nutzer: Upload nur mit Ziel-Repository,
    jeder Upload ergibt eine Version (gleicher relative_path ersetzt)."""

    REPO = "/pulp/api/v3/repositories/file/file/1/"
    base = "http://pulp.example"

    def __init__(self, files):
        self.units = {}       # href → (relative_path, sha256)
        self.versions = [{}]    # Nummer → {relative_path: href}
        for rel, text in files.items():
            href = self._new(rel, text.encode())
            self.versions[0][rel] = href
        self.uploads, self.modifies = [], []
        self.retired = set()  # von Pulp gelöschte Versionen (retain_repo_versions)

    def _new(self, rel, data):
        href = f"/pulp/api/v3/content/file/files/{len(self.units)}/"
        self.units[href] = (rel, hashlib.sha256(data).hexdigest())
        return href

    def _repo(self):
        return {"name": "havora-hub-testing", "pulp_href": self.REPO,
                "latest_version_href": f"{self.REPO}versions/{len(self.versions) - 1}/"}

    def _number(self, href):
        return int(href.rstrip("/").rsplit("/", 1)[-1])

    def repo(self, name):
        return self._repo()

    def get(self, href):
        assert href == self.REPO
        return self._repo()

    def content(self, version_href):
        return {rel: (self.units[h][1], h) for rel, h in self.versions[self._number(version_href)].items()}

    def upload(self, path, rel, repo):
        assert repo["pulp_href"] == self.REPO, "Upload ohne Ziel-Repository scheitert ohne Admin-Rechte"
        href = self._new(rel, Path(path).read_bytes())
        self.uploads.append(rel)
        self.versions.append(dict(self.versions[-1], **{rel: href}))
        # wie Pulp mit retain_repo_versions=1: nur die neueste bleibt
        self.retired.update(range(len(self.versions) - 1))
        return href

    def modify(self, repo, add, remove, base_version=None):
        self.modifies.append(base_version)
        if base_version and self._number(base_version) in self.retired:
            raise AssertionError("base_version gelöscht (retain_repo_versions): Invalid hyperlink")
        current = dict(self.versions[self._number(base_version)] if base_version else self.versions[-1])
        current = {rel: h for rel, h in current.items() if h not in remove}
        for h in add:
            current[self.units[h][0]] = h
        if current != self.versions[-1]:
            self.versions.append(current)
        return self._repo()


def test_sync_upload_mit_repository(monkeypatch, tmp_path):
    hub = load()
    old_state = {"format": 1, "mirror_url": MIRROR, "branches": {}, "data": {}, "digests": {}}
    pulp = FakePulp({"master/.index.json": "alt\n", "data/alt.txt": "weg\n", "data/bleibt.txt": "gleich\n",
                     "data/neu.txt": "vorher\n", hub.STATE: json.dumps(old_state)})
    monkeypatch.setattr(hub, "published_state", lambda p, r: old_state)
    monkeypatch.setenv("HUB_MIRROR_URL", MIRROR)

    def build(work, mirror_url, previous, upstream):
        work = Path(work)
        (work / "master").mkdir()
        (work / "master/.index.json").write_text("neu\n")
        (work / "data").mkdir()
        (work / "data/neu.txt").write_text("nachher\n")
        (work / "data/bleibt.txt").write_text("gleich\n")
        state = {"format": 1, "mirror_url": mirror_url, "branches": {"master": {}},
                 "data": {u: {"path": f"data/{n}"} for u, n in (("u1", "neu.txt"), ("u2", "bleibt.txt"))},
                 "digests": {}}
        (work / hub.STATE).write_text(json.dumps(state))
        return state

    monkeypatch.setattr(hub, "build", build)
    assert hub.cmd_sync(pulp, types.SimpleNamespace(force=False)) == 0
    # Datendateien vor dem Index, der Stand zuletzt; Unverändertes nicht
    assert pulp.uploads == ["data/neu.txt", "master/.index.json", hub.STATE]
    # Endstand gegen die neueste Version (die alte ist schon gelöscht):
    # data/alt.txt entfernt, kein base_version
    assert pulp.modifies == [None]
    final = {rel: pulp.units[h][1] for rel, h in pulp.versions[-1].items()}
    assert sorted(final) == ["data/bleibt.txt", "data/neu.txt", hub.STATE, "master/.index.json"]
    assert final["data/neu.txt"] == sha("nachher\n") and final["master/.index.json"] == sha("neu\n")


def test_upload_formular_mit_repository(monkeypatch, tmp_path):
    hub = load()
    monkeypatch.setenv("PULP_URL", "http://pulp.example")
    monkeypatch.setenv("PULP_USER", "ci")
    monkeypatch.setenv("PULP_PASSWORD", "x")
    pulp = hub.Pulp()
    sent = {}

    def request(method, href, body=None, headers=None, raw=None):
        if method == "POST":
            sent.update(href=href, raw=raw, headers=headers)
            return {"task": "/pulp/api/v3/tasks/1/"}
        return {"state": "completed", "created_resources": ["/pulp/api/v3/repositories/file/file/1/versions/2/",
                                                             "/pulp/api/v3/content/file/files/9/"]}

    monkeypatch.setattr(pulp, "request", request)
    f = tmp_path / "x.txt"
    f.write_text("inhalt\n")
    href = pulp.upload(f, "data/x.txt", {"pulp_href": "/pulp/api/v3/repositories/file/file/1/"})
    assert href == "/pulp/api/v3/content/file/files/9/"
    assert sent["href"] == "/pulp/api/v3/content/file/files/"
    raw = sent["raw"].decode()
    assert 'name="repository"\r\n\r\n/pulp/api/v3/repositories/file/file/1/\r\n' in raw
    assert 'name="relative_path"\r\n\r\ndata/x.txt\r\n' in raw
    assert "inhalt\n" in raw
