"""mirror/havora-mirror: Auswahl der Pakete und Versionsvergleich (ohne Pulp)."""
import hashlib
import importlib.machinery
import importlib.util
import io

import pytest

from conftest import ROOT


def load():
    loader = importlib.machinery.SourceFileLoader("havora_mirror", str(ROOT / "mirror" / "havora-mirror"))
    spec = importlib.util.spec_from_loader("havora_mirror", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def test_versionen_wie_debian():
    m = load()
    versions = ["1.8.10", "1.8.2", "1.7.9", "1.8.2~rc1", "1.8.2a", "1.8.0"]
    assert sorted(versions, key=m.version_key) == ["1.7.9", "1.8.0", "1.8.2~rc1", "1.8.2", "1.8.2a", "1.8.10"]


def test_auswahl():
    m = load()
    upstream = [{"package": "crowdsec", "architecture": a, "version": v}
                for a in ("amd64", "arm64")
                for v in ("1.7.5-msa1", "1.7.8", "1.8.0", "1.8.1", "1.8.2", "1.9.0~rc1")]
    upstream += [{"package": "crowdsec-firewall-bouncer-nftables", "architecture": "amd64", "version": v}
                 for v in ("0.0.31", "0.0.34", "0.0.36")]
    upstream += [{"package": "crowdsec-nginx-bouncer", "architecture": "amd64", "version": "1.0"}]
    chosen = sorted((p["package"], p["architecture"], p["version"]) for p in m.select(upstream))
    # neueste 3 je Paket und Architektur, ab Mindestversion, ohne Sonder- und
    # Vorabversionen, nur die beiden Pakete
    assert chosen == [("crowdsec", a, v) for a in ("amd64", "arm64") for v in ("1.8.0", "1.8.1", "1.8.2")] + [
        ("crowdsec-firewall-bouncer-nftables", "amd64", "0.0.34"),
        ("crowdsec-firewall-bouncer-nftables", "amd64", "0.0.36")]


PACKAGES = """Package: crowdsec
Version: 1.8.1
Architecture: amd64
Filename: pool/all/c/crowdsec/crowdsec_1.8.1_amd64.deb
SHA256: {a}

Package: beispiel-all
Version: 1
Architecture: all
Filename: pool/all/b/beispiel/beispiel-all_1_all.deb
SHA256: {b}
"""


class FakePulp:
    base = "http://pulp.example"

    def __init__(self, known):
        self.known = known

    def repo(self, name):
        return {"name": name, "latest_version_href": "/v/1/"}

    def packages(self, href):
        return [{"sha256": s} for s in self.known]


def _export(tmp_path, monkeypatch, files, known, packages=None):
    m = load()
    sha = {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}
    text = packages or PACKAGES.format(a=sha["crowdsec_1.8.1_amd64.deb"], b=sha["beispiel-all_1_all.deb"])
    calls = []

    def get(url):
        calls.append(url)
        if url.endswith("/Packages"):
            return io.BytesIO(text.encode())
        return io.BytesIO(files[url.rsplit("/", 1)[1]])
    monkeypatch.setattr(m, "_get", get)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    args = type("A", (), {"channel": "testing", "dir": str(tmp_path / "out")})
    pulp = FakePulp(sha.values() if known is None else known)
    return m, m.cmd_export(pulp, args), calls


def test_export_laedt_und_prueft(tmp_path, monkeypatch):
    files = {"crowdsec_1.8.1_amd64.deb": b"a", "beispiel-all_1_all.deb": b"b"}
    _, rc, calls = _export(tmp_path, monkeypatch, files, None)
    assert rc == 0
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == sorted(files)
    # Packages je Architektur aus dem Kanal testing, Paket all nur einmal geladen
    assert calls[0] == "http://pulp.example/pulp/content/havora/thirdparty-testing/dists/default/all/binary-amd64/Packages"
    assert sum(c.endswith("beispiel-all_1_all.deb") for c in calls) == 1


def test_export_hash_falsch(tmp_path, monkeypatch):
    files = {"crowdsec_1.8.1_amd64.deb": b"a", "beispiel-all_1_all.deb": b"b"}
    text = PACKAGES.format(a="0" * 64, b="1" * 64)
    with pytest.raises(Exception, match="passt nicht"):
        _export(tmp_path, monkeypatch, files, ["0" * 64, "1" * 64], packages=text)
    assert not list((tmp_path / "out").glob("*.deb"))


def test_export_nur_was_in_pulp_liegt(tmp_path, monkeypatch):
    files = {"crowdsec_1.8.1_amd64.deb": b"a", "beispiel-all_1_all.deb": b"b"}
    with pytest.raises(Exception, match="nicht in havora-thirdparty-testing"):
        _export(tmp_path, monkeypatch, files, ["f" * 64])
