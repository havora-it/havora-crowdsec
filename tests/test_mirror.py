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

BASE = "http://pulp.example/pulp/content/havora/thirdparty-testing"
FILES = {"crowdsec_1.8.1_amd64.deb": b"a", "beispiel-all_1_all.deb": b"b"}


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _export(tmp_path, monkeypatch, packages=None, release=None, files=FILES):
    m = load()
    text = (packages or PACKAGES.format(a=_sha(b"a"), b=_sha(b"b"))).encode()
    release = release or ("Origin: Pulp 3\nSHA256:\n"
                          f" {_sha(text)} {len(text)} all/binary-amd64/Packages\n"
                          f" {_sha(text)} {len(text)} all/binary-arm64/Packages\n")
    calls = []

    def get(url):
        calls.append(url)
        if url.endswith("/InRelease"):
            return io.BytesIO(b"signiert")
        if url.endswith("/Packages"):
            return io.BytesIO(text)
        return io.BytesIO(files[url.rsplit("/", 1)[1]])
    monkeypatch.setattr(m, "_get", get)
    monkeypatch.setattr(m, "verify_inrelease", lambda data, keyring: release)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.setenv("PULP_URL", "http://pulp.example")
    args = type("A", (), {"channel": "testing", "dir": str(tmp_path / "out"), "base": None, "keyring": "k.asc"})
    return m.cmd_export(args), calls


def test_export_laedt_und_prueft(tmp_path, monkeypatch):
    rc, calls = _export(tmp_path, monkeypatch)
    assert rc == 0
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == sorted(FILES)
    # InRelease, dann Packages je Architektur aus dem Kanal testing; Paket
    # all nur einmal geladen
    assert calls[:2] == [f"{BASE}/dists/default/InRelease", f"{BASE}/dists/default/all/binary-amd64/Packages"]
    assert sum(c.endswith("beispiel-all_1_all.deb") for c in calls) == 1


def test_export_paket_hash_falsch(tmp_path, monkeypatch):
    with pytest.raises(Exception, match="passt nicht zu Packages"):
        _export(tmp_path, monkeypatch, packages=PACKAGES.format(a="0" * 64, b="1" * 64))
    assert not list((tmp_path / "out").glob("*"))


def test_export_packages_hash_falsch(tmp_path, monkeypatch):
    with pytest.raises(Exception, match="passt nicht zu InRelease"):
        _export(tmp_path, monkeypatch, release="SHA256:\n " + "0" * 64 + " 1 all/binary-amd64/Packages\n")


def test_release_sha256():
    m = load()
    text = "Origin: x\nMD5sum:\n aa 1 all/binary-amd64/Packages\nSHA256:\n bb 1 all/binary-amd64/Packages\nDate: y\n"
    assert m.release_sha256(text) == {"all/binary-amd64/Packages": "bb"}
