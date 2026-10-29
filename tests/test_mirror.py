"""mirror/havora-mirror: Auswahl der Pakete und Versionsvergleich (ohne Pulp)."""
import importlib.machinery
import importlib.util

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
