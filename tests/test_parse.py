import ipaddress

import pytest

from conftest import FIXTURES


def nets(*values):
    return [ipaddress.ip_network(v) for v in values]


def test_values_mit_kommentaren(hc):
    networks, invalid, meta = hc.parse((FIXTURES / "lists" / "values.txt").read_bytes(), "values")
    assert ipaddress.ip_network("198.51.100.0/24") in networks
    assert invalid == 2          # kein-eintrag, 192.0.2.300
    assert meta == {}


def test_filter_reservierte_netze_allowlist_und_doppelte(hc):
    networks, _, _ = hc.parse((FIXTURES / "lists" / "values.txt").read_bytes(), "values")
    allow = nets("10.77.0.0/24", "10.77.0.10/32", "192.168.10.0/24")
    kept, dropped = hc.filter_networks(networks, allow)
    assert kept == nets("203.0.113.7/32", "198.51.100.0/24", "2001:db8::/32", "2001:db8:1::5/128")
    assert dropped["doppelt"] == 1
    # 10/8, 127.0.0.1, 192.168.10.5 (RFC 1918), 10.77.0.10, CGNAT, Link-local,
    # Multicast; fe80::1, ff02::1, ::1
    assert dropped["reserviertes Netz"] == 10
    # 2.0.0.0/7 (kürzer als /8), fd00::/8 und 2000::/16 (kürzer als /19)
    assert dropped["zu großes Netz"] == 3
    assert "Allowlist" not in dropped   # 10.77.0.10 ist schon reserviert


def test_filter_allowlist_oeffentlich(hc):
    kept, dropped = hc.filter_networks(nets("198.51.100.0/24", "203.0.113.7/32"), nets("198.51.100.20/32"))
    assert kept == nets("203.0.113.7/32")
    assert dropped == {"Allowlist": 1}


@pytest.mark.parametrize("value", ["0.0.0.0/0", "::/0", "127.0.0.0/8", "10.0.0.0/8", "172.16.5.0/24",
                                   "192.168.0.1", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4",
                                   "240.0.0.1", "255.255.255.255", "::ffff:1.2.3.4", "fc00::1",
                                   "fe80::/10", "ff00::/8"])
def test_nie_importiert(hc, value):
    kept, _ = hc.filter_networks(nets(value), [])
    assert kept == []


def test_spamhaus_mit_metadaten(hc):
    networks, invalid, meta = hc.parse((FIXTURES / "lists" / "drop_v4.json").read_bytes(), "spamhaus")
    assert networks == nets("1.10.16.0/20", "1.19.0.0/16", "10.0.0.0/8")
    assert meta["copyright"] == "(c) 2026 The Spamhaus Project SLU"
    assert invalid == 0


def test_spamhaus_unvollstaendig(hc):
    data = (FIXTURES / "lists" / "drop_v4.json").read_bytes().split(b"\n")
    with pytest.raises(hc.Error, match="Metadatenzeile fehlt"):
        hc.parse(b"\n".join(data[:2]), "spamhaus")
    with pytest.raises(hc.Error, match="2 Einträge statt 3"):
        hc.parse(b"\n".join(data[:1] + data[2:]), "spamhaus")


def test_csv_und_json(hc):
    networks, _, _ = hc.parse((FIXTURES / "lists" / "decisions.csv").read_bytes(), "csv")
    assert networks == nets("203.0.113.9/32", "198.51.100.128/25")
    networks, _, _ = hc.parse((FIXTURES / "lists" / "decisions.json").read_bytes(), "json")
    assert networks == nets("203.0.113.11/32", "203.0.113.12/32")
    with pytest.raises(hc.Error):
        hc.parse(b"{kaputt", "json")


def test_split(hc):
    ips, ranges = hc.split(nets("203.0.113.7/32", "198.51.100.0/24", "2001:db8::1/128"))
    assert ips == ["203.0.113.7", "2001:db8::1"]
    assert ranges == ["198.51.100.0/24"]


@pytest.mark.parametrize("text,value", [("30m", 1800), ("4h", 14400), ("72h", 259200)])
def test_seconds(hc, text, value):
    assert hc.seconds(text) == value


def test_seconds_ungueltig(hc):
    with pytest.raises(hc.Error):
        hc.seconds("1d")
