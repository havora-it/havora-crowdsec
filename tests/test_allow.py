"""crowdsec.allowlist: Prüfung, havora crowdsec allow list|add|remove, Sperren aufheben, Bouncer-Tabelle."""

import io
import json
import shutil
import subprocess
import sys
import types

import jsonschema
import pytest
import yaml

from conftest import ROOT


# --- Prüfung der Einträge ------------------------------------------------------

@pytest.mark.parametrize("value, expected", [
    ("198.51.100.20", "198.51.100.20"),
    ("198.51.100.20/32", "198.51.100.20"),
    ("203.0.113.0/24", "203.0.113.0/24"),
    ("2001:db8:1::/48", "2001:db8:1::/48"),
    ("2001:DB8::1", "2001:db8::1"),
    (" 192.0.2.7 ", "192.0.2.7"),
])
def test_adresse_gueltig(hc, value, expected):
    assert hc.allow_address(value)[0] == expected


@pytest.mark.parametrize("value, text", [
    ("0.0.0.0/0", "zu groß"),
    ("::/0", "zu groß"),
    ("10.0.0.0/7", "zu groß"),
    ("2001::/15", "zu groß"),
    ("büro", "keine IPv4"),
    ("198.51.100.300", "keine IPv4"),
    ("", "fehlt"),
    ("0.0.0.0", "keine Absenderadresse"),
    ("224.0.0.1", "keine Absenderadresse"),
    ("127.0.0.1", "Loopback"),
])
def test_adresse_ungueltig(hc, value, text):
    with pytest.raises(hc.Error, match=text):
        hc.allow_address(value)


def test_grosses_netz_warnt(hc):
    value, warnings = hc.allow_address("100.0.0.0/8")
    assert value == "100.0.0.0/8"
    assert any("sehr großes Netz" in w and "16.777.216" in w for w in warnings)
    assert hc.allow_address("203.0.113.0/24")[1] == []
    assert hc.allow_address("2001:db8::/32")[1] and not hc.allow_address("2001:db8::/48")[1]


def test_hostbits_werden_normalisiert(hc):
    value, warnings = hc.allow_address("203.0.113.7/24")
    assert value == "203.0.113.0/24" and any("Hostbits" in w for w in warnings)


@pytest.mark.parametrize("comment", ['a"b', "a\\b", "zeile\nzwei", "x" * 201])
def test_kommentar_ungueltig(hc, comment):
    with pytest.raises(hc.Error):
        hc.allow_comment(comment)


def test_pruefung_der_konfiguration(hc):
    ok = {"crowdsec": {"allowlist": ["198.51.100.20", {"address": "203.0.113.0/24", "comment": "Büro"}]}}
    assert hc.check_allowlist(ok) == []
    bad = {"crowdsec": {"allowlist": ["0.0.0.0/0", "198.51.100.20", {"address": "198.51.100.20/32"}]}}
    errors = hc.check_allowlist(bad)
    assert len(errors) == 2
    assert "Eintrag 1" in errors[0] and "zu groß" in errors[0]
    assert "Eintrag 3" in errors[1] and "schon in Eintrag 2" in errors[1]
    assert hc.check_allowlist({}) == []


def test_allow_check_ueber_stdin_ohne_root(hc, monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"crowdsec": {"allowlist": ["::/0"]}})))
    assert hc.main(["allow", "check"]) == 1
    assert "crowdsec.allowlist: Eintrag 1: ::/0 ist zu groß" in capsys.readouterr().out
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"crowdsec": {"allowlist": []}})))
    assert hc.main(["allow", "check"]) == 0


def test_pruefskript_im_modul():
    script = ROOT / "module" / "scripts" / "check-allowlist"
    assert script.stat().st_mode & 0o111
    assert "havora-crowdsec allow check" in script.read_text()
    meta = yaml.safe_load((ROOT / "module" / "module.yaml").read_text())
    assert {"run": "scripts/check-allowlist", "path": "crowdsec/allowlist"} in meta["checks"]


# --- Schema und havora.json ----------------------------------------------------

def test_schema_eintraege_mit_kommentar(fragment):
    validator = jsonschema.Draft202012Validator(fragment)
    good = {"crowdsec": {"allowlist": ["198.51.100.20", {"address": "203.0.113.0/24", "comment": "Büro"},
                                      {"address": "2001:db8::/48"}]}}
    assert list(validator.iter_errors(good)) == []
    for bad in ([{"comment": "ohne Adresse"}], [{"address": "x y"}], [{"address": "1.2.3.4", "extra": 1}],
                [{"address": "1.2.3.4", "comment": 'mit "Anführung"'}], [{"address": "1.2.3.4", "comment": "x" * 201}]):
        assert list(validator.iter_errors({"crowdsec": {"allowlist": bad}})), bad


def test_einstellungen_mit_kommentar_und_herkunft(render, make_config):
    config = make_config({"allowlist": ["198.51.100.20", {"address": "203.0.113.0/24", "comment": "Büro"}]})
    data = json.loads(render("havora.json.j2", config))
    networks = data["allowlist"]["networks"]
    mine = [n for n in networks if n["origin"] == "allowlist"]
    assert mine == [{"value": "198.51.100.20", "comment": "crowdsec.allowlist", "origin": "allowlist"},
                    {"value": "203.0.113.0/24", "comment": "Büro", "origin": "allowlist"}]
    assert {n["origin"] for n in networks} == {"wireguard", "wireguard-peer", "internal_networks", "allowlist"}
    assert {h["origin"] for h in data["allowlist"]["hosts"]} == {"wireguard-peer", "tang", "zsync"}
    assert data["exempt_ports"] == [{"port": 51820, "proto": "udp", "comment": "WireGuard"}]


# --- Bouncer: eigene Tabelle, WireGuard-Port ausgenommen ----------------------

def test_bouncer_set_only(render, make_config):
    data = yaml.safe_load(render("bouncer.yaml.local.j2", make_config()))
    for family in ("ipv4", "ipv6"):
        assert data["nftables"][family] == {"enabled": True, "set-only": True, "table": "havora-crowdsec"}
    assert data["blacklists_ipv4"] == "crowdsec-blacklists" and data["blacklists_ipv6"] == "crowdsec6-blacklists"


def test_bouncer_tabelle(render, make_config):
    config = make_config()
    config["access"]["wireguard"]["listen_port"] = 51999
    text = render("bouncer.nft.j2", config)
    assert "elements = { 51999 }" in text
    assert "type filter hook input priority -10; policy accept;" in text
    rules = [line.strip() for line in text.splitlines()]
    # Reihenfolge: Ausnahmen vor den Sperren
    assert rules.index('udp dport @exempt_udp accept comment "WireGuard: nie sperren"') < \
        rules.index("ip saddr @crowdsec-blacklists drop")
    # Sets, die der Bouncer füllt: Namen wie in bouncer.yaml.local, mit Zeitablauf
    data = yaml.safe_load(render("bouncer.yaml.local.j2", config))
    for name in (data["blacklists_ipv4"], data["blacklists_ipv6"]):
        assert f"set {name} {{" in text
    assert text.count("flags timeout") == 2
    # alte Tabellen bis 0.4 verschwinden
    assert "delete table ip crowdsec\n" in text and "delete table ip6 crowdsec6\n" in text


@pytest.mark.skipif(not shutil.which("nft"), reason="nft fehlt")
def test_bouncer_tabelle_mit_nft(render, make_config, tmp_path):
    f = tmp_path / "bouncer.nft"
    f.write_text(render("bouncer.nft.j2", make_config()))
    result = subprocess.run(["nft", "-c", "-f", str(f)], capture_output=True, text=True)
    if result.returncode != 0 and "Operation not permitted" in result.stderr:
        pytest.skip("nft -c braucht CAP_NET_ADMIN")
    assert result.returncode == 0, result.stderr


def test_bouncer_laedt_tabelle_vor_der_pruefung(render, make_config):
    text = render("bouncer.service.conf.j2", make_config())
    pre = [line.split("=", 1)[1] for line in text.splitlines() if line.startswith("ExecStartPre=")]
    assert pre == ["", "/usr/sbin/nft -f /etc/havora/crowdsec/bouncer.nft",
                   "/usr/bin/crowdsec-firewall-bouncer -c /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml -t"]
    meta = yaml.safe_load((ROOT / "module" / "module.yaml").read_text())
    dests = [e["dest"] for e in meta["files"]]
    nft = next(e for e in meta["files"] if e["template"] == "bouncer.nft.j2")
    assert nft["dest"] == "/etc/havora/crowdsec/bouncer.nft"
    assert nft["check"][:2] == ["unshare", "--net"]
    assert "crowdsec-firewall-bouncer.service" in nft["reload"] and nft["restart"]
    # vor dem Overlay des Bouncers, dessen Prüfung die Datei lädt
    assert dests.index(nft["dest"]) < dests.index("/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml.local")


# --- Sperren aufheben ----------------------------------------------------------

def test_sperren_aufheben_adresse(hc, fake_run):
    fake_run.respond(["cscli", "decisions", "delete"], "")
    hc.lift_bans("198.51.100.20")
    assert fake_run.commands("cscli", "decisions", "delete") == [["cscli", "decisions", "delete", "-i", "198.51.100.20"]]


def test_sperren_aufheben_netz_zaehlt(hc, monkeypatch):
    calls = []

    def run(argv, check=True, input=None, timeout=None):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, "", 'level=info msg="2 decision(s) deleted"\n')
    monkeypatch.setattr(hc, "run", run)
    assert hc.lift_bans("203.0.113.0/24") == 4
    assert calls == [["cscli", "decisions", "delete", "-r", "203.0.113.0/24"],
                     ["cscli", "decisions", "delete", "-r", "203.0.113.0/24", "--contained"]]


def test_sperren_aufheben_ohne_lapi_warnt(hc, fake_run, capsys):
    fake_run.respond(["cscli", "decisions", "delete"], "connection refused", rc=1)
    assert hc.lift_bans("198.51.100.20") == 0
    assert "nicht aufgehoben" in capsys.readouterr().err


def test_sync_hebt_sperren_neuer_eintraege_auf(hc, fake_run, render, make_config):
    settings = json.loads(render("havora.json.j2", make_config({"allowlist": ["198.51.100.20"]})))
    have = [n["value"] for n in settings["allowlist"]["networks"] if n["value"] != "198.51.100.20"]
    fake_run.respond(["cscli", "allowlists", "inspect"], json.dumps(
        {"items": [{"value": hc.normalize(v)} for v in have]}))
    hc.sync_allowlist(settings, lambda entry: [])
    assert fake_run.commands("cscli", "decisions", "delete") == [["cscli", "decisions", "delete", "-i", "198.51.100.20"]]


# --- havora crowdsec allow list|add|remove ------------------------------------

class FakeAnswers:
    """Nachbau von havora.module_api.Answers (nur was allow braucht)."""

    def __init__(self, items, save_error=None):
        self.data = {"crowdsec": {"allowlist": list(items)}}
        self.original = json.dumps(self.data)
        self.save_error = save_error
        self.saved = None
        self.applied = 0

    def items(self, path):
        return list(self.data["crowdsec"]["allowlist"])

    def add_item(self, path, item):
        self.data["crowdsec"]["allowlist"].append(item)

    def update_item(self, path, index, item):
        self.data["crowdsec"]["allowlist"][index] = item

    def remove_item(self, path, index):
        del self.data["crowdsec"]["allowlist"][index]

    @property
    def changed(self):
        return json.dumps(self.data) != self.original

    def save(self):
        if self.save_error:
            raise self.save_error
        self.saved = self.items(None)
        return True

    def apply(self):
        print("apply-Ausgabe")
        self.applied += 1
        return 0


@pytest.fixture
def core(hc, monkeypatch, tmp_path):
    """Ersatz für havora.module_api und havora.answers_tx; havora.json im angewendeten Stand."""
    class HavoraError(Exception):
        pass

    class Busy(HavoraError):
        pass

    class Conflict(HavoraError):
        pass

    class Invalid(HavoraError):
        pass

    answers_tx = types.SimpleNamespace(Busy=Busy, Conflict=Conflict, set_command=lambda c: None)
    state = types.SimpleNamespace(answers=FakeAnswers([]), Busy=Busy, Conflict=Conflict, Invalid=Invalid)
    module_api = types.SimpleNamespace(Invalid=Invalid, open_answers=lambda config, modules: state.answers)
    monkeypatch.setattr(hc, "_core", lambda: (module_api, answers_tx))
    monkeypatch.setattr(hc, "lift_bans", lambda value: state.__dict__.setdefault("lifted", []).append(value) or 1)
    settings = tmp_path / "etc/havora/crowdsec/havora.json"
    settings.parent.mkdir(parents=True)
    settings.write_text(json.dumps({
        "allowlist": {"networks": [
            {"value": "10.77.0.0/24", "comment": "WireGuard-Netz", "origin": "wireguard"},
            {"value": "198.51.100.20", "comment": "Büro", "origin": "allowlist"}],
            "hosts": [{"value": "http://tang.example.org", "kind": "url", "comment": "Tang-Server",
                       "origin": "tang"}]},
        "exempt_ports": [{"port": 51820, "proto": "udp", "comment": "WireGuard"}]}))
    return state


def test_allow_list(hc, core, capsys):
    core.answers = FakeAnswers([{"address": "198.51.100.20", "comment": "Büro"}, "203.0.113.0/24"])
    assert hc.main(["allow", "list", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["entries"] == [
        {"address": "198.51.100.20", "comment": "Büro", "valid": True, "warnings": [], "applied": True},
        {"address": "203.0.113.0/24", "comment": "", "valid": True, "warnings": [], "applied": False}]
    assert [a["origin"] for a in doc["automatic"]] == ["wireguard", "tang"]
    assert doc["exempt_ports"] == [{"port": 51820, "proto": "udp", "comment": "WireGuard"}]
    assert "nie" in doc["note"]
    assert hc.main(["allow", "list"]) == 0
    text = capsys.readouterr().out
    assert "[apply ausstehend]" in text and "Nie gesperrt: Port 51820/udp" in text


def test_allow_add_mit_kommentar(hc, core, capsys):
    assert hc.main(["allow", "add", "203.0.113.7/24", "--comment", "Filiale", "--no-apply", "--json"]) == 0
    captured = capsys.readouterr()
    doc = json.loads(captured.out)
    assert core.answers.saved == [{"address": "203.0.113.0/24", "comment": "Filiale"}]
    assert doc["changed"] and doc["address"] == "203.0.113.0/24" and doc["lifted"] == 1
    assert any("Hostbits" in w for w in doc["warnings"])
    assert core.lifted == ["203.0.113.0/24"] and core.answers.applied == 0
    assert "nie" in captured.err and "Wirksam mit havora apply" in captured.err


def test_allow_add_ohne_kommentar_als_text_und_apply(hc, core, capsys):
    assert hc.main(["allow", "add", "192.0.2.1"]) == 0
    assert core.answers.saved == ["192.0.2.1"] and core.answers.applied == 1
    assert "apply-Ausgabe" in capsys.readouterr().out


def test_allow_add_json_apply_ausgabe_nach_stderr(hc, core, capsys):
    assert hc.main(["allow", "add", "192.0.2.1", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["applied"] is True and "apply-Ausgabe" in captured.err


def test_allow_add_schon_da(hc, core, capsys):
    core.answers = FakeAnswers([{"address": "198.51.100.20", "comment": "Büro"}])
    assert hc.main(["allow", "add", "198.51.100.20/32", "--comment", "Büro", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert not doc["changed"] and doc["lifted"] is None and core.answers.applied == 0


def test_allow_add_kommentar_aendern(hc, core, capsys):
    core.answers = FakeAnswers(["198.51.100.20"])
    assert hc.main(["allow", "add", "198.51.100.20", "--comment", "Büro neu", "--no-apply"]) == 0
    assert core.answers.saved == [{"address": "198.51.100.20", "comment": "Büro neu"}]


def test_allow_add_automatisch_schon_ausgenommen(hc, core, capsys):
    assert hc.main(["allow", "add", "10.77.0.5", "--no-apply", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert any("automatisch ausgenommen: WireGuard-Netz (10.77.0.0/24)" in w for w in doc["warnings"])


@pytest.mark.parametrize("address", ["0.0.0.0/0", "kaputt"])
def test_allow_add_ungueltig(hc, core, capsys, address):
    assert hc.main(["allow", "add", address, "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["ok"] is False and core.answers.saved is None


def test_allow_add_konflikt_und_sperre(hc, core, capsys):
    core.answers = FakeAnswers([], save_error=core.Conflict("Antwortdatei inzwischen geändert"))
    assert hc.main(["allow", "add", "192.0.2.1", "--json"]) == 4
    assert json.loads(capsys.readouterr().out)["conflict"] is True
    core.answers = FakeAnswers([], save_error=core.Busy("apply läuft"))
    assert hc.main(["allow", "add", "192.0.2.1", "--json"]) == 5
    core.answers = FakeAnswers([], save_error=core.Invalid("crowdsec/allowlist: falsch"))
    assert hc.main(["allow", "add", "192.0.2.1", "--json"]) == 1
    assert not hasattr(core, "lifted"), "ohne Schreiben keine Sperren aufheben"


def test_allow_remove(hc, core, capsys):
    core.answers = FakeAnswers([{"address": "198.51.100.20", "comment": "Büro"}, "203.0.113.0/24"])
    assert hc.main(["allow", "remove", "198.51.100.20", "--no-apply", "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert core.answers.saved == ["203.0.113.0/24"] and doc["comment"] == "Büro"
    assert not hasattr(core, "lifted")


def test_allow_remove_automatisch_geht_nicht(hc, core, capsys):
    assert hc.main(["allow", "remove", "10.77.0.0/24", "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert "automatisch ausgenommen" in doc["errors"][0]
    assert hc.main(["allow", "remove", "192.0.2.99"]) == 1
    assert "steht nicht in crowdsec.allowlist" in capsys.readouterr().err


def test_sperren_aufheben_zeitgrenze(hc, monkeypatch, capsys):
    def run(argv, check=True, input=None, timeout=None):
        assert timeout == hc.LIFT_TIMEOUT
        raise hc.Error("cscli decisions delete …: keine Antwort nach 30 s")
    monkeypatch.setattr(hc, "run", run)
    assert hc.lift_bans("198.51.100.20") == 0
    assert "keine Antwort" in capsys.readouterr().err
