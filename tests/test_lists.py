import json


def catalog(hc):
    return json.loads(hc.path(hc.CATALOG).read_text())


def test_vorgaben_nur_spamhaus(hc, make_config):
    settings = make_config()["crowdsec"]
    lists, errors = hc.active_lists(settings, catalog(hc))
    assert errors == []
    assert [s["name"] for s in lists] == ["spamhaus-drop", "spamhaus-dropv6"]
    assert all(s["attribution"].startswith("Spamhaus") for s in lists)
    assert all(hc.seconds(s["interval"]) >= 3600 for s in lists)


def test_eigene_liste_duration_zu_kurz(hc, make_config):
    settings = make_config({"blocklists": [{"name": "x", "url": "https://example.org/x", "interval": "1h",
                                            "duration": "90m"}]})["crowdsec"]
    lists, errors = hc.active_lists(settings, catalog(hc))
    assert "x" not in [s["name"] for s in lists]
    assert "2 × interval" in errors[0]


def test_name_einer_mitgelieferten_liste(hc, make_config):
    settings = make_config({"blocklists": [{"name": "feodo", "url": "https://example.org/x"}]})["crowdsec"]
    _, errors = hc.active_lists(settings, catalog(hc))
    assert "mitgelieferten" in errors[0]


def test_doppelte_namen(hc, make_config):
    entry = {"name": "x", "url": "https://example.org/x"}
    settings = make_config({"blocklists": [entry, entry]})["crowdsec"]
    lists, errors = hc.active_lists(settings, catalog(hc))
    assert [s["name"] for s in lists] == ["spamhaus-drop", "spamhaus-dropv6"]
    assert "doppelt" in errors[0]


def test_mindestabstand_spamhaus(hc, make_config):
    data = catalog(hc)
    data["spamhaus-drop"]["interval"] = "30m"
    lists, errors = hc.active_lists(make_config()["crowdsec"], data)
    assert "Nutzungsbedingungen" in errors[0]
