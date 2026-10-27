import json

import pytest

from conftest import FIXTURES


def spec(path, **extra):
    return dict({"name": "e2e", "url": f"file://{path}", "format": "values", "interval": "1h",
                 "duration": "4h", "builtin": False}, **extra)


def imports(fake):
    return [c for c in fake.commands("cscli", "decisions", "import")]


def test_import_und_generationswechsel(hc, fake_run, tmp_path):
    lst = tmp_path / "liste.txt"
    lst.write_text("203.0.113.7\n198.51.100.0/24\n10.0.0.0/8\n")
    assert hc.import_list(spec(lst), [], now=1000) is True
    first = imports(fake_run)
    assert len(first) == 2
    ip_call = next(c for c in first if "ip" in c[c.index("--scope") + 1:c.index("--scope") + 2])
    assert ip_call[ip_call.index("--reason") + 1] == "havora-list:e2e:a"
    assert ip_call[ip_call.index("--duration") + 1] == "4h"
    assert fake_run.commands("cscli", "decisions", "delete")[-1][-1] == "havora-list:e2e:b"
    state = json.loads((tmp_path / "srv/hv/crowdsec/lists/e2e.json").read_text())
    assert state["count"] == 2 and state["generation"] == "a" and state["dropped"] == {"reserviertes Netz": 1}
    # Nicht fällig
    assert hc.import_list(spec(lst), [], now=1000 + 1800) is None
    # Fällig: neue Generation b, danach a löschen
    assert hc.import_list(spec(lst), [], now=1000 + 3600) is True
    assert fake_run.commands("cscli", "decisions", "delete")[-1][-1] == "havora-list:e2e:a"
    assert imports(fake_run)[-1][imports(fake_run)[-1].index("--reason") + 1] == "havora-list:e2e:b"


def test_dateiinhalt_der_werte(hc, monkeypatch, tmp_path):
    seen = {}

    def run(argv, check=True, input=None):
        import subprocess
        if "import" in argv:
            scope = argv[argv.index("--scope") + 1]
            seen[scope] = open(argv[argv.index("-i") + 1]).read().split()
        return subprocess.CompletedProcess(argv, 0, "", "")
    monkeypatch.setattr(hc, "run", run)
    lst = tmp_path / "liste.txt"
    lst.write_text("203.0.113.7\n198.51.100.0/24\n2001:db8::/32\n")
    hc.import_list(spec(lst), [])
    assert seen == {"ip": ["203.0.113.7"], "range": ["198.51.100.0/24", "2001:db8::/32"]}


def test_abruf_scheitert_decisions_bleiben(hc, fake_run, tmp_path):
    with pytest.raises(hc.Error, match="bisherige Decisions bleiben"):
        hc.import_list(spec(tmp_path / "fehlt.txt"), [], now=1000)
    assert fake_run.commands("cscli", "decisions") == []
    state = json.loads((tmp_path / "srv/hv/crowdsec/lists/e2e.json").read_text())
    assert state["ok"] is False and "fehlt.txt" in state["error"]


def test_leere_liste_aendert_nichts(hc, fake_run, tmp_path):
    lst = tmp_path / "liste.txt"
    lst.write_text("# leer\n10.0.0.0/8\n")
    assert hc.import_list(spec(lst), [], now=1000) is True
    assert fake_run.commands("cscli", "decisions") == []


def test_zu_gross(hc, fake_run, tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "MAX_BYTES", 10)
    lst = tmp_path / "liste.txt"
    lst.write_text("203.0.113.7\n198.51.100.0/24\n")
    with pytest.raises(hc.Error, match="größer als"):
        hc.import_list(spec(lst), [], now=1000)
    assert fake_run.commands("cscli", "decisions") == []


def test_304_nimmt_den_letzten_stand(hc, fake_run, tmp_path, monkeypatch):
    data = (FIXTURES / "lists" / "drop_v4.json").read_bytes()
    answers = [(data, '"etag1"', "Tue, 27 Oct 2026 18:13:55 GMT"), (None, '"etag1"', None)]
    seen_states = []

    def fetch(s, state):
        seen_states.append(dict(state))
        return answers.pop(0)
    monkeypatch.setattr(hc, "fetch", fetch)
    s = dict(spec("/x", format="spamhaus", name="spamhaus-drop", interval="24h", duration="72h",
                  min_interval="1h", attribution="Spamhaus"))
    hc.import_list(s, [], now=1000)
    hc.import_list(s, [], now=1000 + 86400)
    assert seen_states[1]["etag"] == '"etag1"'
    assert len(imports(fake_run)) == 2   # zweimal nur range
    state = json.loads((tmp_path / "srv/hv/crowdsec/lists/spamhaus-drop.json").read_text())
    assert state["copyright"] == "(c) 2026 The Spamhaus Project SLU"
    assert state["count"] == 2 and state["generation"] == "b"


def test_fehler_frueher_wiederholen(hc, fake_run, tmp_path):
    lst = tmp_path / "liste.txt"
    s = spec(lst, interval="24h", duration="72h", min_interval="1h")
    with pytest.raises(hc.Error):
        hc.import_list(s, [], now=1000)
    lst.write_text("203.0.113.7\n")
    assert hc.import_list(s, [], now=1000 + 1800) is None
    assert hc.import_list(s, [], now=1000 + 3600) is True


def test_entfernte_liste_wird_geloescht(hc, fake_run, tmp_path):
    directory = tmp_path / "srv/hv/crowdsec/lists"
    directory.mkdir(parents=True)
    (directory / "alt.json").write_text("{}")
    (directory / "alt.data").write_text("x")
    (directory / "spamhaus-drop.json").write_text("{}")
    hc.remove_stale_lists({"spamhaus-drop"})
    assert [c[-1] for c in fake_run.commands("cscli", "decisions", "delete")] == [
        "havora-list:alt:a", "havora-list:alt:b"]
    assert sorted(p.name for p in directory.iterdir()) == ["spamhaus-drop.json"]


def test_token_nicht_im_stand(hc, fake_run, tmp_path, monkeypatch):
    sent = {}

    class Response:
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return b"203.0.113.7\n"

    def urlopen(request, timeout):
        sent.update(request.headers)
        return Response()
    monkeypatch.setattr(hc.urllib.request, "urlopen", urlopen)
    s = spec("x", url="https://example.org/liste?x=1", token="GEHEIM")
    hc.import_list(s, [], now=1000)
    assert sent["Authorization"] == "Bearer GEHEIM"
    text = (tmp_path / "srv/hv/crowdsec/lists/e2e.json").read_text()
    assert "GEHEIM" not in text and "x=1" not in text


def test_nur_https(hc, tmp_path):
    with pytest.raises(hc.Error, match="nur https"):
        hc.fetch({"url": "http://example.org/x"}, {})
