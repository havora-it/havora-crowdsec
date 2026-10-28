"""Mit echtem cscli gegen die Datenbank (tests/ci.sh, im Wegwerf-Container)."""

import json
import os
import subprocess

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("HAVORA_TEST_CSCLI") != "1",
                                reason="nur in tests/ci.sh (echtes cscli, verändert das System)")


def decisions(scenario_prefix):
    out = subprocess.run(["cscli", "decisions", "list", "-l", "0", "-o", "json"],
                         capture_output=True, text=True, check=True).stdout
    alerts = json.loads(out or "null") or []
    return [d for a in alerts for d in a.get("decisions") or [] if d["scenario"].startswith(scenario_prefix)]




def test_import_ohne_doppelte(hc, tmp_path):
    lst = tmp_path / "liste.txt"
    lst.write_text("203.0.113.7\n198.51.100.0/24\n2001:db8::/32\n10.0.0.0/8\n")
    spec = {"name": "ci", "url": f"file://{lst}", "format": "values", "interval": "1h",
            "duration": "4h", "builtin": False}
    hc.import_list(spec, [], now=1000)
    first = decisions("havora-list:ci:")
    assert sorted(d["value"] for d in first) == ["198.51.100.0/24", "2001:db8::/32", "203.0.113.7"]
    assert {d["scenario"] for d in first} == {"havora-list:ci:a"}
    assert {d["scope"] for d in first} == {"Ip", "Range"}
    hc.import_list(spec, [], now=1000 + 3600)
    second = decisions("havora-list:ci:")
    assert {d["scenario"] for d in second} == {"havora-list:ci:b"}
    assert len(second) == 3
    hc.remove_stale_lists(set())
    assert decisions("havora-list:ci:") == []


def test_allowlist(hc):
    settings = {"allowlist": {"networks": [{"value": "10.77.0.0/24", "comment": "WireGuard-Netz"},
                                           {"value": "198.51.100.20", "comment": "crowdsec.allowlist"}],
                              "hosts": []}}
    assert hc.sync_allowlist(settings) is True
    assert hc.sync_allowlist(settings) is False
    blocked = subprocess.run(["cscli", "decisions", "add", "-i", "198.51.100.20", "-d", "1h"],
                             capture_output=True, text=True)
    assert blocked.returncode != 0 and "allowlist" in blocked.stderr
    settings["allowlist"]["networks"].pop()
    assert hc.sync_allowlist(settings) is True
    items = json.loads(subprocess.run(["cscli", "allowlists", "inspect", "havora", "-o", "json"],
                                      capture_output=True, text=True, check=True).stdout)["items"]
    assert [i["value"] for i in items] == ["10.77.0.0/24"]
