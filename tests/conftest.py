import copy
import importlib.machinery
import importlib.util
import ipaddress
import json
import subprocess
from pathlib import Path

import jinja2
import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"


def load_tool():
    loader = importlib.machinery.SourceFileLoader("havora_crowdsec", str(ROOT / "sbin" / "havora-crowdsec"))
    spec = importlib.util.spec_from_loader("havora_crowdsec", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture
def hc(tmp_path, monkeypatch):
    """havora-crowdsec als Modul, Pfade unter tmp_path, ohne cscli/systemctl."""
    monkeypatch.setenv("HAVORA_CROWDSEC_ROOT", str(tmp_path))
    module = load_tool()
    module.ROOT = tmp_path
    catalog = tmp_path / "usr/share/havora-crowdsec/blocklists.json"
    catalog.parent.mkdir(parents=True)
    catalog.write_text((ROOT / "share" / "blocklists.json").read_text())
    return module


class FakeRun:
    """Ersatz für run(): merkt sich Aufrufe, Antworten je Befehlspräfix."""

    def __init__(self):
        self.calls = []
        self.responses = []   # (präfix-tupel, rc, stdout)

    def respond(self, prefix, stdout="", rc=0):
        self.responses.insert(0, (tuple(prefix), rc, stdout))

    def commands(self, *prefix):
        return [c for c in self.calls if tuple(c[:len(prefix)]) == prefix]


@pytest.fixture
def fake_run(hc, monkeypatch):
    fake = FakeRun()

    def run(argv, check=True, input=None):
        argv = [a for a in argv if a != "--error"]
        fake.calls.append(argv)
        for prefix, rc, stdout in fake.responses:
            if tuple(argv[:len(prefix)]) == prefix:
                break
        else:
            rc, stdout = 0, ""
        if check and rc != 0:
            raise hc.Error(f"{argv[0]}: Fehler")
        return subprocess.CompletedProcess(argv, rc, stdout, "")

    monkeypatch.setattr(hc, "run", run)
    return fake


# --- Rendern wie havora-core (havora/render.py), ohne havora-core ----------

def _network(value):
    return str(ipaddress.ip_interface(value).network)


def _ip(value):
    return str(ipaddress.ip_interface(value).ip)


def schema_defaults(schema, instance, root=None):
    """Vereinfachtes apply_defaults von havora-core (nur properties/default/$ref)."""
    root = root or schema
    while "$ref" in schema:
        target = root
        for part in schema["$ref"][2:].split("/"):
            target = target[part]
        schema = {**target, **{k: v for k, v in schema.items() if k != "$ref"}}
    for key, sub in schema.get("properties", {}).items():
        resolved = sub
        while "$ref" in resolved:
            target = root
            for part in resolved["$ref"][2:].split("/"):
                target = target[part]
            resolved = {**target, **{k: v for k, v in resolved.items() if k != "$ref"}}
        if key not in instance:
            if "default" in resolved:
                instance[key] = copy.deepcopy(resolved["default"])
            elif "properties" in resolved and not resolved.get("required"):
                instance[key] = {}
            else:
                continue
        if isinstance(instance[key], dict):
            schema_defaults(resolved, instance[key], root)
        elif isinstance(instance[key], list) and isinstance(resolved.get("items"), dict):
            for item in instance[key]:
                if isinstance(item, dict):
                    schema_defaults(resolved["items"], item, root)
    return instance


@pytest.fixture
def fragment():
    schema = json.loads((ROOT / "module" / "schema.json").read_text())
    # $defs aus dem Kernschema, auf die das Fragment verweist
    schema["$defs"]["label"] = {"type": "string", "pattern": "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"}
    schema["$defs"]["secret_ref"] = {"type": "string", "pattern": "^secret:[a-z0-9_]+$"}
    return schema


def base_config():
    return {
        "access": {
            "wireguard": {"address": "10.77.0.1/24", "listen_port": 51820, "peers": [
                {"name": "spille-admin", "public_key": "x", "allowed_ips": ["10.77.0.10/32"],
                 "endpoint": "198.51.100.5:51820"},
                {"name": "tang", "public_key": "y", "allowed_ips": ["10.77.0.20/32"]},
            ]},
            "internal_networks": ["192.168.10.0/24"],
        },
        "storage": {"pool": "rpool", "encryption": {"method": "tang-sss", "tang": {
            "threshold": 1, "servers": [{"url": "http://tang.example.org", "thp": "abc"}]}}},
        "monitoring": {"checkmk": {"server": "monitor.example.org", "site": "kunden"}},
        "backup": {"zsync": {"enabled": True, "target": "backup.example.org", "target_dataset": "x"}},
        "modules": {"optional": []},
    }


@pytest.fixture
def make_config(fragment):
    def make(crowdsec=None, **overrides):
        config = base_config()
        config.update(overrides)
        config["crowdsec"] = copy.deepcopy(crowdsec) if crowdsec is not None else {}
        schema_defaults(fragment["properties"]["crowdsec"], config["crowdsec"], fragment)
        return config
    return make


@pytest.fixture
def render():
    def render(template, config, secrets=None, facts=None):
        secrets = secrets if secrets is not None else {"crowdsec_bouncer_key": "SCHLUESSEL"}
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(ROOT / "module" / "templates")),
                                 undefined=jinja2.StrictUndefined, keep_trailing_newline=True,
                                 autoescape=False)
        env.filters["network"] = _network
        env.filters["ip"] = _ip
        env.globals.update(config=config, facts=facts or {}, home=None, secret=lambda n: secrets[n])
        return env.get_template(template).render()
    return render
