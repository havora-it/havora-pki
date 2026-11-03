"""Modul pki: Vertrag, Schema, Templates und Quadlet.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals), aber
ohne dessen Paket: Die CI darf das private freehold-core nicht lesen.
"""
import copy
import json
import re
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
DEFS = {"fqdn": {"type": "string", "pattern": r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"}}
CONFIG = {
    "customer": {"id": "firma", "name": "Firma", "timezone": "Europe/Berlin",
                 "legal": {"company": "Muster & Söhne GmbH"}},
    "domain": {"primary": "firma.internal", "mode": "local", "hostnames": {}},
    "access": {"wireguard": {"address": "10.77.0.1/24"}, "internal_networks": ["192.168.10.0/24"]},
    "identity": {"realm": "ad.firma.internal"},
    "proxy": {},
    "pki": {},
}
RULES = ("Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure", "RestartSec=10s", "MemoryHigh=",
         "MemoryMax=", "HealthCmd=")


def with_defaults(schema, value):
    """Standardwerte wie havora.schema.apply_defaults (vereinfacht)."""
    if schema.get("type") == "object" and isinstance(value, dict):
        for key, sub in schema.get("properties", {}).items():
            if key not in value and "default" in sub:
                value[key] = copy.deepcopy(sub["default"])
            if key in value:
                with_defaults(sub, value[key])
    return value


def config(**pki):
    cfg = copy.deepcopy(CONFIG)
    cfg["pki"].update(pki)
    with_defaults(SCHEMA["properties"]["pki"], cfg["pki"])
    return cfg


def hostname_fn(cfg):
    def hostname(name):
        d = cfg["domain"]
        return f"{d.get('hostnames', {}).get(name, name)}.{d['primary']}"
    return hostname


def env(directory, cfg):
    e = jinja2.Environment(loader=jinja2.FileSystemLoader(str(directory)), undefined=jinja2.StrictUndefined,
                           keep_trailing_newline=True)
    e.filters["network"] = lambda text: str(__import__("ipaddress").ip_interface(text).network)
    e.globals.update(config=cfg, home="/srv/hv/pki", hostname=hostname_fn(cfg),
                     secret=lambda name: f"geheim-{name}", exists=lambda pattern: False)
    return e


def render(template, cfg=None):
    cfg = cfg or config()
    return env(MODULE / "templates", cfg).get_template(template).render()


def test_contract():
    assert META["name"] == "pki" and META["package"] == "havora-pki"
    assert META["tier"] == "base"          # Entscheidung 2026-11-02
    assert META["user"] == "hv-pki"
    assert META["requires"] == ["host", "proxy"]
    assert {s["name"] for s in META["secrets"]} == {"pki_password"}
    templates = {f["template"] for f in META["files"]}
    for t in templates:
        assert (MODULE / "templates" / t).is_file()
    for q in META["quadlets"]:
        assert (MODULE / "quadlet" / q["file"]).is_file()
    for f in META["files"]:
        if "{{ home }}" in f["dest"]:
            assert f.get("owner") == "hv-pki", f


def test_internal_name_and_init_hook():
    """Entscheidungen 2026-11-03: ca nur intern, init beim ersten apply (hooks.apply)."""
    import os
    assert META["internal_hostnames"] == ["ca"] and "ca" not in META.get("hostnames", [])
    hook = META["hooks"]["apply"]
    assert hook["run"] == "bin/init" and os.access(MODULE / hook["run"], os.X_OK)
    script = (MODULE / hook["run"]).read_text()
    assert "/usr/sbin/havora-pki init" in script
    # Unit aus enable, die apply vor dem Hook ohne Root erfolglos gestartet hat
    assert "systemctl start havora-pki-trust.service" in script
    # gleiche Bedingung wie der Hinweis: nur solange die Zwischen-CA fehlt
    assert hook["when"] == META["notices"][0]["when"] == "not exists(home ~ '/ca/certs/intermediate_ca.crt')"


def test_schema_valid_and_defaults():
    schema = {"$schema": SCHEMA["$schema"], "$defs": DEFS, **SCHEMA["properties"]["pki"]}
    jsonschema.Draft202012Validator.check_schema(schema)
    v = jsonschema.Draft202012Validator(schema)
    assert not list(v.iter_errors({"domains": ["intern.firma.de"], "server_lifetime": "30d"}))
    assert list(v.iter_errors({"domains": ["Firma.local!"]}))
    assert list(v.iter_errors({"server_lifetime": "30"}))
    assert not list(v.iter_errors({"root_fingerprint": "ab" * 32}))
    assert not list(v.iter_errors({"root_fingerprint": ":".join(["AB"] * 32)}))
    assert list(v.iter_errors({"root_fingerprint": "ab" * 31}))
    cfg = config()
    assert cfg["pki"]["server_lifetime"] == "30d" and cfg["pki"]["device_lifetime"] == "365d"


def test_pki_json():
    data = json.loads(render("pki.json.j2"))
    assert data == {"organization": "Muster & Söhne GmbH", "domains": ["firma.internal"], "root_days": 5479,
                    "intermediate_days": 1826, "ca_host": "ca.firma.internal", "root_fingerprint": ""}
    fp = "AB:" * 31 + "CD"
    assert json.loads(render("pki.json.j2", config(root_fingerprint=fp)))["root_fingerprint"] == "ab" * 31 + "cd"
    assert "ROOT_FINGERPRINT=" + "ab" * 31 + "cd" in render("status.env.j2", config(root_fingerprint=fp))
    # Realm außerhalb und weitere Domains
    cfg = config(domains=["intern.firma.de", "firma.internal"], organization="Firma")
    cfg["identity"]["realm"] = "AD.FIRMA.LAN"
    data = json.loads(render("pki.json.j2", cfg))
    assert data["domains"] == ["firma.internal", "ad.firma.lan", "intern.firma.de"]
    assert data["organization"] == "Firma"


def test_ca_json():
    data = json.loads(render("ca.json.j2"))
    assert data["address"] == "127.0.0.1:9000"
    assert data["dnsNames"] == ["ca.firma.internal", "127.0.0.1"]
    allow = data["authority"]["policy"]["x509"]["allow"]
    # AD-Zone eigens: "*." erlaubt bei step-ca nur eine Ebene (dc.ad.firma.internal)
    assert allow["dns"] == ["firma.internal", "*.firma.internal", "ad.firma.internal", "*.ad.firma.internal"]
    assert "10.0.0.0/8" in allow["ip"] and "127.0.0.0/8" in allow["ip"]
    prov = {p["name"]: p for p in data["authority"]["provisioners"]}
    assert prov["acme"]["claims"]["defaultTLSCertDuration"] == "720h"
    assert prov["devices"]["claims"]["maxTLSCertDuration"] == "8760h"
    assert all(p["challenges"] == ["http-01"] for p in prov.values())


def test_ca_json_lifetime_limits():
    data = json.loads(render("ca.json.j2", config(server_lifetime="48h", device_lifetime="825d")))
    prov = {p["name"]: p for p in data["authority"]["provisioners"]}
    assert prov["acme"]["claims"]["maxTLSCertDuration"] == "48h"
    assert prov["devices"]["claims"]["maxTLSCertDuration"] == f"{825 * 24}h"
    with pytest.raises(jinja2.exceptions.UndefinedError, match="825"):
        render("ca.json.j2", config(device_lifetime="826d"))
    with pytest.raises(jinja2.exceptions.UndefinedError, match="397"):
        render("ca.json.j2", config(server_lifetime="400d"))


def test_password_and_status():
    assert render("password.j2") == "geheim-pki_password\n"
    status = render("status.env.j2")
    assert "CA_HOST=ca.firma.internal" in status and "geheim" not in status


def test_proxy_route_internal():
    text = render("proxy.caddy.j2")
    assert "ca.firma.internal {" in text
    assert "import havora-internal" in text
    assert "reverse_proxy https://127.0.0.1:9000" in text


def test_quadlet_rules():
    text = env(MODULE / "quadlet", config()).get_template("havora-pki-step-ca.container").render()
    for rule in RULES:
        assert rule in text, rule
    assert re.search(r"^Image=registry\.havora-it\.de/havora-pki/step-ca:\d+\.\d+$", text, re.M)
    assert "PublishPort" not in text
    assert "Network=host" in text
    assert "ConditionPathExists=%h/ca/certs/intermediate_ca.crt" in text


def test_check_root_contract():
    entry = META["checks"][0]
    assert entry["run"] == "bin/check-root" and entry["path"] == "pki/root_fingerprint"
    assert (MODULE / entry["run"]).stat().st_mode & 0o111
