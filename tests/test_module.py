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
                     secret=lambda name: f"geheim-{name}", exists=lambda pattern: False,
                     # visibility() aus havora-core 0.109.0 (ADR 0042): ca ist immer intern
                     visibility=lambda label: {"ca": "internal"}[label])
    return e


def render(template, cfg=None):
    cfg = cfg or config()
    return env(MODULE / "templates", cfg).get_template(template).render()


def test_contract():
    assert META["name"] == "pki" and META["package"] == "havora-pki"
    assert META["tier"] == "required"          # Grundsystem, ADR 0045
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
    # Name nur unter exposure (ADR 0042), Klasse internal
    assert META["internal_hostnames"] == [] and "ca" not in META.get("hostnames", [])
    (ca,) = META["exposure"]
    assert ca["id"] == "ca" and ca["class"] == "internal" and ca["hostnames"] == ["ca"] and not ca.get("ports")
    assert ca["label"]["de"] and ca["reason"]["en"]
    hook = META["hooks"]["apply"]
    assert hook["run"] == "bin/init" and os.access(MODULE / hook["run"], os.X_OK)
    script = (MODULE / hook["run"]).read_text()
    assert "/usr/sbin/havora-pki init" in script
    # Unit aus enable, die apply vor dem Hook ohne Root erfolglos gestartet hat
    assert "systemctl start havora-pki-trust.service" in script
    # Bedingung wie der Hinweis (Zwischen-CA fehlt), dazu: Siegel-Zwischen-CA
    # fehlt (Upgrade auf 0.10.0, Entscheidung Thorsten 2026-11-16)
    assert META["notices"][0]["when"] == "not exists(home ~ '/ca/certs/intermediate_ca.crt')"
    assert hook["when"] == META["notices"][0]["when"] + " or not exists(home ~ '/seal/seal_ca.crt')"


def test_seal_ca_timer():
    """Siegel-Zwischen-CA: täglicher Timer, aktiviert von apply (enable), nicht vom Paket."""
    assert "havora-pki-seal-ca.timer" in META["enable"]
    service = (ROOT / "debian" / "havora-pki.havora-pki-seal-ca.service").read_text()
    timer = (ROOT / "debian" / "havora-pki.havora-pki-seal-ca.timer").read_text()
    assert "ExecStart=/usr/sbin/havora-pki renew-seal-ca\n" in service and "Type=oneshot" in service
    assert "ConditionPathExists=/srv/hv/pki/ca/certs/intermediate_ca.crt" in service
    assert "OnCalendar=daily" in timer and "Persistent=true" in timer
    rules = (ROOT / "debian" / "rules").read_text()
    assert "--name=havora-pki-seal-ca --no-enable --no-start" in rules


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
                    "intermediate_days": 1826, "ca_host": "ca.firma.internal", "start_host": "start.firma.internal",
                    "download": "internal", "root_fingerprint": ""}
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
    # Server per TLS-ALPN-01 über 443 (ADR 0042, 6a), HTTP-01 für ältere havora-proxy
    assert prov["acme"]["challenges"] == ["tls-alpn-01", "http-01"]
    assert prov["devices"]["challenges"] == ["http-01"]


def test_ca_json_no_seal_path():
    """Siegel (issue-seal) laufen an step-ca vorbei: Richtlinie und Provisioner bleiben nur für TLS.

    step-ca prüft den CN gegen die Richtlinie (ohne cn-Liste als DNS-Name),
    ein CN wie „Muster GmbH Siegel“ ginge dort nicht durch; das bleibt so.
    """
    data = json.loads(render("ca.json.j2"))
    policy = data["authority"]["policy"]["x509"]
    assert set(policy["allow"]) == {"dns", "ip"} and "deny" not in policy
    assert policy["allowWildcardNames"] is False
    assert {p["type"] for p in data["authority"]["provisioners"]} == {"ACME"}
    assert all("options" not in p for p in data["authority"]["provisioners"])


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


def public(**pki):
    cfg = config(**pki)
    cfg["domain"] = {"primary": "firma.de", "mode": "public", "hostnames": {}}
    cfg["identity"]["realm"] = "ad.firma.de"
    return cfg


@pytest.mark.parametrize("cfg, mode", [
    (config(), "internal"),                              # lokale Domain
    (config(download="public"), "internal"),             # public geht lokal nicht
    (config(download="off"), "off"),
    (public(), "off"),                                   # Let's Encrypt: Standard off (2026-11-11)
    (public(download="public"), "public"),
    (public(download="internal"), "internal"),
    (public(download="off"), "off"),
])
def test_download_mode(cfg, mode):
    """pki.download (Entscheidung Thorsten 2026-11-03): pki.json für havora-pki page, Routen für Caddy."""
    assert json.loads(render("pki.json.j2", cfg))["download"] == mode
    ca = render("proxy.caddy.j2", cfg)
    start = render("proxy-start.caddy.j2", cfg)
    # intern unter ca.<domain>/zertifikat/, außer bei off
    assert ("handle @havora_pki_page" in ca) == (mode != "off")
    assert ("redir / /zertifikat/ 302" in ca) == (mode == "internal")
    # public: Wurzel von ca.<domain> auf den Abschnitt der Startseite (ab 0.5.0)
    assert ("redir / https://start.firma.de/#zertifikat 302" in ca) == (mode == "public")
    # öffentlich unter start.<domain>/zertifikat/ nur bei public
    assert ("handle @havora_pki_page" in start) == (mode == "public")
    # Kachel im Dashboard: öffentlich der Abschnitt, intern ca.<domain>, bei off keine
    env_ = env(MODULE / "templates", cfg)
    tiles = [e["id"] for e in META["portal"] if env_.compile_expression(e["when"])()]
    assert tiles == {"public": ["zertifikat"], "internal": ["zertifikat-intern"], "off": []}[mode]


def test_page_route():
    start = render("proxy-start.caddy.j2", public(download="public"))
    assert "@havora_pki_page path /zertifikat /zertifikat/*" in start
    # Die Seite selbst ist ab 0.5.0 ein Abschnitt der Startseite (havora-proxy >= 0.17.0)
    for path in ("/zertifikat", "/zertifikat/", "/zertifikat/index.html"):
        assert f"redir {path} /#zertifikat 302" in start
    assert "import havora-ratelimit zertifikat 60 1m" in start
    assert "root * /srv/www/pki" in start and "file_server" in start
    # Kein Site-Block: Pfad in der Site start.<domain> von havora-proxy
    assert not re.search(r"^\S+\s*\{", start, re.M)
    assert "application/x-apple-aspen-config" in start and "application/pkix-cert" in start
    csp = re.search(r'Content-Security-Policy "([^"]+)"', start).group(1)
    assert "default-src 'none'" in csp and "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "http" not in csp
    ca = render("proxy.caddy.j2", public(download="public"))
    # step-ca bleibt Rückfall für alle anderen Pfade (ACME, /roots.pem)
    assert ca.index("handle @havora_pki_page") < ca.index("handle {")
    assert "import havora-internal" in ca and "ratelimit" not in ca
    # Klammern ausgeglichen
    for text in (start, ca):
        assert text.count("{") == text.count("}")


def test_page_contract():
    files = {f["template"]: f for f in META["files"]}
    assert files["proxy-start.caddy.j2"]["dest"] == "/etc/havora/proxy.d/start/pki.caddy"
    assert files["proxy-start.caddy.j2"]["reload"] == ["havora-proxy-reload.service"]
    # geänderte Einstellungen schreiben die Seite neu (havora-pki page in der Unit)
    assert files["pki.json.j2"]["reload"] == ["havora-pki-trust.service"] and files["pki.json.j2"]["restart"]
    unit = (ROOT / "debian" / "havora-pki.havora-pki-trust.service").read_text()
    assert "ExecStart=/usr/sbin/havora-pki page" in unit
    # start.<domain> mit DNS-Record legt havora-proxy an (Site, hostnames)
    assert "hostnames" not in META
    for name in ("index.html.j2", "abschnitt.html.j2", "zertifikat.css", "zertifikat.js"):
        assert (MODULE / "page" / name).is_file()
    js = (MODULE / "page" / "zertifikat.js").read_text()
    assert "http" not in js and "fetch" not in js and "XMLHttpRequest" not in js


def test_download_notice():
    notice = next(n for n in META["notices"] if n["path"] == "pki/download")
    e = env(MODULE / "templates", config())

    def when(cfg):
        return e.from_string("{{ " + notice["when"] + " }}").render(config=cfg) == "True"
    assert when(config(download="public"))
    assert not when(config())
    assert not when(public(download="public"))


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


def test_supplement_contract():
    """Fingerabdruck der Root als individuelle Anpassung (havora-pki init/pin): nur dieser Pfad ist frei."""
    assert META["supplements"] == ["pki.root_fingerprint"]
    assert "root_fingerprint" in SCHEMA["properties"]["pki"]["properties"]
