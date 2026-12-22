"""havora-pki: Root- und Zwischen-CA, Name Constraints, Root-Schlüssel mit
dem Wiederherstellungsschlüssel, Export, Vertrauen auf dem Server.

Braucht openssl; havora-core ersetzt ein Nachbau von havora.recovery
(Schlüsselkennung wie in havora-core: SHA-256, 8 Zeichen).
"""
import argparse
import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import plistlib
import re
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
# Testschlüssel (64 Hex-Zeichen), zur Laufzeit abgeleitet
KEY_A = hashlib.sha256(b"havora-pki-test-a").hexdigest()
KEY_B = hashlib.sha256(b"havora-pki-test-b").hexdigest()


def load_cli():
    loader = importlib.machinery.SourceFileLoader("havora_pki", str(ROOT / "sbin" / "havora-pki"))
    spec = importlib.util.spec_from_loader("havora_pki", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def kid(key):
    digest = hashlib.sha256(key.encode()).hexdigest()[:8].upper()
    return f"{digest[:4]}-{digest[4:]}"


@pytest.fixture
def fake_recovery(monkeypatch):
    """havora.recovery/recovery_cli: heutiger Schlüssel KEY_A (Clevis), Eingabe aus einer Liste."""
    state = {"current": KEY_A, "entered": []}
    recovery = types.ModuleType("havora.recovery")
    recovery.read_conf = lambda: {"POOL": "rpool", "METHOD": "tang-sss"}
    recovery.dataset_from = lambda a, c: "rpool/hv"
    recovery.key_id = kid
    recovery.normalize_key = lambda k: k.strip().lower()

    def wrapping_key(dataset, conf, key_file=None, stdin=None):
        return (stdin.read().strip() if key_file == "-" else state["current"])
    recovery.wrapping_key = wrapping_key
    cli = types.ModuleType("havora.recovery_cli")
    cli.read_recovery_key = lambda args: state["entered"].pop(0)
    cli.prompt_recovery_key = lambda args, dataset: state["entered"].pop(0)
    pkg = types.ModuleType("havora")
    pkg.recovery, pkg.recovery_cli = recovery, cli
    # havora.safefs bleibt das echte (havora-core aus HAVORA_CORE_SRC)
    import havora.safefs
    pkg.safefs = havora.safefs
    monkeypatch.setitem(sys.modules, "havora", pkg)
    monkeypatch.setitem(sys.modules, "havora.recovery", recovery)
    monkeypatch.setitem(sys.modules, "havora.recovery_cli", cli)
    return state


@pytest.fixture
def pki(tmp_path, monkeypatch):
    conf = tmp_path / "pki.json"
    conf.write_text(json.dumps({"organization": "Muster & Söhne/GmbH", "domains": ["firma.internal"],
                                "root_days": 5479, "intermediate_days": 1826, "ca_host": "ca.firma.internal"}))
    home = tmp_path / "home"
    (home / "ca" / "secrets").mkdir(parents=True)
    (home / "ca" / "secrets" / "password").write_text("passwort-der-zwischen-ca\n")
    monkeypatch.setenv("HAVORA_PKI_CONF", str(conf))
    monkeypatch.setenv("HAVORA_PKI_HOME", str(home))
    monkeypatch.setenv("HAVORA_PKI_USER", "root")
    monkeypatch.setenv("HAVORA_PKI_TRUST_DIR", str(tmp_path / "trust"))
    monkeypatch.setenv("HAVORA_PKI_HOST_STORE", str(tmp_path / "store"))
    monkeypatch.setenv("HAVORA_PKI_QUADLETS", str(tmp_path / "quadlets"))
    monkeypatch.setenv("HAVORA_GPO_DIR", str(tmp_path / "gpo.d"))
    monkeypatch.setenv("HAVORA_PKI_WWW", str(tmp_path / "www" / "pki"))
    monkeypatch.setenv("HAVORA_PKI_PAGE_SRC", str(ROOT / "module" / "page"))
    monkeypatch.setenv("HAVORA_PKI_STATE", str(tmp_path / "pki-state"))
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "havora.yaml").write_text("schema_version: \"1.4\"\npki: {}\n")
    monkeypatch.setenv("HAVORA_CONFIG", str(tmp_path / "state" / "havora.yaml"))
    cli = load_cli()
    calls = []
    imported = []

    def import_supplement(text):
        """Ersatz für havora answers import: legt answers.d/pki.yaml ab (0600)."""
        imported.append(text)
        d = tmp_path / "state" / "answers.d"
        d.mkdir(mode=0o700, exist_ok=True)
        (d / "pki.yaml").write_text(text)
        os.chmod(d / "pki.yaml", 0o600)
    monkeypatch.setattr(cli, "import_supplement", import_supplement)
    cli.imported = imported
    monkeypatch.setattr(cli, "start", lambda restart=False: calls.append(("start", restart)))
    monkeypatch.setattr(cli, "restart_bundle_users", lambda: calls.append(("restart_bundle",)))
    real_run = cli.run

    def run(argv, *a, **kw):
        if argv[0] == "update-ca-certificates":
            calls.append(("update-ca-certificates",))
            return b""
        return real_run(argv, *a, **kw)
    monkeypatch.setattr(cli, "run", run)
    cli.calls = calls
    cli.home = home
    cli.tmp = tmp_path
    return cli


def leaf(tmp_path, cli, san, name="leaf"):
    """Zertifikat direkt mit dem Schlüssel der Zwischen-CA (an step-ca vorbei)."""
    home = cli.home
    key = tmp_path / "int.key"
    subprocess.run(["openssl", "pkey", "-in", str(home / cli.INT_KEY), "-passin", "pass:passwort-der-zwischen-ca",
                    "-out", str(key)], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(tmp_path / f"{name}.key"), "-subj", "/CN=test", "-days", "1",
                    "-CA", str(home / cli.INT_CRT), "-CAkey", str(key), "-addext", f"subjectAltName={san}",
                    "-out", str(tmp_path / f"{name}.crt")], check=True, capture_output=True)
    return subprocess.run(["openssl", "verify", "-CAfile", str(home / cli.ROOT_CRT),
                           "-untrusted", str(home / cli.INT_CRT), str(tmp_path / f"{name}.crt")],
                          capture_output=True, text=True)


def test_init(pki, fake_recovery):
    assert pki.main(["init"]) == 0
    home = pki.home
    for rel in (pki.ROOT_CRT, pki.INT_CRT, pki.INT_KEY, pki.ROOT_KEY, pki.ROOT_KID):
        assert (home / rel).is_file(), rel
    assert (home / pki.ROOT_KID).read_text().strip() == kid(KEY_A)
    assert oct((home / pki.ROOT_KEY).stat().st_mode & 0o777) == "0o600"
    assert oct((home / "root").stat().st_mode & 0o777) == "0o700"
    # Kein unverschlüsselter Schlüssel liegt herum
    assert b"ENCRYPTED PRIVATE KEY" in (home / pki.ROOT_KEY).read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in (home / pki.INT_KEY).read_bytes()
    assert not list(home.rglob("*.key"))
    # Laufzeiten: Root 15, Zwischen-CA 5 Jahre
    root, inter = pki.cert_info(home / pki.ROOT_CRT), pki.cert_info(home / pki.INT_CRT)
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    assert 5470 < (root["not_after"] - now).days <= 5479
    assert 1820 < (inter["not_after"] - now).days <= 1826
    assert "Muster & Söhne GmbH Root-CA" in root["subject"]
    text = subprocess.run(["openssl", "x509", "-noout", "-text", "-in", str(home / pki.INT_CRT)],
                          capture_output=True, text=True, check=True).stdout
    assert "pathlen:0" in text and "Permitted:" in text and "DNS:firma.internal" in text
    assert "IP:10.0.0.0/255.0.0.0" in text and "IP:FC00:0:0:0:0:0:0:0/FE00:0:0:0:0:0:0:0" in text
    # Vertrauen und Start
    assert (pki.tmp / "trust" / "root.pem").read_bytes() == (home / pki.ROOT_CRT).read_bytes()
    assert (pki.tmp / "store" / "havora-pki-root.crt").is_file()
    assert ("update-ca-certificates",) in pki.calls and ("start", True) in pki.calls
    # Zweites init ändert nichts
    before = (home / pki.INT_CRT).read_bytes()
    pki.calls.clear()
    assert pki.main(["init"]) == 0
    assert (home / pki.INT_CRT).read_bytes() == before
    assert ("start", True) not in pki.calls


def test_init_key_from_stdin(pki, fake_recovery, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO(KEY_B + "\n"))
    assert pki.main(["init", "--key-file", "-"]) == 0
    assert (pki.home / pki.ROOT_KID).read_text().strip() == kid(KEY_B)


def test_init_without_password_fails(pki, fake_recovery, capsys):
    (pki.home / pki.PASSWORD).unlink()
    assert pki.main(["init"]) == 1
    assert "havora apply" in capsys.readouterr().err


def test_name_constraints(pki, fake_recovery, tmp_path):
    pki.main(["init"])
    assert leaf(tmp_path, pki, "DNS:vault.firma.internal").returncode == 0
    assert leaf(tmp_path, pki, "DNS:firma.internal,IP:10.91.0.199,IP:127.0.0.1").returncode == 0
    bad = leaf(tmp_path, pki, "DNS:vault.example.com")
    assert bad.returncode != 0 and "permitted subtree violation" in bad.stdout + bad.stderr
    bad = leaf(tmp_path, pki, "DNS:vault.firma.internal,IP:8.8.8.8")
    assert bad.returncode != 0 and "permitted subtree violation" in bad.stdout + bad.stderr
    bad = leaf(tmp_path, pki, "DNS:firma.internal.evil.de")
    assert bad.returncode != 0


def test_root_name_constraints(pki, fake_recovery, tmp_path):
    """Auch eine neue Zwischen-CA ohne Beschränkung, signiert mit dem Root-Schlüssel, gilt nur für die Domains."""
    pki.main(["init"])
    text = subprocess.run(["openssl", "x509", "-noout", "-ext", "nameConstraints", "-in",
                           str(pki.home / pki.ROOT_CRT)], capture_output=True, text=True, check=True).stdout
    assert "DNS:firma.internal" in text and "critical" in text
    root_key = tmp_path / "root.key"
    pki.decrypt_root_key(pki.home, KEY_A, str(root_key))
    t = tmp_path
    (t / "ext.cnf").write_text("[req]\ndistinguished_name = dn\n[dn]\n[int]\nbasicConstraints = critical,CA:TRUE\n"
                               "keyUsage = critical,keyCertSign\n")
    run = lambda *a: subprocess.run(list(a), check=True, capture_output=True)  # noqa: E731
    run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", str(t / "rogue.key"), "-subj", "/CN=rogue", "-config", str(t / "ext.cnf"), "-out", str(t / "r.csr"))
    run("openssl", "x509", "-req", "-in", str(t / "r.csr"), "-CA", str(pki.home / pki.ROOT_CRT), "-CAkey",
        str(root_key), "-days", "1", "-extfile", str(t / "ext.cnf"), "-extensions", "int", "-out", str(t / "rogue.crt"))
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout",
        str(t / "l.key"), "-subj", "/CN=x", "-days", "1", "-CA", str(t / "rogue.crt"), "-CAkey", str(t / "rogue.key"),
        "-addext", "subjectAltName=DNS:www.example.com", "-out", str(t / "l.crt"))
    out = subprocess.run(["openssl", "verify", "-CAfile", str(pki.home / pki.ROOT_CRT), "-untrusted",
                          str(t / "rogue.crt"), str(t / "l.crt")], capture_output=True, text=True)
    assert out.returncode != 0 and "permitted subtree violation" in out.stdout + out.stderr


def test_init_root_fingerprint(pki, fake_recovery, capsys):
    """Eingetragene Root: init legt keine neue an und weist eine abweichende ab."""
    conf = json.loads(pki.CONF.read_text())
    conf["root_fingerprint"] = "ab" * 32
    pki.CONF.write_text(json.dumps(conf))
    assert pki.main(["init"]) == 1
    assert "Backup" in capsys.readouterr().err and not (pki.home / pki.ROOT_CRT).exists()
    del conf["root_fingerprint"]
    pki.CONF.write_text(json.dumps(conf))
    assert pki.main(["init"]) == 0
    out = capsys.readouterr().out
    fp = pki.cert_info(pki.home / pki.ROOT_CRT)["fingerprint"]
    assert f"SHA-256 {fp}" in out and "Fingerabdruck eingetragen" in out
    conf["root_fingerprint"] = ":".join(fp[i:i + 2].upper() for i in range(0, 64, 2))
    pki.CONF.write_text(json.dumps(conf))
    assert pki.main(["init"]) == 0
    conf["root_fingerprint"] = "ab" * 32
    pki.CONF.write_text(json.dumps(conf))
    assert pki.main(["init"]) == 1
    assert "weicht" in capsys.readouterr().err


def test_root_key_needs_recovery_key(pki, fake_recovery, tmp_path):
    pki.main(["init"])
    out = tmp_path / "r.key"
    pki.decrypt_root_key(pki.home, KEY_A, str(out))
    pub = subprocess.run(["openssl", "pkey", "-in", str(out), "-pubout"], capture_output=True, check=True).stdout
    root_pub = subprocess.run(["openssl", "x509", "-noout", "-pubkey", "-in", str(pki.home / pki.ROOT_CRT)],
                              capture_output=True, check=True).stdout
    assert pub == root_pub
    with pytest.raises(pki.PkiError, match="falscher Wiederherstellungsschlüssel"):
        pki.decrypt_root_key(pki.home, KEY_B, str(out))


def test_renew_intermediate(pki, fake_recovery, capsys):
    pki.main(["init"])
    old = (pki.home / pki.INT_CRT).read_bytes()
    fake_recovery["entered"] = [KEY_B]
    assert pki.main(["renew-intermediate"]) == 1
    assert "gebraucht wird" in capsys.readouterr().err
    fake_recovery["entered"] = [KEY_A]
    assert pki.main(["renew-intermediate"]) == 0
    new = (pki.home / pki.INT_CRT).read_bytes()
    assert new != old
    pki.verify_chain(pki.home / pki.ROOT_CRT, pki.home / pki.INT_CRT)
    assert list((pki.home / "ca" / "certs").glob("intermediate_ca.crt.*"))


def test_rewrap_hook(pki, fake_recovery, monkeypatch):
    pki.main(["init"])
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{KEY_A}\n{KEY_B}\n"))
    assert pki.main(["rewrap", "--hook"]) == 0
    assert (pki.home / pki.ROOT_KID).read_text().strip() == kid(KEY_B)
    pki.decrypt_root_key(pki.home, KEY_B, str(pki.tmp / "x.key"))
    # Falscher alter Schlüssel: nichts ändern
    monkeypatch.setattr(sys, "stdin", io.StringIO(f"{KEY_A}\n{KEY_B}\n"))
    assert pki.main(["rewrap", "--hook"]) == 1


def test_rewrap_manual(pki, fake_recovery):
    pki.main(["init"])
    fake_recovery["current"] = KEY_B            # nach rotate-key ohne Hook
    fake_recovery["entered"] = [KEY_A]          # alter Ausdruck
    assert pki.main(["rewrap"]) == 0
    assert (pki.home / pki.ROOT_KID).read_text().strip() == kid(KEY_B)
    assert pki.main(["rewrap"]) == 0            # schon aktuell



@pytest.fixture
def hypervisor(pki, monkeypatch):
    """Modus hypervisor (ADR 0043): kein havora.recovery (kein ZFS); jeder Zugriff wäre ein Fehler."""
    answers = pki.tmp / "state" / "havora.yaml"
    answers.write_text("schema_version: \"1.4\"\nstorage: {mode: hypervisor}\npki: {}\n")

    def no_recovery():
        raise AssertionError("Wiederherstellungsschlüssel im Modus hypervisor abgefragt")
    monkeypatch.setattr(pki, "recovery_module", no_recovery)
    return pki


def test_init_hypervisor(hypervisor, capsys):
    """Ohne ZFS: Root-Schlüssel ohne eigene Verschlüsselung (Datenplatte), step-ca startet."""
    pki = hypervisor
    assert pki.main(["init"]) == 0
    home = pki.home
    plain = home / pki.ROOT_KEY_PLAIN
    assert plain.is_file() and not (home / pki.ROOT_KEY).exists() and not (home / pki.ROOT_KID).exists()
    assert oct(plain.stat().st_mode & 0o777) == "0o600"
    assert oct((home / "root").stat().st_mode & 0o777) == "0o700"
    assert b"BEGIN PRIVATE KEY" in plain.read_bytes()
    pub = subprocess.run(["openssl", "pkey", "-pubout"], input=plain.read_bytes(), capture_output=True,
                         check=True).stdout
    root_pub = subprocess.run(["openssl", "x509", "-noout", "-pubkey", "-in", str(home / pki.ROOT_CRT)],
                              capture_output=True, check=True).stdout
    assert pub == root_pub
    assert (home / pki.SEAL_CA_CRT).is_file()
    assert ("start", True) in pki.calls
    assert "Datenplatte" in capsys.readouterr().out
    # Zweites init ändert nichts
    pki.calls.clear()
    assert pki.main(["init"]) == 0
    assert ("start", True) not in pki.calls


def test_renew_hypervisor(hypervisor, capsys):
    """renew-intermediate und renew-seal-ca ohne Ausdruck; rewrap und info ohne ZFS."""
    pki = hypervisor
    pki.main(["init"])
    old = (pki.home / pki.INT_CRT).read_bytes()
    assert pki.main(["renew-intermediate"]) == 0
    assert (pki.home / pki.INT_CRT).read_bytes() != old
    pki.verify_chain(pki.home / pki.ROOT_CRT, pki.home / pki.INT_CRT)
    seal = (pki.home / pki.SEAL_CA_CRT).read_bytes()
    assert pki.main(["renew-seal-ca", "--force"]) == 0
    assert (pki.home / pki.SEAL_CA_CRT).read_bytes() != seal
    capsys.readouterr()
    assert pki.main(["rewrap"]) == 0
    assert "nichts zu tun" in capsys.readouterr().out
    assert pki.main(["info"]) == 0
    assert "Datenplatte" in capsys.readouterr().out


def test_hypervisor_foreign_root_key(hypervisor, capsys):
    """Ein untergeschobener Schlüssel (hv-pki besitzt das Home) wird nicht benutzt."""
    pki = hypervisor
    pki.main(["init"])
    subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-out", str(pki.home / pki.ROOT_KEY_PLAIN)], check=True, capture_output=True)
    old = (pki.home / pki.INT_CRT).read_bytes()
    assert pki.main(["renew-intermediate"]) == 1
    assert "passt nicht zur vertrauten Root" in capsys.readouterr().err
    assert (pki.home / pki.INT_CRT).read_bytes() == old


def test_zfs_mode_unchanged_without_storage(pki):
    """Ohne storage.mode (bashclub OS mit ZFS) bleibt alles beim Wiederherstellungsschlüssel."""
    assert pki.hypervisor_mode() is False


def test_export(pki, fake_recovery, tmp_path, capsys):
    pki.main(["init"])
    capsys.readouterr()
    for fmt in ("pem", "der", "mobileconfig", "gpo"):
        assert pki.main(["export", "--format", fmt, "-o", str(tmp_path / fmt)]) == 0
    der = subprocess.run(["openssl", "x509", "-in", str(pki.home / pki.ROOT_CRT), "-outform", "DER"],
                         capture_output=True, check=True).stdout
    assert (tmp_path / "der").read_bytes() == der
    assert (tmp_path / "pem").read_bytes().startswith(b"-----BEGIN CERTIFICATE-----")
    plist = plistlib.loads((tmp_path / "mobileconfig").read_bytes())
    assert plist["PayloadType"] == "Configuration"
    payload = plist["PayloadContent"][0]
    assert payload["PayloadType"] == "com.apple.security.root" and payload["PayloadContent"] == der
    assert "Muster &amp; Söhne".replace("&amp;", "&") in plist["PayloadOrganization"]
    gpo = json.loads((tmp_path / "gpo").read_text())
    thumb = hashlib.sha1(der).hexdigest().upper()
    assert gpo[0]["keyname"].endswith("\\Root\\Certificates\\" + thumb)
    assert gpo[0]["class"] == "MACHINE" and gpo[0]["type"] == "REG_BINARY" and gpo[0]["valuename"] == "Blob"
    blob = bytes(gpo[0]["data"])
    assert blob[:4] == b"\x20\0\0\0" and blob[4:8] == b"\x01\0\0\0"
    assert int.from_bytes(blob[8:12], "little") == len(der) and blob[12:] == der
    assert "samba-tool gpo load" in capsys.readouterr().err


def test_export_without_ca(pki, capsys):
    assert pki.main(["export"]) == 1
    assert "havora-pki init" in capsys.readouterr().err


def test_bundle_units(tmp_path):
    cli = load_cli()
    d = tmp_path / "1001"
    d.mkdir()
    (d / "havora-vault-vaultwarden.container").write_text(
        "[Container]\nVolume=/etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro\n")
    (d / "havora-x.container").write_text("[Container]\n# /etc/ssl/certs/ca-certificates.crt\nVolume=/a:/b\n")
    assert cli.bundle_units(tmp_path) == [("1001", "havora-vault-vaultwarden.service")]


def test_init_starts_step_ca_while_restarting(pki, fake_recovery, monkeypatch):
    """step-ca startet gleichzeitig mit den Neustarts der Bundle-Container (beide warten auf healthy)."""
    started = threading.Event()
    seen = []

    def start(restart=False):
        started.set()
        pki.calls.append(("start", restart))

    def restart_bundle():
        # Liefe start erst nach trust(), wartete das hier vergeblich
        seen.append(started.wait(5))
        pki.calls.append(("restart_bundle",))
    monkeypatch.setattr(pki, "start", start)
    monkeypatch.setattr(pki, "restart_bundle_users", restart_bundle)
    assert pki.main(["init"]) == 0
    assert seen == [True]
    assert ("start", True) in pki.calls and ("restart_bundle",) in pki.calls


def test_restart_bundle_users_parallel(tmp_path, monkeypatch):
    cli = load_cli()
    for uid, units in (("1001", ["havora-vault-vaultwarden"]), ("1002", ["havora-chat-synapse", "havora-chat-mas"]),
                       ("1003", ["havora-x"])):
        (tmp_path / uid).mkdir()
        for unit in units:
            (tmp_path / uid / f"{unit}.container").write_text(f"[Container]\nVolume={cli.BUNDLE}:{cli.BUNDLE}:ro\n")
    names = {1001: "hv-vault", 1002: "hv-chat"}

    def getpwuid(uid):
        if uid not in names:
            raise KeyError(uid)
        return type("pw", (), {"pw_name": names[uid]})
    monkeypatch.setattr(cli.pwd, "getpwuid", getpwuid)
    events = []

    class Process:
        def __init__(self, argv):
            events.append(("start", argv))

        def wait(self):
            events.append(("wait",))
    monkeypatch.setattr(cli.subprocess, "Popen", Process)
    cli.restart_bundle_users(tmp_path)
    # alle Nutzer erst angestoßen, dann abgewartet; je Nutzer ein Aufruf mit allen Units
    assert events == [
        ("start", ["systemctl", "--user", "-M", "hv-chat@", "try-restart",
                   "havora-chat-mas.service", "havora-chat-synapse.service"]),
        ("start", ["systemctl", "--user", "-M", "hv-vault@", "try-restart", "havora-vault-vaultwarden.service"]),
        ("wait",), ("wait",)]


def test_trust_idempotent(pki, fake_recovery):
    pki.main(["init"])
    pki.calls.clear()
    assert pki.trust(pki.home) is False
    assert pki.calls == []


def test_trust_writes_managed_gpo(pki, fake_recovery):
    """Definition der GPO „Havora Root-CA“ für havora-identity (gpo.d); neue Root ersetzt sie."""
    pki.main(["init"])
    target = pki.tmp / "gpo.d" / "pki-root.json"
    data = json.loads(target.read_text())
    assert data["name"] == "Havora Root-CA" and data["module"] == "pki"
    der = subprocess.run(["openssl", "x509", "-in", str(pki.home / "ca/certs/root_ca.crt"), "-outform", "DER"],
                         capture_output=True, check=True).stdout
    assert data["policies"] == pki.gpo_json(der)
    target.unlink()
    assert pki.trust(pki.home) is True and target.exists()
    assert pki.write_gpo(b"andere-root", pki.tmp / "gpo.d") is True
    assert json.loads(target.read_text())["policies"] == pki.gpo_json(b"andere-root")


def test_no_secret_in_argv(pki, fake_recovery, monkeypatch):
    """Weder Wiederherstellungsschlüssel noch Passwort als Argument eines Prozesses."""
    seen = []
    real = subprocess.run

    def spy(argv, *a, **kw):
        seen.append(" ".join(map(str, argv)))
        return real(argv, *a, **kw)
    monkeypatch.setattr(subprocess, "run", spy)
    pki.main(["init"])
    joined = "\n".join(seen)
    assert KEY_A not in joined and "passwort-der-zwischen-ca" not in joined


def test_subject_value():
    cli = load_cli()
    assert cli.subject_value("A/B+C=D,E") == "A B C D E"
    assert cli.subject_value("") == "Havora"


def test_main_needs_root(monkeypatch, capsys):
    cli = load_cli()
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert cli.main(["init"]) == 1
    args = argparse.Namespace()
    assert args is not None


# --- Seite „Zertifikat einrichten“ -------------------------------------------

def page_conf(pki, **extra):
    conf = json.loads(Path(os.environ["HAVORA_PKI_CONF"]).read_text())
    conf.update(extra)
    Path(os.environ["HAVORA_PKI_CONF"]).write_text(json.dumps(conf))
    return conf


def test_page_after_init(pki, fake_recovery):
    """init schreibt die Seite (intern ohne start_host) und download.json für andere Module."""
    assert pki.main(["init"]) == 0
    target = pki.tmp / "www" / "pki" / "zertifikat"
    names = sorted(p.name for p in target.iterdir())
    assert names == ["abschnitt.html", "havora-root-ca.cer", "havora-root-ca.crt", "havora-root-ca.mobileconfig",
                     "index.html", "zertifikat.css", "zertifikat.js"]
    for path in target.iterdir():
        assert oct(path.stat().st_mode & 0o777) == "0o644"
    assert oct(target.stat().st_mode & 0o777) == "0o755"
    fp = pki.cert_info(pki.home / pki.ROOT_CRT)["fingerprint"]
    # Dateien sind die Root: PEM wie auf dem Server, DER mit demselben Fingerabdruck
    assert (target / "havora-root-ca.crt").read_bytes() == (pki.home / pki.ROOT_CRT).read_bytes()
    assert hashlib.sha256((target / "havora-root-ca.cer").read_bytes()).hexdigest() == fp
    profile = plistlib.loads((target / "havora-root-ca.mobileconfig").read_bytes())
    assert profile["PayloadContent"][0]["PayloadType"] == "com.apple.security.root"
    assert hashlib.sha256(profile["PayloadContent"][0]["PayloadContent"]).hexdigest() == fp
    html = (target / "index.html").read_text()
    rows = pki.fingerprint_rows(fp)
    assert len(rows) == 4 and all(len(r) == 23 for r in rows)
    assert "".join(rows).replace(":", "").lower() == fp
    for row in rows:
        assert f"<span>{row}</span>" in html
    # intern: Warnhinweis und Vergleich mit dem Einrichtungsblatt
    assert "Hat Ihr Browser beim Öffnen dieser Seite gewarnt?" in html and "Einrichtungsblatt" in html
    meta = json.loads((pki.tmp / "trust" / "download.json").read_text())
    assert meta == {"url": "https://ca.firma.internal/zertifikat/", "mode": "internal", "fingerprint": fp,
                    "not_after": meta["not_after"]}


def test_page_html(pki, fake_recovery):
    """Escaping, keine Inhalte von außen, alle Anleitungen, nur lokales Skript."""
    page_conf(pki, download="public", start_host="start.firma.de")
    assert pki.main(["init"]) == 0
    html = (pki.tmp / "www" / "pki" / "zertifikat" / "index.html").read_text()
    assert "<title>Zertifikat einrichten · Muster &amp; Söhne/GmbH</title>" in html
    assert "Muster & Söhne" not in html
    assert "Hat Ihr Browser" not in html
    assert '<html lang="de">' in html and 'name="viewport"' in html
    for os_id in ("windows", "macos", "ios", "android", "linux"):
        assert f'<details class="os" id="{os_id}"' in html
    assert 'id="firefox"' in html
    for name in ("havora-root-ca.cer", "havora-root-ca.crt", "havora-root-ca.mobileconfig"):
        assert f'href="/zertifikat/{name}"' in html
    # Abschnitt für die Startseite (ab 0.5.0): derselbe Inhalt ohne Rahmen, Überschriften eine Ebene tiefer
    import re
    section = (pki.tmp / "www" / "pki" / "zertifikat" / "abschnitt.html").read_text()
    assert "<html" not in section and "<h1" not in section and "<h2" not in section
    assert '<h3 id="fp-h">' in section and "<h4>Debian und Ubuntu</h4>" in section
    assert '<h2 id="fp-h">' in html and "<h3>Debian und Ubuntu</h3>" in html
    for os_id in ("windows", "macos", "ios", "android", "linux"):
        assert f'<details class="os" id="{os_id}"' in section
    assert 'href="/zertifikat/havora-root-ca.crt"' in section and "Muster &amp; Söhne" in section
    assert "<%" not in section and "{{" not in section
    assert not re.search(r'(src|href)="(https?:)?//', section) and "<script" not in section
    # Nichts von außen: keine absoluten Adressen in src/href, nur das eigene Skript
    assert not re.search(r'(src|href)="(https?:)?//', html)
    assert re.findall(r"<script[^>]*>", html) == ['<script src="zertifikat.js" defer>']
    assert "<style" not in html and " style=" not in html
    assert not re.search(r"<[^>]+\son[a-z]+=", html)
    meta = json.loads((pki.tmp / "trust" / "download.json").read_text())
    assert meta["url"] == "https://start.firma.de/zertifikat/" and meta["mode"] == "public"


def test_page_idempotent_and_off(pki, fake_recovery, capsys):
    page_conf(pki, download="internal")
    assert pki.main(["init"]) == 0
    target = pki.tmp / "www" / "pki" / "zertifikat"
    (target / "alt.txt").write_text("übrig")
    assert pki.page(pki.home) is True          # übrige Datei entfernt
    assert not (target / "alt.txt").exists()
    mtime = (target / "index.html").stat().st_mtime_ns
    assert pki.page(pki.home) is False
    assert (target / "index.html").stat().st_mtime_ns == mtime
    capsys.readouterr()
    assert pki.main(["page"]) == 0
    assert "unverändert: https://ca.firma.internal/zertifikat/" in capsys.readouterr().out
    page_conf(pki, download="off")
    assert pki.main(["page"]) == 0
    assert "abgeschaltet" in capsys.readouterr().out
    assert not target.exists() and not (pki.tmp / "trust" / "download.json").exists()


def test_page_without_ca(pki, capsys):
    assert pki.main(["page"]) == 0
    assert "noch nicht eingerichtet" in capsys.readouterr().out
    assert not (pki.tmp / "www" / "pki" / "zertifikat").exists()


def test_page_mode():
    cli = load_cli()
    assert cli.page_mode({"download": "public", "start_host": "start.x"}) == "public"
    assert cli.page_mode({"start_host": "start.x"}) == "public"
    assert cli.page_mode({"ca_host": "ca.x"}) == "internal"
    assert cli.page_mode({"download": "off"}) == "off"
    assert cli.common_name("O = A, CN = A Root-CA", "x") == "A Root-CA"
    assert cli.common_name("O=Muster, Söhne, CN=Muster Root-CA", "x") == "Muster Root-CA"
    assert cli.common_name("O = A", "Fallback") == "Fallback"


# --- Angriffe über Symlinks und eine fremde Root (havora.safefs): trust und
# page laufen als root (havora-pki-trust.service), das Home gehört hv-pki.
# Nur als root aussagekräftig (CI-Container).
ATTACKER = 65534  # nobody
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def hand_over(home):
    for p in [home, *home.rglob("*")]:
        if p.is_dir() and not p.is_symlink():
            os.chown(p, ATTACKER, ATTACKER)


def victim_file(pki):
    v = pki.tmp / "victim"
    v.write_text("GEHEIM\n")
    return v


def other_root(pki):
    d = pki.tmp / "fremd"
    d.mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(d / "k.pem"), "-subj", "/CN=Fremde Root", "-days", "30", "-out", str(d / "c.pem")],
                   check=True, capture_output=True)
    return (d / "c.pem").read_bytes()


@needs_root
def test_trust_symlink_root_crt(pki, fake_recovery):
    assert pki.main(["init"]) == 0
    before = (pki.tmp / "trust" / "root.pem").read_bytes()
    crt = pki.home / pki.ROOT_CRT
    crt.unlink()
    crt.symlink_to(victim_file(pki))
    hand_over(pki.home)
    with pytest.raises(Exception, match="Symlink"):
        pki.trust(pki.home)
    with pytest.raises(Exception, match="Symlink"):
        pki.page(pki.home)
    assert (pki.tmp / "trust" / "root.pem").read_bytes() == before
    assert not any(b"GEHEIM" in p.read_bytes() for p in (pki.tmp / "www").rglob("*") if p.is_file())


@needs_root
def test_trust_rejects_other_root(pki, fake_recovery):
    assert pki.main(["init"]) == 0
    before = (pki.tmp / "trust" / "root.pem").read_bytes()
    hand_over(pki.home)
    (pki.home / pki.ROOT_CRT).write_bytes(other_root(pki))
    with pytest.raises(pki.PkiError, match="Fingerabdruck"):
        pki.trust(pki.home)
    with pytest.raises(pki.PkiError, match="Fingerabdruck"):
        pki.page(pki.home)
    assert (pki.tmp / "trust" / "root.pem").read_bytes() == before
    assert (pki.tmp / "store" / "havora-pki-root.crt").read_bytes() == before


def test_trust_fingerprint_from_existing_root(pki, fake_recovery):
    """Ältere Installation ohne gespeicherten Fingerabdruck: die schon vertraute root.pem gilt."""
    assert pki.main(["init"]) == 0
    stored = pki.tmp / "trust" / "root.sha256"
    expected = pki.cert_info(pki.home / pki.ROOT_CRT)["fingerprint"]
    assert stored.read_text().strip() == expected
    stored.unlink()
    assert pki.trust(pki.home) is False
    assert stored.read_text().strip() == expected
    (pki.home / pki.ROOT_CRT).write_bytes(other_root(pki))
    stored.unlink()
    with pytest.raises(pki.PkiError, match="Fingerabdruck"):
        pki.trust(pki.home)


@needs_root
def test_init_symlink_ca_dir(pki, fake_recovery):
    outside = pki.tmp / "outside"
    outside.mkdir()
    (pki.home / "ca" / "certs").symlink_to(outside)
    hand_over(pki.home)
    with pytest.raises(Exception, match="Symlink"):
        pki.cmd_init(argparse.Namespace(key_file=None), pki.home)
    assert not list(outside.iterdir())


# --- Fingerabdruck in der Antwortdatei (answers.d/pki.yaml) ------------------

def supplement(pki):
    return pki.tmp / "state" / "answers.d" / "pki.yaml"


def test_init_pins_fingerprint(pki, fake_recovery):
    """init trägt den Fingerabdruck der neuen Root in answers.d/pki.yaml ein, die havora.yaml bleibt."""
    import re
    import yaml
    answers = pki.tmp / "state" / "havora.yaml"
    before = answers.read_bytes()
    assert pki.main(["init"]) == 0
    fp = pki.cert_info(pki.home / pki.ROOT_CRT)["fingerprint"]
    data = yaml.safe_load(supplement(pki).read_text())
    assert data == {"pki": {"root_fingerprint": fp}}
    schema = json.loads((ROOT / "module" / "schema.json").read_text())
    assert re.match(schema["properties"]["pki"]["properties"]["root_fingerprint"]["pattern"], fp)
    assert oct(supplement(pki).stat().st_mode & 0o777) == "0o600"
    assert answers.read_bytes() == before
    # nichts Geheimes: nur Kommentar und Fingerabdruck
    assert "KEY" not in pki.imported[0] and "passwort" not in pki.imported[0]
    # erneut: CA eingerichtet, nichts neu eingetragen
    assert pki.main(["init"]) == 0 and len(pki.imported) == 1


def test_init_pin_failure_keeps_ca(pki, fake_recovery, monkeypatch, capsys):
    def fail(text):
        raise pki.PkiError("havora answers import gescheitert: Test")
    monkeypatch.setattr(pki, "import_supplement", fail)
    assert pki.main(["init"]) == 0
    assert (pki.home / pki.INT_CRT).exists()
    assert "nachholen mit havora-pki pin" in capsys.readouterr().err


def test_init_does_not_overwrite_other_value(pki, fake_recovery, capsys):
    """Steht in der havora.yaml (noch nicht angewendet) ein anderer Wert: nur vergleichen, nichts schreiben."""
    answers = pki.tmp / "state" / "havora.yaml"
    answers.write_text("pki:\n  root_fingerprint: " + "ab" * 32 + "\n")
    assert pki.main(["init"]) == 0
    assert not pki.imported and not supplement(pki).exists()
    assert "steht schon pki.root_fingerprint" in capsys.readouterr().err
    assert answers.read_text() == "pki:\n  root_fingerprint: " + "ab" * 32 + "\n"


def test_init_existing_ca_only_hints(pki, fake_recovery, monkeypatch, capsys):
    """Eine schon eingerichtete Root trägt init nicht ein (könnte untergeschoben sein), es weist auf pin hin."""
    monkeypatch.setattr(pki, "import_supplement", lambda text: (_ for _ in ()).throw(pki.PkiError("aus")))
    assert pki.main(["init"]) == 0
    capsys.readouterr()
    imported = []
    monkeypatch.setattr(pki, "import_supplement", imported.append)
    assert pki.main(["init"]) == 0
    assert not imported and "havora-pki pin" in capsys.readouterr().out


def pinless_init(pki, monkeypatch):
    real = pki.import_supplement
    monkeypatch.setattr(pki, "import_supplement", lambda text: (_ for _ in ()).throw(pki.PkiError("aus")))
    assert pki.main(["init"]) == 0
    monkeypatch.setattr(pki, "import_supplement", real)
    pki.imported.clear()
    return pki.cert_info(pki.home / pki.ROOT_CRT)["fingerprint"]


def test_pin(pki, fake_recovery, monkeypatch, capsys):
    import yaml
    fp = pinless_init(pki, monkeypatch)
    capsys.readouterr()
    assert pki.main(["pin", "--yes"]) == 0
    out = capsys.readouterr().out
    assert pki.fingerprint_rows(fp)[0] in out and "gültig bis" in out and "havora apply" in out
    assert yaml.safe_load(supplement(pki).read_text())["pki"]["root_fingerprint"] == fp
    # zweites Mal: nichts zu tun
    assert pki.main(["pin", "--yes"]) == 0
    assert len(pki.imported) == 1 and "nichts zu tun" in capsys.readouterr().out


def test_pin_same_value_in_answers(pki, fake_recovery, monkeypatch, capsys):
    fp = pinless_init(pki, monkeypatch)
    colons = ":".join(fp[i:i + 2].upper() for i in range(0, 64, 2))
    (pki.tmp / "state" / "havora.yaml").write_text(f"pki:\n  root_fingerprint: \"{colons}\"\n")
    assert pki.main(["pin", "--yes"]) == 0
    assert not pki.imported and "nichts zu tun" in capsys.readouterr().out


def test_pin_refuses_other_value(pki, fake_recovery, monkeypatch, capsys):
    pinless_init(pki, monkeypatch)
    d = pki.tmp / "state" / "answers.d"
    d.mkdir()
    (d / "alt.yaml").write_text("pki:\n  root_fingerprint: " + "cd" * 32 + "\n")
    assert pki.main(["pin", "--yes"]) == 1
    assert "steht schon pki.root_fingerprint" in capsys.readouterr().err and not pki.imported


def test_pin_refuses_swapped_root(pki, fake_recovery, monkeypatch, capsys):
    """Root im Home von hv-pki ersetzt: nicht die bei init gespeicherte, pin trägt nichts ein."""
    pinless_init(pki, monkeypatch)
    (pki.TRUST_DIR / pki.FINGERPRINT_FILE).write_text("ef" * 32 + "\n")
    assert pki.main(["pin", "--yes"]) == 1
    assert "nicht die bei init gespeicherte" in capsys.readouterr().err and not pki.imported


def test_pin_asks(pki, fake_recovery, monkeypatch, capsys):
    pinless_init(pki, monkeypatch)
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    assert pki.main(["pin"]) == 1
    assert "nur mit --yes" in capsys.readouterr().err
    answers = iter(["n", "j"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    assert pki.main(["pin"]) == 1 and not pki.imported
    assert pki.main(["pin"]) == 0 and len(pki.imported) == 1


def test_pin_without_ca(pki, capsys):
    assert pki.main(["pin", "--yes"]) == 1
    assert "noch nicht eingerichtet" in capsys.readouterr().err


def test_supplement_accepted_by_core(tmp_path):
    """havora-core (answers.d): pki gibt pki.root_fingerprint frei; gleicher Wert in der havora.yaml ist
    kein Konflikt, ein anderer schon."""
    import yaml
    from havora import supplements
    from havora.errors import HavoraError
    meta = yaml.safe_load((ROOT / "module" / "module.yaml").read_text())
    fragment = json.loads((ROOT / "module" / "schema.json").read_text())
    module = types.SimpleNamespace(name="pki", meta=meta, fragment=fragment, path=ROOT / "module",
                                   tier="required")   # ab havora-core 0.138.0 (ADR 0045)
    cli = load_cli()
    fp = "12" * 32
    (tmp_path / "answers.d").mkdir()
    (tmp_path / "answers.d" / "pki.yaml").write_text(cli.supplement_text(fp))
    cfg = tmp_path / "havora.yaml"
    merged, sources = supplements.merge(cfg, {"pki": {}}, {"pki": module})
    assert merged["pki"]["root_fingerprint"] == fp and "pki.root_fingerprint" in sources
    supplements.merge(cfg, {"pki": {"root_fingerprint": fp}}, {"pki": module})
    with pytest.raises(HavoraError):
        supplements.merge(cfg, {"pki": {"root_fingerprint": "34" * 32}}, {"pki": module})


# --- Siegel (issue-seal) -----------------------------------------------------

SEAL_CN = "Muster & Söhne GmbH Siegel/Verträge"


def seal(pki, capsys, *extra, cn=SEAL_CN, out=None):
    out = out or pki.tmp / "sign" / "seal"
    rc = pki.main(["issue-seal", "--cn", cn, "--out", str(out), *extra])
    captured = capsys.readouterr()
    result = json.loads(captured.out.strip().splitlines()[-1]) if rc == 0 else None
    return rc, result, captured.err, out


def x509_text(path):
    return subprocess.run(["openssl", "x509", "-noout", "-text", "-nameopt", "utf8", "-in", str(path)],
                          capture_output=True, text=True, check=True).stdout


def test_issue_seal(pki, fake_recovery, capsys):
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0, err
    assert result["changed"] is True and result["cn"] == SEAL_CN
    assert result["files"] == {"key": str(out / "seal.key"), "cert": str(out / "seal.crt"),
                               "chain": str(out / "chain.pem")}
    assert oct(out.stat().st_mode & 0o777) == "0o700"
    assert oct((out / "seal.key").stat().st_mode & 0o777) == "0o600"
    assert oct((out / "seal.crt").stat().st_mode & 0o777) == "0o644"
    text = x509_text(out / "seal.crt")
    # Nur Subject, kein SAN; EKU Document Signing, keyUsage für Signaturen, kein CA
    assert "Subject Alternative Name" not in text
    assert "CN=Muster & Söhne GmbH Siegel/Verträge" in text and "O=Muster & Söhne GmbH" in text
    assert "1.3.6.1.5.5.7.3.36" in text or "Document Signing" in text
    assert "Server Authentication" not in text
    assert re.search(r"Key Usage: critical\n\s+Digital Signature, Non Repudiation\n", text)
    assert "CA:FALSE" in text and "Public-Key: (3072 bit)" in text
    import datetime
    days = (pki.cert_info(out / "seal.crt")["not_after"] - datetime.datetime.now(datetime.timezone.utc)).days
    assert 823 <= days <= 825
    # Kette: Siegel-Zwischen-CA, dann Root; OpenSSL prüft mit Name Constraints
    chain = (out / "chain.pem").read_bytes()
    assert chain == (pki.home / pki.SEAL_CA_CRT).read_bytes() + (pki.home / pki.ROOT_CRT).read_bytes()
    assert (pki.home / pki.INT_CRT).read_bytes() not in chain
    check = subprocess.run(["openssl", "verify", "-x509_strict", "-CAfile", str(pki.home / pki.ROOT_CRT),
                            "-untrusted", str(out / "chain.pem"), str(out / "seal.crt")], capture_output=True,
                           text=True)
    assert check.returncode == 0, check.stderr
    # Verzeichnis der Siegel
    seals = json.loads((pki.tmp / "pki-state" / "seals.json").read_text())
    assert seals[str(out)]["cn"] == SEAL_CN and seals[str(out)]["sha256"] == result["sha256"]
    # Zweiter Aufruf: nichts geändert
    before = (out / "seal.crt").read_bytes()
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is False
    assert (out / "seal.crt").read_bytes() == before


def test_issue_seal_pkcs12(pki, fake_recovery, capsys, tmp_path):
    """Wie havora-sign: PKCS#12 aus seal.key, seal.crt und chain.pem."""
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    rc, result, err, out = seal(pki, capsys)
    p12 = tmp_path / "cert.p12"
    subprocess.run(["openssl", "pkcs12", "-export", "-inkey", str(out / "seal.key"), "-in", str(out / "seal.crt"),
                    "-certfile", str(out / "chain.pem"), "-name", SEAL_CN, "-out", str(p12),
                    "-passout", "pass:test"], check=True, capture_output=True)
    certs = subprocess.run(["openssl", "pkcs12", "-in", str(p12), "-nokeys", "-passin", "pass:test"],
                           check=True, capture_output=True).stdout
    assert certs.count(b"BEGIN CERTIFICATE") == 3


def test_issue_seal_renews(pki, fake_recovery, capsys):
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    rc, first, err, out = seal(pki, capsys, "--days", "30", "--renew-days", "10")
    assert rc == 0, err
    key = (out / "seal.key").read_bytes()
    # 30 Tage Rest, Standard-Erneuerung 60 Tage vorher: neu, mit neuem Schlüssel
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is True and "läuft am" in result["reason"]
    assert result["sha256"] != first["sha256"] and (out / "seal.key").read_bytes() != key
    # Anderer Name: neu
    rc, result, err, out = seal(pki, capsys, cn="Anderes Siegel")
    assert rc == 0 and result["changed"] is True and result["reason"] == "anderer Name (CN)"
    # --force
    rc, result, err, out = seal(pki, capsys, "--force", cn="Anderes Siegel")
    assert rc == 0 and result["changed"] is True


def test_issue_seal_repairs(pki, fake_recovery, capsys):
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    rc, result, err, out = seal(pki, capsys)
    other = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                           capture_output=True, check=True).stdout
    (out / "seal.key").write_bytes(other)
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is True and "Schlüssel passt nicht" in result["reason"]
    (out / "chain.pem").unlink()
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is True and (out / "chain.pem").is_file()


def test_issue_seal_after_renew_seal_ca(pki, fake_recovery, capsys):
    """Neue Siegel-Zwischen-CA: das Siegel wird mit der neuen Kette neu ausgestellt;
    eine neue Zwischen-CA (TLS) lässt es unberührt."""
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    seal(pki, capsys)
    fake_recovery["entered"] = [KEY_A]
    assert pki.main(["renew-intermediate"]) == 0
    capsys.readouterr()
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is False
    assert pki.main(["renew-seal-ca", "--force"]) == 0
    capsys.readouterr()
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is True and result["reason"].startswith("ungültig")
    assert (out / "chain.pem").read_bytes().startswith((pki.home / pki.SEAL_CA_CRT).read_bytes())


def test_issue_seal_key_type(pki, fake_recovery, capsys):
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    rc, result, err, out = seal(pki, capsys, "--key-type", "p256")
    assert rc == 0 and "prime256v1" in x509_text(out / "seal.crt")


def test_issue_seal_not_ready(pki, capsys):
    rc, result, err, out = seal(pki, capsys)
    assert rc == pki.EXIT_NOT_READY == 3 and "noch nicht eingerichtet" in err
    assert not out.exists()


def test_issue_seal_without_seal_ca(pki, fake_recovery, capsys):
    """CA aus einer Version vor 0.10.0 (ohne Siegel-Zwischen-CA): Exit 3 bis zum nächsten apply."""
    pki.main(["init"])
    remove_seal_ca(pki)
    capsys.readouterr()
    rc, result, err, out = seal(pki, capsys)
    assert rc == 3 and "Siegel-Zwischen-CA noch nicht eingerichtet" in err
    assert not out.exists()


def test_issue_seal_rejects_tls_seal_ca(pki, fake_recovery, capsys):
    """Eine Siegel-Zwischen-CA mit EKU für TLS (z. B. untergeschoben) wird nicht benutzt."""
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    # Zwischen-CA (serverAuth/clientAuth) samt Schlüssel an die Stelle der Siegel-Zwischen-CA
    (pki.home / pki.SEAL_CA_CRT).write_bytes((pki.home / pki.INT_CRT).read_bytes())
    (pki.home / pki.SEAL_CA_KEY).write_bytes((pki.home / pki.INT_KEY).read_bytes())
    capsys.readouterr()
    rc, result, err, out = seal(pki, capsys)
    assert rc == 1 and "Siegel-Zwischen-CA ohne EKU Document Signing" in err
    assert not (out / "seal.crt").exists()


@pytest.mark.parametrize("extra,cn,message", [
    (["--days", "826"], SEAL_CN, "--days"),
    (["--days", "30", "--renew-days", "30"], SEAL_CN, "--renew-days"),
    ([], "", "--cn"),
    ([], "x" * 65, "--cn"),
    ([], "Siegel\nzwei", "--cn"),
    (["--owner", "gibt-es-nicht"], SEAL_CN, "--owner"),
])
def test_issue_seal_rejects(pki, fake_recovery, capsys, extra, cn, message):
    pki.main(["init"])
    capsys.readouterr()
    rc, result, err, out = seal(pki, capsys, *extra, cn=cn)
    assert rc == 1 and message in err
    assert not out.exists()


def test_issue_seal_relative_out(pki, fake_recovery, capsys):
    pki.main(["init"])
    capsys.readouterr()
    assert pki.main(["issue-seal", "--cn", "S", "--out", "relativ"]) == 1
    assert "absolut" in capsys.readouterr().err


def test_issue_seal_hostname_cn(pki, fake_recovery, capsys):
    """Ein CN, der wie ein Hostname aussieht, unterliegt bei OpenSSL den Name Constraints."""
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    capsys.readouterr()
    rc, result, err, out = seal(pki, capsys, cn="siegel.firma.internal")
    assert rc == 0, err
    rc, result, err, out = seal(pki, capsys, cn="siegel.example.com", out=pki.tmp / "sign" / "fremd")
    assert rc == 1 and "Prüfen des Siegels" in err
    assert not (pki.tmp / "sign" / "fremd" / "seal.crt").exists()


def test_issue_seal_no_secret_in_argv(pki, fake_recovery, capsys, monkeypatch):
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    seen = []
    real = subprocess.run

    def spy(argv, *a, **kw):
        seen.append(" ".join(map(str, argv)))
        return real(argv, *a, **kw)
    monkeypatch.setattr(subprocess, "run", spy)
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and "passwort-der-zwischen-ca" not in "\n".join(seen)
    # Kein unverschlüsselter Schlüssel der Zwischen-CA bleibt liegen
    assert not [p for p in pki.home.rglob("*") if p.name == "int.key"]


def test_info_lists_seals(pki, fake_recovery, capsys):
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    seal(pki, capsys)
    assert pki.main(["info"]) == 0
    assert f"Siegel:      CN={SEAL_CN}" in capsys.readouterr().out


# --- Siegel-Zwischen-CA ------------------------------------------------------

def remove_seal_ca(pki):
    """Stand vor 0.10.0: keine Siegel-Zwischen-CA."""
    for rel in (pki.SEAL_CA_CRT, pki.SEAL_CA_KEY):
        (pki.home / rel).unlink()
    (pki.home / pki.SEAL_CA_DIR).rmdir()


def seal_ca_key(pki, tmp_path):
    key = tmp_path / "seal_ca.key"
    subprocess.run(["openssl", "pkey", "-in", str(pki.home / pki.SEAL_CA_KEY), "-passin",
                    "pass:passwort-der-zwischen-ca", "-out", str(key)], check=True, capture_output=True)
    return key


def test_seal_ca_init(pki, fake_recovery):
    """init legt die Siegel-Zwischen-CA an: von der Root signiert, nur EKU Document Signing,
    pathlen 0, Name Constraint auf die Organisation, Schlüssel verschlüsselt und nur für root."""
    assert pki.main(["init"]) == 0
    home = pki.home
    crt, key = home / pki.SEAL_CA_CRT, home / pki.SEAL_CA_KEY
    assert oct((home / "seal").stat().st_mode & 0o777) == "0o755"
    assert oct(key.stat().st_mode & 0o777) == "0o600" and oct(crt.stat().st_mode & 0o777) == "0o644"
    assert key.stat().st_uid == os.geteuid()
    assert b"ENCRYPTED PRIVATE KEY" in key.read_bytes()
    text = x509_text(crt)
    assert "O=Muster & Söhne GmbH, CN=Muster & Söhne GmbH Siegel-CA" in text
    assert re.search(r"Basic Constraints: critical\n\s+CA:TRUE, pathlen:0\n", text)
    assert re.search(r"Key Usage: critical\n\s+Certificate Sign, CRL Sign\n", text)
    assert re.search(r"Extended Key Usage: \n\s+(1\.3\.6\.1\.5\.5\.7\.3\.36|Document Signing)\n", text)
    assert "TLS Web" not in text
    # OpenSSL zeigt den dirName mit Escapes; UTF8String „Söhne“ wie im Subject
    assert re.search(r"Name Constraints: critical\n\s+Permitted:\n\s+DirName:O = Muster & S\\C3\\B6hne GmbH\n",
                     text)
    pki.verify_chain(home / pki.ROOT_CRT, crt)
    import datetime
    days = (pki.cert_info(crt)["not_after"] - datetime.datetime.now(datetime.timezone.utc)).days
    assert 1820 < days <= 1826
    assert not list(home.rglob("*.key"))


def test_seal_name_constraints_der(pki):
    """Eigenes DER des Name Constraints = das von OpenSSL (ASCII, dort ohne Umlaut-Problem)."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        Path(d, "ext.cnf").write_text("[req]\ndistinguished_name = dn\n[dn]\n[x]\n"
                                      "nameConstraints = critical,permitted;dirName:nc_dn\n"
                                      "[nc_dn]\nO = Muster GmbH\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-keyout", f"{d}/k", "-subj", "/CN=x", "-config", f"{d}/ext.cnf",
                        "-extensions", "x", "-utf8", "-out", f"{d}/c.pem", "-outform", "PEM"],
                       check=True, capture_output=True)
        der = subprocess.run(["openssl", "x509", "-in", f"{d}/c.pem", "-outform", "DER"], check=True,
                             capture_output=True).stdout
    ours = bytes.fromhex(pki.seal_name_constraints("Muster GmbH"))
    # OpenSSL kodiert ASCII als UTF8String (string_mask utf8only): identisch im Zertifikat enthalten
    assert ours in der


def test_seal_ca_not_for_tls(pki, fake_recovery, tmp_path):
    """Ein TLS-Zertifikat von der Siegel-Zwischen-CA weist OpenSSL zurück (EKU der Kette);
    dasselbe von der Zwischen-CA gilt."""
    pki.main(["init"])
    key = seal_ca_key(pki, tmp_path)
    home = pki.home

    def tls_leaf(ca, ca_key, name):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", str(tmp_path / f"{name}.key"), "-subj", "/CN=www.firma.internal", "-days", "1",
                        "-CA", str(ca), "-CAkey", str(ca_key), "-addext", "subjectAltName=DNS:www.firma.internal",
                        "-addext", "extendedKeyUsage=serverAuth", "-out", str(tmp_path / f"{name}.crt")],
                       check=True, capture_output=True)
        return subprocess.run(["openssl", "verify", "-purpose", "sslserver", "-CAfile", str(home / pki.ROOT_CRT),
                               "-untrusted", str(ca), str(tmp_path / f"{name}.crt")], capture_output=True, text=True)
    bad = tls_leaf(home / pki.SEAL_CA_CRT, key, "seal-tls")
    assert bad.returncode != 0 and "at 1 depth lookup: unsuitable certificate purpose" in bad.stdout + bad.stderr
    int_key = tmp_path / "int.key"
    subprocess.run(["openssl", "pkey", "-in", str(home / pki.INT_KEY), "-passin", "pass:passwort-der-zwischen-ca",
                    "-out", str(int_key)], check=True, capture_output=True)
    good = tls_leaf(home / pki.INT_CRT, int_key, "int-tls")
    assert good.returncode == 0, good.stdout + good.stderr


def test_seal_ca_dirname_constraint(pki, fake_recovery, tmp_path):
    """Siegel fremder Organisationen (O) weist OpenSSL zurück."""
    pki.main(["init"])
    key = seal_ca_key(pki, tmp_path)
    home = pki.home
    results = {}
    for name, subj in (("eigen", "/O=Muster & Söhne GmbH/CN=Siegel"), ("fremd", "/O=Fremd GmbH/CN=Siegel")):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", str(tmp_path / f"{name}.key"), "-utf8", "-subj", subj, "-days", "1",
                        "-CA", str(home / pki.SEAL_CA_CRT), "-CAkey", str(key),
                        "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "keyUsage=critical,digitalSignature",
                        "-addext", "extendedKeyUsage=1.3.6.1.5.5.7.3.36", "-out", str(tmp_path / f"{name}.crt")],
                       check=True, capture_output=True)
        results[name] = subprocess.run(["openssl", "verify", "-x509_strict", "-CAfile", str(home / pki.ROOT_CRT),
                                        "-untrusted", str(home / pki.SEAL_CA_CRT), str(tmp_path / f"{name}.crt")],
                                       capture_output=True, text=True)
    assert results["eigen"].returncode == 0, results["eigen"].stdout + results["eigen"].stderr
    assert results["fremd"].returncode != 0
    assert "subtree" in (results["fremd"].stdout + results["fremd"].stderr).lower()


def test_init_migrates_seal_ca(pki, fake_recovery, capsys):
    """Upgrade: init (Hook von apply) legt die fehlende Siegel-Zwischen-CA über Clevis an, danach nichts mehr."""
    pki.main(["init"])
    int_before = (pki.home / pki.INT_CRT).read_bytes()
    remove_seal_ca(pki)
    capsys.readouterr()
    assert pki.main(["init"]) == 0
    assert "Siegel-Zwischen-CA angelegt" in capsys.readouterr().out
    assert (pki.home / pki.INT_CRT).read_bytes() == int_before
    pki.verify_chain(pki.home / pki.ROOT_CRT, pki.home / pki.SEAL_CA_CRT)
    before = (pki.home / pki.SEAL_CA_CRT).read_bytes()
    assert pki.main(["init"]) == 0
    assert "nichts geändert" in capsys.readouterr().out
    assert (pki.home / pki.SEAL_CA_CRT).read_bytes() == before
    assert not list((pki.home / "seal").glob("seal_ca.crt.*"))


def test_init_migration_needs_current_key(pki, fake_recovery, capsys):
    """Root-Schlüssel noch mit dem alten Wiederherstellungsschlüssel (rotate-key ohne Hook): Hinweis auf rewrap."""
    pki.main(["init"])
    remove_seal_ca(pki)
    fake_recovery["current"] = KEY_B
    capsys.readouterr()
    assert pki.main(["init"]) == 1
    assert "havora-pki rewrap" in capsys.readouterr().err
    assert not (pki.home / pki.SEAL_CA_CRT).exists()


def test_init_migration_with_key_file(pki, fake_recovery, monkeypatch, capsys):
    pki.main(["init"])
    remove_seal_ca(pki)
    fake_recovery["current"] = KEY_B        # Clevis würde den falschen liefern
    monkeypatch.setattr(sys, "stdin", io.StringIO(KEY_A + "\n"))
    assert pki.main(["init", "--key-file", "-"]) == 0
    assert (pki.home / pki.SEAL_CA_CRT).is_file()


def test_renew_seal_ca(pki, fake_recovery, capsys, monkeypatch):
    pki.main(["init"])
    capsys.readouterr()
    before = (pki.home / pki.SEAL_CA_CRT).read_bytes()
    # Nicht fällig: nichts, auch kein Clevis
    real = pki.current_recovery_key
    monkeypatch.setattr(pki, "current_recovery_key", lambda key_file=None: pytest.fail("Clevis ohne Bedarf"))
    assert pki.main(["renew-seal-ca"]) == 0
    assert "nichts zu tun" in capsys.readouterr().out
    assert (pki.home / pki.SEAL_CA_CRT).read_bytes() == before
    monkeypatch.setattr(pki, "current_recovery_key", real)
    # Fällig (Restlaufzeit höchstens SEAL_CA_RENEW_DAYS): erneuert, altes Zertifikat bleibt
    monkeypatch.setattr(pki, "SEAL_CA_RENEW_DAYS", 2000)
    assert pki.main(["renew-seal-ca"]) == 0
    assert "erneuert (läuft am" in capsys.readouterr().out
    assert (pki.home / pki.SEAL_CA_CRT).read_bytes() != before
    assert [p.read_bytes() for p in (pki.home / "seal").glob("seal_ca.crt.*")] == [before]
    pki.verify_chain(pki.home / pki.ROOT_CRT, pki.home / pki.SEAL_CA_CRT)


def test_renew_seal_ca_repairs(pki, fake_recovery, capsys):
    """Schlüssel passt nicht zum Zertifikat: erneuert."""
    pki.main(["init"])
    other = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-aes-256-cbc", "-pass", "pass:passwort-der-zwischen-ca"],
                           capture_output=True, check=True).stdout
    (pki.home / pki.SEAL_CA_KEY).write_bytes(other)
    capsys.readouterr()
    assert pki.main(["renew-seal-ca"]) == 0
    assert "Schlüssel passt nicht" in capsys.readouterr().out


def test_renew_seal_ca_organization(pki, fake_recovery, capsys):
    """Neue Organisation in pki.json: Siegel-Zwischen-CA neu, danach Siegel mit dem neuen O."""
    pki.main(["init"])
    (pki.tmp / "sign").mkdir()
    seal(pki, capsys)
    conf = json.loads((pki.tmp / "pki.json").read_text())
    conf["organization"] = "Neue Firma GmbH"
    (pki.tmp / "pki.json").write_text(json.dumps(conf))
    # Bis zur Erneuerung bleibt das Siegel gültig (O aus der Siegel-Zwischen-CA)
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is False
    assert pki.main(["renew-seal-ca"]) == 0
    assert "andere Organisation" in capsys.readouterr().out
    rc, result, err, out = seal(pki, capsys)
    assert rc == 0 and result["changed"] is True
    assert "O=Neue Firma GmbH" in x509_text(out / "seal.crt")


def test_renew_seal_ca_without_ca(pki, capsys):
    assert pki.main(["renew-seal-ca"]) == 0
    assert "noch nicht eingerichtet" in capsys.readouterr().out


def test_info_shows_seal_ca(pki, fake_recovery, capsys):
    pki.main(["init"])
    capsys.readouterr()
    assert pki.main(["info"]) == 0
    out = capsys.readouterr().out
    assert "Siegel-Zwischen-CA: O=Muster & Söhne GmbH" in out and "DirName:O = Muster & Söhne GmbH" in out
