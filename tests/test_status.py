"""bin/status: Zwischen-CA (Ablauf), ACME, Root-Schlüssel."""
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATUS = ROOT / "module" / "bin" / "status"


def certs(home, days):
    d = home / "ca" / "certs"
    d.mkdir(parents=True)
    for name in ("root_ca", "intermediate_ca"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-keyout", "/dev/null", "-subj", f"/CN={name}", "-days", str(days),
                        "-out", str(d / f"{name}.crt")], check=True, capture_output=True)
    (home / "status.env").write_text("CA_HOST=ca.firma.internal\nACME_URL=https://127.0.0.1:9/acme/acme/directory\n")


def status(home, **env):
    out = subprocess.run([str(STATUS)], capture_output=True, text=True, check=True,
                         env={**os.environ, "HAVORA_HOME": str(home), **env}).stdout
    return {line.split('"')[1]: line for line in out.splitlines()}


def test_not_initialized(tmp_path):
    lines = status(tmp_path)
    assert lines["PKI Zwischen-CA"].startswith('1 "PKI Zwischen-CA" - eigene CA noch nicht eingerichtet')
    assert set(lines) == {"PKI Zwischen-CA"}


def test_expiry(tmp_path):
    certs(tmp_path, 1826)
    lines = status(tmp_path, HAVORA_PKI_KEY_ID="")
    assert lines["PKI Zwischen-CA"].startswith('0 "PKI Zwischen-CA" days=')
    assert lines["PKI ACME"].startswith('2 "PKI ACME" - ACME nicht erreichbar')
    import datetime
    soon = (datetime.date.today() + datetime.timedelta(days=1826 - 80)).isoformat()
    assert status(tmp_path, HAVORA_PKI_NOW=soon)["PKI Zwischen-CA"].startswith("1 ")
    later = (datetime.date.today() + datetime.timedelta(days=1826 - 20)).isoformat()
    line = status(tmp_path, HAVORA_PKI_NOW=later)["PKI Zwischen-CA"]
    assert line.startswith("2 ") and "renew-intermediate" in line


def test_root_key(tmp_path):
    certs(tmp_path, 1826)
    (tmp_path / "root").mkdir()
    (tmp_path / "root" / "recovery-id").write_text("AAAA-BBBB\n")
    assert status(tmp_path, HAVORA_PKI_KEY_ID="AAAA-BBBB")["PKI Root-Schlüssel"].startswith("0 ")
    line = status(tmp_path, HAVORA_PKI_KEY_ID="CCCC-DDDD")["PKI Root-Schlüssel"]
    assert line.startswith("1 ") and "havora-pki rewrap" in line
