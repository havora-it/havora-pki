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


def test_root_fingerprint(tmp_path):
    certs(tmp_path, 1826)
    fp = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in",
                         str(tmp_path / "ca/certs/root_ca.crt")], capture_output=True, text=True,
                        check=True).stdout.split("=", 1)[1].strip().replace(":", "").lower()
    env = {"HAVORA_CONFIG": str(tmp_path / "state" / "havora.yaml")}
    line = status(tmp_path, **env)["PKI Root"]
    assert line.startswith("1 ") and f"SHA-256 {fp}" in line and "havora-pki pin" in line
    # nur in answers.d (init bzw. pin während apply, status.env noch alt): gilt schon
    (tmp_path / "state" / "answers.d").mkdir(parents=True)
    (tmp_path / "state" / "answers.d" / "pki.yaml").write_text(f'pki:\n  root_fingerprint: "{fp}"\n')
    assert status(tmp_path, **env)["PKI Root"].startswith("0 ")
    (tmp_path / "state" / "answers.d" / "pki.yaml").write_text('pki:\n  root_fingerprint: "' + "0" * 64 + '"\n')
    assert status(tmp_path, **env)["PKI Root"].startswith("2 ")
    (tmp_path / "state" / "answers.d" / "pki.yaml").unlink()
    with open(tmp_path / "status.env", "a") as f:
        f.write(f"ROOT_FINGERPRINT={fp}\n")
    assert status(tmp_path)["PKI Root"].startswith("0 ")
    (tmp_path / "status.env").write_text("ROOT_FINGERPRINT=" + "0" * 64 + "\n")
    line = status(tmp_path)["PKI Root"]
    assert line.startswith("2 ") and "weicht" in line


def test_check_root(tmp_path):
    import json
    certs(tmp_path, 10)
    script = ROOT / "module" / "bin" / "check-root"

    def run(cfg):
        return subprocess.run([str(script)], input=json.dumps(cfg), capture_output=True, text=True,
                              env={**os.environ, "HAVORA_HOME": str(tmp_path)})
    assert run({"pki": {}}).returncode == 0
    bad = run({"pki": {"root_fingerprint": "0" * 64}})
    assert bad.returncode == 1 and "weicht von der Antwortdatei ab" in bad.stdout
    fp = subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256", "-in",
                         str(tmp_path / "ca/certs/root_ca.crt")], capture_output=True, text=True,
                        check=True).stdout.split("=", 1)[1].strip()
    assert run({"pki": {"root_fingerprint": fp}}).returncode == 0
    assert run({"pki": {"root_fingerprint": "0" * 64}}).returncode == 1
    assert subprocess.run([str(script)], input=json.dumps({"pki": {"root_fingerprint": "0" * 64}}),
                          capture_output=True, text=True,
                          env={**os.environ, "HAVORA_HOME": str(tmp_path / "leer")}).returncode == 0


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



def test_root_key_hypervisor(tmp_path):
    """Modus hypervisor: Schlüssel ohne eigene Verschlüsselung, kein zfs-Aufruf."""
    certs(tmp_path, 1826)
    (tmp_path / "root").mkdir()
    (tmp_path / "root" / "root_ca_key").write_text("x")
    line = status(tmp_path, HAVORA_PKI_KEY_ID="CCCC-DDDD")["PKI Root-Schlüssel"]
    assert line.startswith("0 ") and "Datenplatte" in line


def seal_ca(home, days, eku="1.3.6.1.5.5.7.3.36", org="Muster GmbH"):
    d = home / "seal"
    d.mkdir(exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", "/dev/null", "-subj", f"/O={org}/CN={org} Siegel-CA", "-days", str(days),
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", f"extendedKeyUsage={eku}",
                    "-out", str(d / "seal_ca.crt")], check=True, capture_output=True)


def test_seal_ca(tmp_path):
    import json
    certs(tmp_path, 1826)
    conf = tmp_path / "pki.json"
    conf.write_text(json.dumps({"organization": "Muster GmbH"}))
    env = {"HAVORA_PKI_CONF": str(conf)}
    line = status(tmp_path, **env)["PKI Siegel-CA"]
    assert line.startswith('1 "PKI Siegel-CA" - Siegel-Zwischen-CA fehlt') and "havora apply" in line
    seal_ca(tmp_path, 1826)
    line = status(tmp_path, **env)["PKI Siegel-CA"]
    assert line.startswith("0 ") and "nur Document Signing" in line and "days=" in line
    # fällig seit 825 Tagen, nach einer Woche ohne Erneuerung WARN
    seal_ca(tmp_path, 820)
    assert status(tmp_path, **env)["PKI Siegel-CA"].startswith("0 ")
    seal_ca(tmp_path, 800)
    line = status(tmp_path, **env)["PKI Siegel-CA"]
    assert line.startswith("1 ") and "automatische Erneuerung" in line and "havora-pki-seal-ca" in line
    seal_ca(tmp_path, 20)
    assert status(tmp_path, **env)["PKI Siegel-CA"].startswith("2 ")
    # falsche EKU: CRIT
    seal_ca(tmp_path, 1826, eku="serverAuth,clientAuth")
    line = status(tmp_path, **env)["PKI Siegel-CA"]
    assert line.startswith("2 ") and "falscher EKU" in line
    seal_ca(tmp_path, 1826, eku="1.3.6.1.5.5.7.3.36,serverAuth")
    assert status(tmp_path, **env)["PKI Siegel-CA"].startswith("2 ")
    # Organisation geändert: WARN, bis der Timer erneuert
    conf.write_text(json.dumps({"organization": "Neue Firma/GmbH"}))
    seal_ca(tmp_path, 1826)
    line = status(tmp_path, **env)["PKI Siegel-CA"]
    assert line.startswith("1 ") and "Neue Firma GmbH" in line


def test_seal_ca_not_initialized(tmp_path):
    assert "PKI Siegel-CA" not in status(tmp_path)
