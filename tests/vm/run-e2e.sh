#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-pki auf dem Proxmox der Sandbox (als root dort): frische VM mit
# bashclub OS aus der ISO, lokale Domain firma.internal, Minimalausstattung
# plus vault; havora-core/-host, -proxy und -pki aus <eingabe>, alle anderen
# Pakete aus havora-testing über den apt-Cache. havora apply richtet die CA
# ein (hooks.apply: havora-pki init), Caddy holt
# Zertifikate von step-ca, HTTPS von außen mit und ohne Root, SSO am
# Passwortsafe, Name Constraints, Status, Export, GPO, Schlüsselwechsel,
# Neustart. Danach VM löschen (--keep: behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
# <eingabe>: aus tests/vm/eingabe.sh
# VMID, IP, MAC, PORT: Test-VM und Port des Antwortdatei-Servers
set -u
input=$(cd "$1" && pwd)
keep=${2:-}
vmid=${VMID:-9299}
ip=${IP:-10.91.0.199}
mac=${MAC:-52:54:00:91:01:99}
infra=10.91.0.20
domain=firma.internal
failed=0
out=/tmp/e2e-pki-$vmid
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
sut() { timeout 900 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -15
		failed=$((failed + 1))
	fi
}
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
pc() { sut "bash /root/e2e/pki-checks.sh $*"; }
ext() { sut "ip netns exec extern env VAULT_ADDR=192.0.2.1 python3 /root/vault-e2e.py $*"; }
loc() { sut "VAULT_ADDR=127.0.0.1 python3 /root/vault-e2e.py $*"; }
id_e2e() { sut "python3 /root/identity-e2e.py $*"; }
idempotent() { sut "havora apply -n | grep -qx 'Keine Änderungen.'"; }
healthy() {
	sut "havora status --json" | python3 -c '
import json, sys
for c in json.load(sys.stdin)["containers"]:
    if c["service"] == sys.argv[1] and not c["oneshot"]:
        print(c["component"], c["active_state"], c["health"], c["image"])' "$1" >"$out-containers.txt" || return 1
	cat "$out-containers.txt"
	for c in $2; do
		grep -q "^$c active healthy registry.havora-it.de/havora-$1/" "$out-containers.txt" || return 1
	done
}
# Vom Proxmox (10.91.0.1, internes Netz) mit der Root der CA
vault_intern_200() { [ "$(curl -sS --max-time 15 --cacert "$out-root.pem" --resolve "vault.$domain:443:$ip" -o /dev/null -w '%{http_code}' "https://vault.$domain/")" = 200 ]; }
ca_intern() { curl -sS --max-time 15 --cacert "$out-root.pem" --resolve "ca.$domain:443:$ip" "https://ca.$domain/acme/devices/directory" | grep -q newOrder; }

echo "== VM $vmid ($ip) mit bashclub OS aus der ISO"
PORT=${PORT:-8299} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" || { echo "Installation gescheitert"; exit 1; }
wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }

thp=$(infra "sudo tang-show-keys" | head -1)
disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
sut "mkdir -p /root/e2e"
scp $ssh_opts -q "$input"/* "root@$ip:/root/e2e/"
sut "cp /root/e2e/sut-prepare.sh /root/e2e/crowdsec-apt-source.sh /root/e2e/havora-thirdparty.asc /root/e2e/identity-e2e.py /root/e2e/smtp-sink.py /root/e2e/vault-e2e.py /root/"
check "Installer-Ersatz (rpool/hv, Tang, Test-Registry)" sut "sh /root/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
check "Paketquelle havora-testing über den apt-Cache" pc quelle
check "Netz-Namespace extern (192.0.2.7)" pc netz
sut "printf 'smtp_password: e2e-platzhalter-smtp\n' >/root/secrets.yaml && sed 's/__TANG_THP__/$thp/' /root/e2e/havora.yaml >/root/havora.yaml && install -m 0600 /root/havora.yaml /root/secrets.yaml /var/lib/havora/"
check "Pakete: core, host, proxy, pki lokal gebaut; firewall, crowdsec, identity, vault aus havora-testing" sut "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y /root/e2e/*.deb havora-firewall havora-crowdsec havora-identity havora-vault dnsutils >/dev/null && dpkg-query -W 'havora-*'"
sut "dpkg-query -W 'havora-*'" | sed 's/^/       Stand: /'
check "step-ca aus der Test-Registry (unsigniert, nur E2E)" pc images
if [ "$failed" -ne 0 ]; then
	echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"
	[ "$keep" = --keep ] || { qm stop "$vmid" >/dev/null 2>&1; qm destroy "$vmid" --purge >/dev/null; echo "== VM $vmid gelöscht"; }
	exit 1
fi

echo "== Einrichtung mit lokaler Domain"
check "havora validate (lokale Domain, Hinweis auf havora-pki init)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q 'havora-pki init'"
check "havora apply richtet die CA ein (hooks.apply: havora-pki init)" sh -c "ssh $ssh_opts root@$ip 'cd /; havora apply' 2>&1 | tee /dev/stderr | grep -q 'Hook pki: bin/init'"
check "Namensauflösung der lokalen Domain (unbound)" pc dns
check "CA eingerichtet (Root mit dem Wiederherstellungsschlüssel über Clevis), zweites init ändert nichts" pc init
check "step-ca läuft" pc step-ca
check "havora apply nach init" sut "havora apply"
check "Idempotenz: apply -n leer" idempotent
check "Caddy: Zertifikate der eigenen CA für vault, sso" pc zertifikat "vault.$domain" "sso.$domain"
check "Caddy: Zertifikate für admin, ca" pc zertifikat "admin.$domain" "ca.$domain"
check "Root mit Name Constraints" pc root-nc
check "Caddy: Zertifikat für dc.ad.$domain (LDAPS)" pc zertifikat "dc.ad.$domain"
check "LDAPS des DC mit Zertifikat der eigenen CA (certsync)" pc ldaps
check "Samba, Authelia, SAMADCON healthy" healthy identity "samba authelia samadcon"
check "Vaultwarden healthy" healthy vault vaultwarden
check "Caddy healthy" healthy proxy caddy
check "step-ca healthy" healthy pki step-ca
sut "cat /etc/havora/pki/root.pem" >"$out-root.pem"
sut "cp /etc/havora/pki/root.pem /root/e2e-acme-root.pem"

echo "== Zugriff mit und ohne Root"
check "Von außen (192.0.2.7) mit importierter Root: HTTPS ohne Fehler" pc extern
check "Von außen ohne Root: Zertifikatsfehler" pc extern-ohne-root
check "Aus dem internen Netz (10.91.0.1) mit Root: vault 200" vault_intern_200
check "ca.$domain intern: ACME-Verzeichnis devices" pc ca-intern
check "ca.$domain von außen: 403" pc ca-extern
check "ca.$domain aus dem internen Netz (10.91.0.1): ACME-Verzeichnis" ca_intern
sut "systemd-run --unit=e2e-smtp-sink python3 /root/smtp-sink.py 10.77.0.1 1025 /root/smtp-sink" >/dev/null 2>&1

echo "== SSO am Passwortsafe (Vaultwarden → Authelia über die eigene CA)"
check "AD-Nutzer e2e-anna, e2e-bert" id_e2e users
check "TOTP für e2e-bert (Code per Mail)" id_e2e totp-bert
check "Erste Anmeldung per SSO von außen mit Root: Konto, Master-Passwort" ext sso e2e-bert
check "Erneute Anmeldung per SSO" ext sso-again e2e-bert

echo "== Name Constraints"
check "Zwischen-CA: fremde Domains und öffentliche IPs scheitern an den Name Constraints" pc constraints
check "step-ca: ACME-Auftrag für fremde Domain abgelehnt" pc acme-fremd

echo "== Status, Export, GPO"
check "pki.root_fingerprint: fehlt WARN, richtig OK, abweichend FEHLER/CRIT" pc fingerabdruck
check "Status: PKI grün (Checkmk)" pc status
check "Status: Ablauf der Zwischen-CA (WARN 90, CRIT 30 Tage vorher)" pc ablauf
check "Export pem, der, mobileconfig, gpo" pc export
check "GPO „Havora Root-CA“ von havora-identity verwaltet (gpo.d)" pc gpo
sut "havora-pki info" | sed 's/^/       /'

echo "== Wiederherstellungsschlüssel"
check "rotate-key: Hook verschlüsselt den Root-Schlüssel neu" pc rotate
check "Status nach rotate-key: PKI Root-Schlüssel grün" pc status
check "renew-intermediate mit dem Wiederherstellungsschlüssel" pc renew
check "Neue Zwischen-CA: Caddy bekommt weiter Zertifikate (step-ca neu gestartet)" pc step-ca
check "Idempotenz nach den Prüfungen" idempotent

echo "== Neustart"
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
check "rpool/hv entsperrt" sut "timeout 120 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "step-ca nach Neustart aktiv" sut "timeout 420 sh -c 'until systemctl --user -M hv-pki@ is-active -q havora-pki-step-ca.service; do sleep 5; done'"
check "Vaultwarden nach Neustart aktiv" sut "timeout 420 sh -c 'until systemctl --user -M hv-vault@ is-active -q havora-vault-vaultwarden.service; do sleep 5; done'"
check "Caddy nach Neustart aktiv" sut "timeout 300 sh -c 'until systemctl --user -M hv-proxy@ is-active -q havora-proxy-caddy.service; do sleep 5; done'"
check "havora-pki-trust.service aktiv, Root im Speicher" sut "systemctl is-active -q havora-pki-trust.service && grep -q \"\$(sed -n 2p /etc/havora/pki/root.pem)\" /etc/ssl/certs/ca-certificates.crt"
check "step-ca healthy" healthy pki step-ca
check "Alle Container aktiv und healthy (≤ 7 min)" pc gesund
check "Zertifikat für vault nach Neustart" pc zertifikat "vault.$domain"
check "LDAPS nach Neustart" pc ldaps
check "Aus dem internen Netz (10.91.0.1) mit Root: vault 200" vault_intern_200
check "Status nach Neustart: PKI grün" pc status
check "apply -n nach Neustart leer" idempotent
check "Anmeldung per SSO nach Neustart (vom Server)" loc sso-again e2e-bert

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1
	qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
