#!/bin/bash
# Prüfungen für den E2E-Test von havora-pki, auf dem Testserver als root
# (Aufruf aus tests/vm/run-e2e.sh). Zeilen mit OK sind Einzelbefunde.
#
#   quelle               havora-testing über den apt-Cache (Proxy)
#   images               step-ca aus der Test-Registry (pki-e2e/…, unsigniert)
#   netz                 Netz-Namespace "extern" (192.0.2.7, öffentlich)
#   <prüfung> [args]     siehe case unten
set -u
domain=firma.internal
ns=extern
host4=192.0.2.1
root_pem=/etc/havora/pki/root.pem
home=/srv/hv/pki
# internal_address lan: erste eigene Adresse im Testnetz 10.91.0.0/24
lan=$(ip -4 -o addr show | awk '$4 ~ /^10\.91\.0\./ { sub("/.*", "", $4); print $4; exit }')

wait_for() {
	local secs=$1
	shift
	for _ in $(seq "$secs"); do
		"$@" >/dev/null 2>&1 && return 0
		sleep 1
	done
	"$@"
}
as_pki() { (cd / && runuser -u hv-pki -- env XDG_RUNTIME_DIR="/run/user/$(id -u hv-pki)" "$@"); }
# Zertifikat, das Caddy für <name> ausliefert (SNI über 127.0.0.1:443)
# Zertifikat, das Caddy für einen Namen ausliefert; wiederholt, weil Caddy
# kurz nach apply bzw. einer neuen Ausstellung neu lädt und dann für einen
# Moment keins ausliefert
served() {
	local pem
	for _ in $(seq 30); do
		pem=$(openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 2>/dev/null) &&
			[ -n "$pem" ] && { echo "$pem" | openssl x509 "${@:2}"; return; }
		sleep 2
	done
	return 1
}

case $1 in
quelle)
	set -e
	install -m 0644 /root/e2e/bashclub.asc /usr/share/keyrings/havora-testing.asc
	cat >/etc/apt/sources.list.d/havora-testing.sources <<S
Types: deb
URIs: http://192.168.221.6:8080/pulp/content/havora/testing
Suites: trixie
Components: main
Signed-By: /usr/share/keyrings/havora-testing.asc
S
	# Proxy nur für den Rechner der Havora-Quelle (wie freehold-vm full/quelle.sh)
	echo 'Acquire::http::Proxy::192.168.221.6 "http://10.91.0.20:3142";' >/etc/apt/apt.conf.d/90havora-testing-proxy
	apt-get -o DPkg::Lock::Timeout=300 update -qq
	apt-cache policy havora-identity havora-vault | grep -E '^havora|Kandidat|Candidate'
	;;
images)
	# Nur E2E: step-ca liegt unsigniert unter pki-e2e/… (freehold-images
	# hat es noch nicht veröffentlicht)
	cat >/etc/containers/registries.conf.d/98-e2e-pki.conf <<C
[[registry]]
prefix = "registry.havora-it.de/havora-pki/step-ca"
location = "registry.havora-it.de/pki-e2e/havora-pki/step-ca"
insecure = true
C
	python3 - <<'PY'
import json, os
path = "/etc/containers/policy.json"
if os.path.exists(path):
    p = json.load(open(path))
    docker = p.setdefault("transports", {}).setdefault("docker", {})
    if any(k.startswith("registry.havora-it.de") for k in docker):
        for prefix in ("registry.havora-it.de/", "registry.havora-it.de/pki-e2e/"):
            docker[prefix + "havora-pki/step-ca"] = [{"type": "insecureAcceptAnything"}]
        json.dump(p, open(path, "w"), indent=2)
        print("OK policy.json: Ausnahme für step-ca")
PY
	;;
netz)
	set -e
	ip netns add "$ns"
	ip link add hv-e2e type veth peer name hv-e2e-ns
	ip link set hv-e2e-ns netns "$ns"
	ip addr add "$host4/24" dev hv-e2e
	ip link set hv-e2e up
	ip -n "$ns" addr add 192.0.2.7/24 dev hv-e2e-ns
	ip -n "$ns" link set hv-e2e-ns up
	ip -n "$ns" link set lo up
	ip -n "$ns" route add default via "$host4"
	;;
dns)
	# unbound: Namen der lokalen Domain auf internal_address, Rest NXDOMAIN
	for n in vault sso admin ca hv; do
		a=$(dig +short @127.0.0.1 "$n.$domain" A)
		[ "$a" = "$lan" ] || { echo "$n.$domain → '$a'"; exit 1; }
	done
	[ "$(dig +short @127.0.0.1 "$domain" A)" = "$lan" ] || exit 1
	dig @127.0.0.1 "gibtsnicht.$domain" A | grep -q 'status: NXDOMAIN' || exit 1
	[ "$(dig +short @127.0.0.1 "dc.ad.$domain" A)" = "$lan" ] || { echo "dc.ad.$domain"; exit 1; }
	# AD-Zone weiter beim DC (Stub-Zone von havora-identity)
	dig +short @127.0.0.1 "_ldap._tcp.ad.$domain" SRV | grep -q "dc.ad.$domain" || { echo "SRV _ldap._tcp fehlt"; exit 1; }
	echo "OK vault, sso, admin, ca, hv, $domain und dc.ad.$domain → $lan (internal_address lan); unbekannte Namen NXDOMAIN; AD-Zone über den DC (SRV)"
	;;
init-fehlt)
	havora status --json | python3 -c '
import json, sys
c = {x["id"]: x for x in json.load(sys.stdin)["checks"]}
x = c["module:pki/PKI Zwischen-CA"]
assert x["state"] in (1, "WARN"), x
print("OK vor init: PKI Zwischen-CA WARN:", x.get("text") or x.get("summary"))'
	;;
init)
	set -e
	# eingerichtet vom ersten havora apply (hooks.apply)
	test -f "$home/root/root_ca_key.enc" && test ! -e "$home/root/root.key"
	grep -q "ENCRYPTED PRIVATE KEY" "$home/root/root_ca_key.enc"
	grep -q "ENCRYPTED PRIVATE KEY" "$home/ca/secrets/intermediate_ca_key"
	[ "$(stat -c '%a %U' "$home/root")" = "700 root" ]
	[ "$(stat -c '%U' "$home/ca/secrets/intermediate_ca_key")" = hv-pki ]
	kid=$(cat "$home/root/recovery-id")
	[ "$kid" = "$(zfs get -H -o value org.havora:key-id rpool/hv)" ] || [ "$(zfs get -H -o value org.havora:key-id rpool/hv)" = - ]
	echo "OK Root-Schlüssel nur verschlüsselt (Wiederherstellungsschlüssel $kid), Zwischen-CA-Schlüssel verschlüsselt"
	! ls /dev/shm/havora-pki.* >/dev/null 2>&1
	echo "OK tmpfs aufgeräumt"
	cmp "$root_pem" /usr/local/share/ca-certificates/havora-pki-root.crt
	grep -q "$(sed -n 2p "$root_pem")" /etc/ssl/certs/ca-certificates.crt
	echo "OK Root im Zertifikatsspeicher des Servers"
	havora-pki init | grep -q "schon eingerichtet"
	echo "OK zweites init ändert nichts"
	;;
step-ca)
	wait_for 120 sh -c "systemctl --user -M hv-pki@ is-active -q havora-pki-step-ca.service"
	[ "$(as_pki podman inspect -f '{{.State.Health.Status}}' havora-pki-step-ca)" = healthy ] || wait_for 90 sh -c "[ \"\$(runuser -u hv-pki -- env XDG_RUNTIME_DIR=/run/user/$(id -u hv-pki) podman inspect -f '{{.State.Health.Status}}' havora-pki-step-ca)\" = healthy ]"
	curl -fsS --cacert "$root_pem" https://127.0.0.1:9000/acme/acme/directory | grep -q newOrder
	ss -Htln | awk '{print $4}' | grep -E ':9000$' | grep -qvx '127.0.0.1:9000' && { echo "9000 nicht nur auf 127.0.0.1"; exit 1; }
	echo "OK step-ca healthy, ACME-Verzeichnis, nur 127.0.0.1:9000"
	;;
zertifikat)
	# Caddy hat für jeden Namen ein Zertifikat der Zwischen-CA (≤ 30 Tage)
	for n in "$2" ${3:-}; do
		wait_for 300 sh -c "openssl s_client -connect 127.0.0.1:443 -servername $n -CAfile $root_pem -verify_return_error </dev/null 2>/dev/null | grep -q 'Verify return code: 0'" || {
			echo "kein gültiges Zertifikat für $n"
			journalctl -q --user-unit havora-proxy-caddy.service -n 0 >/dev/null 2>&1
			journalctl -q CONTAINER_NAME=havora-proxy-caddy --since -10min | grep -iE 'error|obtain' | tail -5
			exit 1
		}
		issuer=$(served "$n" -noout -issuer)
		echo "$issuer" | grep -q "Zwischen-CA" || { echo "$n: $issuer"; exit 1; }
		end=$(served "$n" -noout -enddate | cut -d= -f2)
		days=$(( ($(date -d "$end" +%s) - $(date +%s)) / 86400 ))
		if [ "$days" -gt 30 ] || [ "$days" -lt 28 ]; then echo "$n: Laufzeit $days Tage"; exit 1; fi
		san=$(served "$n" -noout -ext subjectAltName | tail -1 | tr -d ' ')
		[ "$san" = "DNS:$n" ] || { echo "$n: $san"; exit 1; }
		echo "OK $n: $issuer, noch $days Tage, $san"
	done
	;;
extern)
	# Öffentlicher Client (192.0.2.7) mit importierter Root: HTTPS ohne Fehler
	code=$(ip netns exec "$ns" curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$root_pem" \
		--resolve "vault.$domain:443:$host4" "https://vault.$domain/")
	[ "$code" = 200 ] || { echo "vault mit Root: $code"; exit 1; }
	echo "OK vault.$domain von außen mit Root: 200"
	;;
extern-ohne-root)
	# Client ohne die Root: nur eine öffentliche CA, leeres CApath (der
	# Server selbst hat die Root in /etc/ssl/certs, curl nähme sie sonst dort)
	mkdir -p /tmp/e2e-leer
	out=$(ip netns exec "$ns" curl -sS -o /dev/null --max-time 10 --cacert /usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt \
		--capath /tmp/e2e-leer --resolve "vault.$domain:443:$host4" "https://vault.$domain/" 2>&1)
	rc=$?
	[ "$rc" = 60 ] || { echo "erwartet curl-Fehler 60, bekommen $rc: $out"; exit 1; }
	echo "OK ohne Root (nur öffentliche CAs): curl $rc – $out"
	;;
ca-intern)
	curl -fsS --cacert "$root_pem" --resolve "ca.$domain:443:127.0.0.1" "https://ca.$domain/acme/devices/directory" |
		grep -q "https://ca.$domain/acme/devices/new-order"
	echo "OK https://ca.$domain/acme/devices/directory vom Server: Links auf ca.$domain"
	;;
ca-extern)
	code=$(ip netns exec "$ns" curl -sS -o /dev/null -w '%{http_code}' --max-time 10 --cacert "$root_pem" \
		--resolve "ca.$domain:443:$host4" "https://ca.$domain/acme/acme/directory")
	[ "$code" = 403 ] || { echo "ca von außen: $code"; exit 1; }
	echo "OK ca.$domain von außen: 403"
	;;
constraints)
	# Zertifikat direkt mit dem Schlüssel der Zwischen-CA (an step-ca vorbei)
	set -e
	t=$(mktemp -d /dev/shm/e2e.XXXX)
	trap 'rm -rf "$t"' EXIT
	openssl pkey -in "$home/ca/secrets/intermediate_ca_key" -passin "file:$home/ca/secrets/password" -out "$t/int.key"
	sign() {
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$t/l.key" -subj /CN=x \
			-days 1 -CA "$home/ca/certs/intermediate_ca.crt" -CAkey "$t/int.key" -addext "subjectAltName=$1" \
			-out "$t/l.crt" 2>/dev/null
		openssl verify -CAfile "$root_pem" -untrusted "$home/ca/certs/intermediate_ca.crt" "$t/l.crt" 2>&1
	}
	sign "DNS:nas.$domain,IP:192.168.10.5" | grep -q ": OK"
	echo "OK nas.$domain + 192.168.10.5: gültig"
	for bad in DNS:vault.example.com DNS:www.google.com "DNS:x.$domain,IP:8.8.8.8" "DNS:$domain.evil.de"; do
		out=$(sign "$bad" || true)
		echo "$out" | grep -q "permitted subtree violation" || { echo "$bad: $out"; exit 1; }
		echo "OK $bad: abgelehnt (permitted subtree violation)"
	done
	;;
acme-fremd)
	# podman exec in der Sitzung von hv-pki (runuser hat keine eigene cgroup)
	out=$(systemd-run --user -M hv-pki@ --wait --pipe --quiet podman exec -e STEPPATH=/tmp/s havora-pki-step-ca step ca certificate vault.example.com /tmp/x.crt /tmp/x.key \
		--provisioner acme --ca-url https://127.0.0.1:9000 --root /home/step/certs/root_ca.crt \
		--http-listen 127.0.0.1:18089 2>&1)
	echo "$out" | grep -q "will not issue certificates" || { echo "$out"; exit 1; }
	echo "OK ACME-Auftrag für vault.example.com abgelehnt: $(echo "$out" | tail -1)"
	;;
gesund)
	# Alle Container aktiv und healthy (nach dem Neustart starten Samba und
	# Authelia langsam)
	for _ in $(seq 42); do
		havora status --json | python3 -c '
import json, sys
c = [x for x in json.load(sys.stdin)["containers"] if not x["oneshot"]]
bad = [x["component"] for x in c if x["active_state"] != "active" or x["health"] not in ("healthy", None, "")]
sys.exit(1 if bad else 0)' && { echo "OK alle Container healthy"; exit 0; }
		sleep 10
	done
	havora status --json | python3 -c 'import json,sys; [print(x["component"], x["active_state"], x["health"]) for x in json.load(sys.stdin)["containers"]]'
	exit 1
	;;
root-nc)
	nc=$(openssl x509 -noout -ext nameConstraints -in "$root_pem")
	if ! echo "$nc" | grep -q critical || ! echo "$nc" | grep -q "DNS:$domain"; then echo "$nc"; exit 1; fi
	echo "OK Root mit Name Constraints: $(echo "$nc" | grep -c 'DNS:\|IP:') Einträge, kritisch"
	;;
ldaps)
	# LDAPS des DC mit dem Zertifikat der eigenen CA (havora-identity certsync)
	systemctl start havora-identity-certsync.service
	tls=/srv/hv/identity/lib/private/tls
	wait_for 300 sh -c "systemctl start havora-identity-certsync.service; openssl x509 -noout -issuer -in $tls/cert.pem | grep -q Zwischen-CA"
	cmp "$tls/ca.pem" "$root_pem"
	[ "$(stat -c %a "$tls/key.pem")" = 600 ]
	# Der DC veröffentlicht 636 nur auf der internen Adresse (facts.service_ip),
	# nicht auf 127.0.0.1: über den Namen wie ein Client
	dc=$(dig +short @127.0.0.1 "dc.ad.$domain" A | head -1)
	[ -n "$dc" ] || { echo "dc.ad.$domain löst nicht auf"; exit 1; }
	out=$(wait_for 60 sh -c "openssl s_client -connect $dc:636 -servername dc.ad.$domain -CAfile $root_pem -verify_return_error -verify_hostname dc.ad.$domain </dev/null 2>/dev/null | grep -q 'Verify return code: 0'" && echo ok)
	[ "$out" = ok ] || { openssl s_client -connect "$dc:636" -CAfile "$root_pem" </dev/null 2>&1 | grep -E 'issuer|Verify' | head -5; exit 1; }
	issuer=$(openssl s_client -connect "$dc:636" </dev/null 2>/dev/null | openssl x509 -noout -issuer)
	echo "OK LDAPS $dc:636: dc.ad.$domain, $issuer, gegen die Root geprüft"
	test -f "$tls/samba-selbstsigniert/cert.pem" && echo "OK selbst signiertes Original gesichert"
	;;
fingerabdruck)
	# pki.root_fingerprint: richtig → PKI Root OK; falsch → validate FEHLER, status CRIT
	set -e
	fp=$(openssl x509 -noout -fingerprint -sha256 -in "$root_pem" | cut -d= -f2)
	cp /var/lib/havora/havora.yaml /root/havora.yaml.vorher
	setfp() { python3 - "$1" <<'PY'
import sys, yaml
p = "/var/lib/havora/havora.yaml"
d = yaml.safe_load(open(p))
d.setdefault("pki", {})["root_fingerprint"] = sys.argv[1]
open(p, "w").write(yaml.safe_dump(d, allow_unicode=True, sort_keys=False))
PY
	}
	/usr/lib/check_mk_agent/local/havora | grep -q '^1 "Havora PKI Root" .*pki.root_fingerprint' || { echo "ohne Eintrag kein WARN"; exit 1; }
	echo "OK ohne Eintrag: PKI Root WARN mit Fingerabdruck zum Eintragen"
	setfp "$fp"
	havora apply >/dev/null
	/usr/lib/check_mk_agent/local/havora | grep -q '^0 "Havora PKI Root" ' || exit 1
	echo "OK pki.root_fingerprint eingetragen: PKI Root OK"
	setfp "$(printf 'ab%.0s' $(seq 32))"
	if havora validate >/tmp/v.txt 2>&1; then echo "validate nahm abweichende Root an"; exit 1; fi
	grep -q "FEHLER pki/root_fingerprint: Root-CA auf dem Server" /tmp/v.txt || { cat /tmp/v.txt; exit 1; }
	if havora apply >/tmp/a.txt 2>&1; then echo "apply lief trotz abweichender Root"; exit 1; fi
	echo "OK abweichende Root: validate und apply FEHLER ($(grep -m1 'pki/root_fingerprint' /tmp/v.txt | cut -c1-90)…)"
	havora apply -n >/dev/null 2>&1 || true
	sed -i "s/^ROOT_FINGERPRINT=.*/ROOT_FINGERPRINT=$(printf 'ab%.0s' $(seq 32))/" "$home/status.env"
	/usr/lib/check_mk_agent/local/havora | grep -q '^2 "Havora PKI Root" ' || exit 1
	echo "OK status: PKI Root CRIT bei Abweichung"
	setfp "$fp"
	havora apply >/dev/null
	/usr/lib/check_mk_agent/local/havora | grep -q '^0 "Havora PKI Root" '
	echo "OK wieder richtig eingetragen: apply, PKI Root OK"
	;;
status)
	out=$(/usr/lib/check_mk_agent/local/havora)
	echo "$out" | grep -E '"Havora PKI' || true
	echo "$out" | grep -qE '^0 "Havora PKI Zwischen-CA" days=' || exit 1
	echo "$out" | grep -qE '^0 "Havora PKI ACME" ' || exit 1
	echo "$out" | grep -qE '^0 "Havora PKI Root-Schlüssel" ' || exit 1
	echo "$out" | grep -qE '^0 "Havora PKI Root" ' || exit 1
	echo "OK Status: PKI Root, Zwischen-CA, ACME, Root-Schlüssel grün"
	;;
ablauf)
	# Zwischen-CA-Ablauf im Status: Uhr vorgestellt (HAVORA_PKI_NOW)
	in4y=$(date -d '+5 years -80 days' +%F)
	in5y=$(date -d '+5 years -20 days' +%F)
	w=$(HAVORA_HOME=$home HAVORA_PKI_NOW=$in4y /usr/share/havora/modules/pki/bin/status | grep 'PKI Zwischen-CA')
	c=$(HAVORA_HOME=$home HAVORA_PKI_NOW=$in5y /usr/share/havora/modules/pki/bin/status | grep 'PKI Zwischen-CA')
	if ! echo "$w" | grep -q '^1 ' || ! echo "$c" | grep -q '^2 .*renew-intermediate'; then echo "$w / $c"; exit 1; fi
	echo "OK am $in4y: $w"
	echo "OK am $in5y: $c"
	;;
export)
	set -e
	t=$(mktemp -d)
	for f in pem der mobileconfig gpo; do havora-pki export --format "$f" -o "$t/root.$f" 2>/dev/null; done
	openssl x509 -inform DER -in "$t/root.der" -noout -subject | grep -q "Root-CA"
	python3 -c "import plistlib,sys; p=plistlib.load(open(sys.argv[1],'rb')); assert p['PayloadContent'][0]['PayloadType']=='com.apple.security.root'" "$t/root.mobileconfig"
	python3 -c "import json,sys; d=json.load(open(sys.argv[1])); assert d[0]['type']=='REG_BINARY'" "$t/root.gpo"
	echo "OK export pem, der, mobileconfig, gpo"
	cp "$t/root.gpo" /root/havora-root-gpo.json
	;;
gpo)
	# Verwaltete GPO „Havora Root-CA“ (havora-identity >= 0.28.0): trust
	# schreibt gpo.d/pki-root.json, havora-identity legt die GPO an, verknüpft
	# sie und ersetzt den Inhalt bei neuer Root. Hier: Abgleich anstoßen und
	# im AD prüfen (Kennzeichnung, Inhalt mit dem Fingerabdruck, Link)
	set -e
	def=/etc/havora/gpo.d/pki-root.json
	[ -s "$def" ] || { echo "$def fehlt"; exit 1; }
	thumb=$(openssl x509 -in /etc/havora/pki/root.pem -outform DER | sha1sum | cut -d' ' -f1 | tr a-f A-F)
	grep -q "$thumb" "$def" || { echo "Fingerabdruck $thumb nicht in $def"; exit 1; }
	systemctl start havora-identity-gpo.service
	dn=$(echo "$domain" | sed 's/^/DC=ad,DC=/; s/\./,DC=/g')
	guid=$(ldbsearch -H /var/lib/samba/private/sam.ldb -b "CN=Policies,CN=System,$dn" -s one \
		"(adminDescription=havora:gpo=pki-root)" cn </dev/null | sed -n 's/^cn: //p')
	[ -n "$guid" ] || { echo "keine GPO mit Kennzeichnung havora:gpo=pki-root"; exit 1; }
	ldbsearch -H /var/lib/samba/private/sam.ldb -b "$dn" -s base gPLink </dev/null | tr -d '\n ' | grep -qi "$guid" ||
		{ echo "GPO $guid nicht mit $dn verknüpft"; exit 1; }
	pw=$(cat /var/lib/havora/secrets/samba_admin)
	samba-tool gpo show "$guid" -U Administrator --password="$pw" </dev/null 2>/dev/null | grep -q "Certificates\\\\\\\\$thumb" ||
		{ echo "Root $thumb nicht in der GPO $guid"; exit 1; }
	pol=$(find /srv/hv/identity/lib/sysvol -ipath "*$guid*/Machine/Registry.pol" | head -1)
	[ -s "$pol" ] || { echo "Registry.pol fehlt"; exit 1; }
	/usr/share/havora/modules/identity/scripts/gpo status | grep -q '^0 ' ||
		{ /usr/share/havora/modules/identity/scripts/gpo status; exit 1; }
	echo "OK GPO Havora Root-CA $guid (havora:gpo=pki-root) mit Root $thumb, verknüpft mit $dn, Registry.pol $(stat -c %s "$pol") Byte"
	# Idempotenz: zweiter Abgleich ändert nichts
	out=$(/usr/share/havora/modules/identity/scripts/gpo sync)
	if echo "$out" | grep -q 'angelegt\|ersetzt\|verknüpft'; then echo "$out"; exit 1; fi
	echo "OK zweiter Abgleich ohne Änderung"
	;;
rotate)
	# Schlüsselwechsel: Hook verschlüsselt den Root-Schlüssel neu
	set -e
	old=$(cat "$home/root/recovery-id")
	havora recovery rotate-key -o /dev/shm/neu.pdf 2>/tmp/rotate.txt || { cat /tmp/rotate.txt; exit 1; }
	rm -f /dev/shm/neu.pdf
	grep "Hook pki" /tmp/rotate.txt
	new=$(cat "$home/root/recovery-id")
	[ "$old" != "$new" ] && [ "$new" = "$(zfs get -H -o value org.havora:key-id rpool/hv)" ]
	echo "OK Root-Schlüssel jetzt mit $new verschlüsselt (vorher $old)"
	clevis decrypt </etc/havora/key.jwe | havora recovery verify --code-file - >/dev/null 2>&1 || true
	;;
renew)
	# Neue Zwischen-CA mit dem Wiederherstellungsschlüssel (hier über Clevis statt vom Ausdruck)
	set -e
	before=$(openssl x509 -noout -serial -in "$home/ca/certs/intermediate_ca.crt")
	clevis decrypt </etc/havora/key.jwe | havora-pki renew-intermediate --code-file -
	after=$(openssl x509 -noout -serial -in "$home/ca/certs/intermediate_ca.crt")
	[ "$before" != "$after" ]
	echo "OK neue Zwischen-CA ($after), Root unverändert"
	# Falscher bzw. anderer Schlüssel: abgelehnt, Zwischen-CA unverändert
	for wrong in falsch-falsch "$(openssl rand -hex 32)"; do
		if out=$(echo "$wrong" | havora-pki renew-intermediate --code-file - 2>&1); then
			echo "falscher Schlüssel angenommen: $out"; exit 1
		fi
		echo "OK falscher Schlüssel abgelehnt: $(echo "$out" | tail -1)"
	done
	[ "$after" = "$(openssl x509 -noout -serial -in "$home/ca/certs/intermediate_ca.crt")" ]
	;;
*)
	echo "unbekannt: $1" >&2
	exit 2
	;;
esac
