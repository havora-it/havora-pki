#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-jinja2 python3-jsonschema \
	python3-yaml debhelper devscripts lintian fakeroot systemd openssl ca-certificates >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
# havora.safefs aus havora-core (>= 0.79.0) für die Tests: Klon von
# freehold-core (HAVORA_CORE_SRC; der Workflow klont main, lokal
# tests/run-in-container.sh mit HAVORA_CORE_SRC)
PYTHONPATH="${HAVORA_CORE_SRC:?HAVORA_CORE_SRC fehlt: Klon von freehold-core (havora.safefs)}" HAVORA_CORE_LIB="$HAVORA_CORE_SRC" \
	python3 -m pytest -q -p no:cacheprovider tests
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-pki_*.deb
# havora-core echt aus freehold-core (HAVORA_CORE_SRC, der Workflow klont
# main): Paket bauen und installieren, damit der Installationstest gegen den
# Modulvertrag des Kerns läuft und havora module lint (ab 0.39.0) prüfen
# kann. Ohne HAVORA_CORE_SRC (lokal ohne Klon) ein Platzhalter.
# Platzhalter bleiben für havora-host, havora-proxy (eigene Repos bzw. viele
# Abhängigkeiten) und podman (der Installationstest startet keinen Container).
placeholders="havora-host havora-proxy podman"
if [ -n "${HAVORA_CORE_SRC:-}" ]; then
	DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends dh-python python3-all >/dev/null
	rm -rf /tmp/core-build && mkdir /tmp/core-build && cp -a "$HAVORA_CORE_SRC" /tmp/core-build/src
	(cd /tmp/core-build/src && DEB_BUILD_OPTIONS=nocheck dpkg-buildpackage -us -uc -b >/dev/null)
	core_deb=$(ls /tmp/core-build/havora-core_*.deb)
	echo "havora-core aus freehold-core: $core_deb"
else
	echo "WARNUNG: HAVORA_CORE_SRC fehlt, havora-core nur als Platzhalter (kein havora module lint)"
	placeholders="havora-core $placeholders"
	core_deb=/tmp/havora-core.deb
fi
for p in $placeholders; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p "/tmp/$p/DEBIAN"
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" "$p" "${v:-0.0.0}" > "/tmp/$p/DEBIAN/control"
	dpkg-deb -b "/tmp/$p" "/tmp/$p.deb" >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y "$core_deb" /tmp/havora-host.deb /tmp/havora-proxy.deb /tmp/podman.deb >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-pki_*.deb >/dev/null
for f in module.yaml schema.json quadlet/havora-pki-step-ca.container templates/ca.json.j2 \
	templates/pki.json.j2 templates/password.j2 templates/status.env.j2 templates/proxy.caddy.j2; do
	test -f "/usr/share/havora/modules/pki/$f"
done
test -x /usr/share/havora/modules/pki/bin/status
test -x /usr/share/havora/modules/pki/bin/init
test -x /usr/lib/havora/recovery-rotate.d/pki
test -d /etc/havora/pki
test -f /usr/lib/systemd/system/havora-pki-trust.service
systemd-analyze verify /usr/lib/systemd/system/havora-pki-trust.service
test ! -e /etc/systemd/system/multi-user.target.wants/havora-pki-trust.service
test -f /usr/lib/systemd/system/havora-pki-seal-ca.service
test -f /usr/lib/systemd/system/havora-pki-seal-ca.timer
systemd-analyze verify /usr/lib/systemd/system/havora-pki-seal-ca.timer
test ! -e /etc/systemd/system/timers.target.wants/havora-pki-seal-ca.timer
test -x /usr/sbin/havora-pki
test -f /usr/share/man/man8/havora-pki.8.gz
havora-pki --help | grep -q renew-intermediate
havora-pki --help | grep -q issue-seal
havora-pki --help | grep -q renew-seal-ca
# Ohne Einrichtung: trust tut nichts, Status meldet WARN
HAVORA_PKI_HOME=/tmp/leer havora-pki trust | grep -q "noch nicht eingerichtet"
HAVORA_HOME=/tmp/leer /usr/share/havora/modules/pki/bin/status | grep -q '^1 "PKI Zwischen-CA" - eigene CA noch nicht eingerichtet'
if [ -n "${HAVORA_CORE_SRC:-}" ]; then
	# Modulvertrag des Kerns (Quelle und installiertes Modul)
	havora module lint module/module.yaml
	havora module lint /usr/share/havora/modules/pki
fi
echo "Installationstest OK"
