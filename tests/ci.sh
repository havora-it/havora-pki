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
python3 -m pytest -q -p no:cacheprovider tests
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-pki_*.deb
# Platzhalter für havora-core, havora-host, havora-proxy (eigene Repos) und
# podman (der Installationstest startet keinen Container)
for p in havora-core havora-host havora-proxy podman; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.0.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-host.deb /tmp/havora-proxy.deb /tmp/podman.deb >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-pki_*.deb >/dev/null
for f in module.yaml schema.json quadlet/havora-pki-step-ca.container templates/ca.json.j2 \
	templates/pki.json.j2 templates/password.j2 templates/status.env.j2 templates/proxy.caddy.j2; do
	test -f "/usr/share/havora/modules/pki/$f"
done
test -x /usr/share/havora/modules/pki/bin/status
test -x /usr/lib/havora/recovery-rotate.d/pki
test -d /etc/havora/pki
test -f /usr/lib/systemd/system/havora-pki-trust.service
systemd-analyze verify /usr/lib/systemd/system/havora-pki-trust.service
test ! -e /etc/systemd/system/multi-user.target.wants/havora-pki-trust.service
test -x /usr/sbin/havora-pki
test -f /usr/share/man/man8/havora-pki.8.gz
havora-pki --help | grep -q renew-intermediate
# Ohne Einrichtung: trust tut nichts, Status meldet WARN
HAVORA_PKI_HOME=/tmp/leer havora-pki trust | grep -q "noch nicht eingerichtet"
HAVORA_HOME=/tmp/leer /usr/share/havora/modules/pki/bin/status | grep -q '^1 "PKI Zwischen-CA" - eigene CA noch nicht eingerichtet'
echo "Installationstest OK"
