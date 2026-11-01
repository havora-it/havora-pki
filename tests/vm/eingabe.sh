#!/bin/sh
# Eingabe für tests/vm/run-e2e.sh zusammenstellen (lokal, mit podman):
# havora-core/-host, havora-proxy und havora-pki aus den Arbeitsständen
# bauen (debian:trixie); alle anderen Pakete kommen auf dem Testserver aus
# havora-testing. Testdateien dazulegen.
#
# Aufruf: eingabe.sh <arbeitsbereich> <ziel>
#   <arbeitsbereich>: Verzeichnis mit freehold-core, freehold-proxy,
#     freehold-crowdsec, freehold-identity, freehold-vault, freehold-vm
#     (Git-Repos); gebaut wird je REF_<REPO> (Standard origin/main), dieses
#     Repo im aktuellen Stand
#   CORE_SRC, PROXY_SRC: Verzeichnisse statt Git-Stand (z. B. Worktrees)
#   IDENTITY_SRC: havora-identity zusätzlich lokal bauen (sonst aus havora-testing)
set -eu
ws=$(cd "$1" && pwd)
out=$2
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() {
	name=$1
	src=$2
	mkdir -p "$work/$name"
	podman run --rm -v "$src:/src:ro,Z" -v "$work/$name:/out:Z" docker.io/library/debian:trixie sh -c '
		set -e
		apt-get update -qq >/dev/null
		DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends build-essential debhelper fakeroot dh-python python3 python3-yaml python3-jsonschema python3-jinja2 >/dev/null
		cp -a /src /b && cd /b && dpkg-buildpackage -us -uc -b >/tmp/bau.log 2>&1 || { tail -20 /tmp/bau.log; exit 1; }; cp ../*.deb /out/'
	cp "$work/$name"/*.deb "$out/"
}

export_ref() {
	dir=$1
	ref=$2
	mkdir -p "$work/src-$(basename "$dir")"
	git -C "$dir" archive "$ref" | tar -x -C "$work/src-$(basename "$dir")"
	echo "$work/src-$(basename "$dir")"
}

rm -f "$out"/*.deb
build core "${CORE_SRC:-$(export_ref "$ws/freehold-core" "${REF_CORE:-origin/main}")}"
build proxy "${PROXY_SRC:-$(export_ref "$ws/freehold-proxy" "${REF_PROXY:-origin/main}")}"
build pki "$repo"
[ -z "${IDENTITY_SRC:-}" ] || build identity "$IDENTITY_SRC"
vm=$(export_ref "$ws/freehold-vm" "${REF_VM:-origin/main}")
cp "$vm/proxmox/sut-prepare.sh" "$vm/proxmox/bashclub-os-sut.sh" "$out/"
cs=$(export_ref "$ws/freehold-crowdsec" "${REF_CROWDSEC:-origin/main}")
cp "$cs/upstream/apt-source.sh" "$out/crowdsec-apt-source.sh"
cp "$cs/share/keyrings/havora-thirdparty.asc" "$out/"
identity=$(export_ref "$ws/freehold-identity" "${REF_IDENTITY:-origin/main}")
cp "$identity/tests/vm/identity-e2e.py" "$identity/tests/vm/smtp-sink.py" "$out/"
vault=$(export_ref "$ws/freehold-vault" "${REF_VAULT:-origin/main}")
cp "$vault/tests/vm/vault-e2e.py" "$out/"
# Schlüssel der Paketquelle havora-testing (bashclub-Schlüssel, vorerst)
curl -fsSL -o "$out/bashclub.asc" https://apt.bashclub.org/gpg/bashclub.asc
cp "$here/havora.yaml" "$here/pki-checks.sh" "$out/"
ls "$out"
