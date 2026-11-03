# havora-pki

Eigene Zertifizierungsstelle für Havora Workspace (ADR 0027 in freehold-docs) auf Basis von [step-ca](https://github.com/smallstep/certificates) (Apache-2.0): ACME-Server für havora-proxy und für Geräte im internen Netz. **Basismodul** (`tier: base`, Entscheidung 2026-11-02): immer installiert; das erste `havora apply` richtet die CA ein (`hooks.apply` ruft `havora-pki init`, havora-core ab 0.44.0, Entscheidung 2026-11-03). `ca.<domain>` ist eine interne Adresse (`internal_hostnames`): kein öffentlicher DNS-Record, intern löst unbound sie auf. **Pflicht bei lokaler Domain** (`domain.mode: local`, z. B. `firma.internal`), bei öffentlicher Domain Alternative zu Let's Encrypt (`certificates: pki`) bzw. Aussteller der Stufe 3 der Rückfallkette.

## Was das Modul einrichtet

| | |
|---|---|
| Dienstnutzer | `hv-pki`, Dataset `<pool>/hv/pki` (`/srv/hv/pki`) |
| Container | `havora-pki-step-ca` (Image `havora-pki/step-ca:0.30`), `Network=host`, nur `127.0.0.1:9000`, read-only, nur `NET_BIND_SERVICE` (Datei-Capability von step-ca) |
| ACME | Provisioner `acme` (Server, 30 Tage) und `devices` (Geräte, 365 Tage), nur HTTP-01 |
| Adresse | `ca.<domain>` über havora-proxy, **nur intern** (WireGuard, `access.internal_networks`), sonst 403 |
| Status | `PKI Root` (CRIT bei Abweichung von `pki.root_fingerprint`, WARN ohne Eintrag), `PKI Zwischen-CA` (WARN 90, CRIT 30 Tage vor Ablauf), `PKI ACME`, `PKI Root-Schlüssel` |

## Schlüssel und Laufzeiten

| | Laufzeit | Schlüssel |
|---|---|---|
| Root-CA | 15 Jahre | `/srv/hv/pki/root/root_ca_key.enc`, PKCS#8 verschlüsselt mit dem **Wiederherstellungsschlüssel** (ADR 0025); im Alltag nicht nutzbar |
| Zwischen-CA | 5 Jahre, `pathlen:0`, Name Constraints (Domains des Kunden, Loopback, RFC 1918, ULA; dieselben auch in der Root) | `/srv/hv/pki/ca/secrets/intermediate_ca_key`, verschlüsselt mit dem Secret `pki_password` |
| Server | 30 Tage (`pki.server_lifetime`, höchstens 397d) | beim ACME-Client |
| Geräte | 365 Tage (`pki.device_lifetime`, höchstens 825d wegen Apple) | beim Gerät |

Erzeugt wird im tmpfs; weder der Wiederherstellungsschlüssel noch das Passwort erscheinen in einer Befehlszeile.

## Antwortdatei

```yaml
domain:
  primary: firma.internal
  mode: local                     # havora-core >= 0.20.0; erzwingt certificates: pki
  # internal_address: lan         # wireguard (Standard) | lan | feste interne IPv4 (havora-core >= 0.42.0)
certificates: pki                 # gemeinsamer Schalter (havora-core >= 0.42.0), bei local Standard
  # internal_address: 192.168.10.5   # Standard: WireGuard-Adresse
pki:
  # organization: Muster GmbH     # Standard: customer.legal.company
  # domains: [intern.firma.de]    # weitere Domains für die Name Constraints
  # server_lifetime: 30d
  # device_lifetime: 365d
  # root_fingerprint: 3fa9…       # nach init eintragen: abweichende Root → validate/apply FEHLER, status CRIT
```

## Befehle

```sh
havora apply                      # Dienstnutzer, Secret, ca.json; beim ersten Mal auch havora-pki init (Hook)
havora-pki init                   # von Hand: Root + Zwischen-CA, Root in den Speicher des Servers, step-ca starten
havora-pki init --key-file -      # Installer: Wiederherstellungsschlüssel auf stdin statt über Clevis
havora-pki export --format gpo -o root.json    # pem | der | mobileconfig | gpo
havora-pki info
havora-pki renew-intermediate     # fragt den Wiederherstellungsschlüssel ab (Ausdruck)
havora-pki rewrap                 # nach rotate-key ohne Hook: alten Ausdruck eingeben
```

`init` ist nicht interaktiv und ändert nichts, wenn die CA schon steht. `havora apply` ruft es über `hooks.apply` (`module/bin/init`), solange die Zwischen-CA fehlt; scheitert es (z. B. Tang nicht erreichbar), bricht `apply` am Ende ab und versucht es beim nächsten Mal erneut. Steht `pki.root_fingerprint` in der Antwortdatei, legt `init` keine neue Root an (Backup zurückspielen) und weist eine abweichende ab. Nach `havora recovery rotate-key` verschlüsselt der Hook `/usr/lib/havora/recovery-rotate.d/pki` den Root-Schlüssel neu.

**Root in eine GPO (Windows im AD):**

```sh
havora-pki export --format gpo -o /root/havora-root.json
samba-tool gpo create "Havora Root-CA" -U Administrator
samba-tool gpo load <GPO-GUID> -U Administrator </root/havora-root.json   # samba-tool läuft im Container: Inhalt über stdin
samba-tool gpo setlink <Domänen-DN> <GPO-GUID> -U Administrator
```

## Bauen und testen

```sh
sh tests/run-in-container.sh      # Lint, pytest, Paketbau, lintian, Installationstest (debian:trixie)
```

E2E auf pvebuild: `tests/vm/run-e2e.sh` (lokale Domain `firma.internal`, Minimalausstattung plus vault).
