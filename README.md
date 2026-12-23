# havora-pki

Eigene Zertifizierungsstelle für Havora Workspace (ADR 0027 in freehold-docs) auf Basis von [step-ca](https://github.com/smallstep/certificates) (Apache-2.0): ACME-Server für havora-proxy und für Geräte im internen Netz. **Basismodul** (`tier: base`, Entscheidung 2026-11-02): immer installiert; das erste `havora apply` richtet die CA ein (`hooks.apply` ruft `havora-pki init`, havora-core ab 0.44.0, Entscheidung 2026-11-03). `ca.<domain>` ist eine interne Adresse (ab 0.8.0 als Dienst `pki.ca` der Klasse `internal` unter `exposure`, ADR 0042, havora-core ≥ 0.120.0; vorher `internal_hostnames`): kein öffentlicher DNS-Record, intern löst unbound sie auf, `havora exposure list` zeigt sie mit Begründung. **Pflicht bei lokaler Domain** (`domain.mode: local`, z. B. `firma.internal`), bei öffentlicher Domain Alternative zu Let's Encrypt (`certificates: pki`). Mit `certificates: letsencrypt` stellt havora-pki für havora-proxy nichts aus: alle Namen, auch interne, kommen von Let's Encrypt; die frühere Stufe 3 der Rückfallkette (vorläufig havora-pki) und havora-pki für interne Namen auf Stufe 2 gibt es ab havora-core 0.130.0 bzw. havora-proxy 0.25.0 nicht mehr (ADR 0018, Variante b).

## Was das Modul einrichtet

| | |
|---|---|
| Dienstnutzer | `hv-pki`, Dataset `<pool>/hv/pki` (`/srv/hv/pki`) |
| Container | `havora-pki-step-ca` (Image `havora-pki/step-ca:0.31`), `Network=host`, nur `127.0.0.1:9000`, read-only, nur `NET_BIND_SERVICE` (Datei-Capability von step-ca) |
| ACME | Provisioner `acme` (Server, 30 Tage; TLS-ALPN-01 über 443 ab 0.7.0, damit Port 80 zu bleiben kann, ADR 0042; HTTP-01 für havora-proxy vor 0.23.0) und `devices` (Geräte, 365 Tage, nur HTTP-01) |
| Adresse | `ca.<domain>` über havora-proxy, **nur intern** (WireGuard, `access.internal_networks`, Netze von `access.internal_interfaces`, der Server selbst; Baustein `havora-internal` von havora-proxy ≥ 0.24.0), sonst 403 |
| Seite „Zertifikat einrichten“ | öffentlich als Abschnitt der Startseite `start.<domain>/#zertifikat` (ab 0.5.0, havora-proxy ≥ 0.17.0; `pki.download: public`; `/zertifikat/` leitet dorthin) und `ca.<domain>/zertifikat/` intern; Standard ab 0.9.0: `off` bei Let's Encrypt, `internal` bei `certificates: pki` bzw. lokaler Domain; Abschnitt unten |
| Siegel | `havora-pki issue-seal`: Zertifikate für Dokumentsignaturen (EKU Document Signing) für Module wie havora-sign, ausgestellt von der Siegel-Zwischen-CA, ab 0.10.0; Abschnitt unten |
| Status | `PKI Root` (CRIT bei Abweichung von `pki.root_fingerprint`, WARN ohne Eintrag: `havora-pki pin`), `PKI Zwischen-CA` (WARN 90, CRIT 30 Tage vor Ablauf), `PKI Siegel-CA` (WARN, solange sie fehlt bzw. die automatische Erneuerung eine Woche lang scheitert oder die Organisation nicht passt; CRIT mit falscher EKU und 30 Tage vor Ablauf), `PKI ACME`, `PKI Root-Schlüssel` |

## Schlüssel und Laufzeiten

| | Laufzeit | Schlüssel |
|---|---|---|
| Root-CA | 15 Jahre | `/srv/hv/pki/root/root_ca_key.enc`, PKCS#8 verschlüsselt mit dem **Wiederherstellungsschlüssel** (ADR 0025); im Alltag nicht nutzbar. Im Modus hypervisor (ADR 0043, kein ZFS): `/srv/hv/pki/root/root_ca_key` ohne eigene Verschlüsselung (root, 0600), geschützt durch die Verschlüsselung der Datenplatte (Host bzw. LUKS, ADR 0005 Nachtrag 2026-11-25) |
| Zwischen-CA | 5 Jahre, `pathlen:0`, Name Constraints (Domains des Kunden, Loopback, RFC 1918, ULA; dieselben auch in der Root) | `/srv/hv/pki/ca/secrets/intermediate_ca_key`, verschlüsselt mit dem Secret `pki_password` |
| Siegel-Zwischen-CA | 5 Jahre, `pathlen:0`, nur EKU Document Signing, Name Constraint `dirName O=<Organisation>`; automatisch erneuert ab 825 Tagen Restlaufzeit | `/srv/hv/pki/seal/seal_ca_key` (root), verschlüsselt mit dem Secret `pki_password` |
| Siegel | 825 Tage (`issue-seal`) | im Ausgabeverzeichnis des Moduls |
| Server | 30 Tage (`pki.server_lifetime`, höchstens 397d) | beim ACME-Client |
| Geräte | 365 Tage (`pki.device_lifetime`, höchstens 825d wegen Apple) | beim Gerät |

Erzeugt wird im tmpfs; weder der Wiederherstellungsschlüssel noch das Passwort erscheinen in einer Befehlszeile.

## Siegel für Dokumentsignaturen (ab 0.10.0)

Entscheidung Thorsten 2026-11-11: Die CA des Servers stellt auch Siegel-Zertifikate für Dokumentsignaturen aus (PAdES-Siegel von havora-sign/Documenso). Module erzeugen keine eigene CA mehr. Entscheidung Thorsten 2026-11-16 (ADR 0027, Abschnitt 10): ausgestellt von einer eigenen **Siegel-Zwischen-CA**, nicht von der Zwischen-CA für TLS.

```
Root-CA (P-256, 15 Jahre, Name Constraints DNS/IP)
├── Zwischen-CA (step-ca, EKU serverAuth/clientAuth) → Server- und Gerätezertifikate
└── Siegel-Zwischen-CA (P-256, 5 Jahre, pathlen 0, nur EKU Document Signing,
    Name Constraint dirName O=<Organisation>) → Siegel (issue-seal)
```

| Siegel-Zwischen-CA | |
|---|---|
| Anlage | `havora-pki init` (Wiederherstellungsschlüssel über Clevis wie für die Root). Bestehende Server: `havora apply` ruft `init` über den Hook auf, solange `/srv/hv/pki/seal/seal_ca.crt` fehlt, also einmal nach dem Upgrade auf 0.10.0 |
| Ablage | `/srv/hv/pki/seal/` (root, 0755): `seal_ca.crt` (0644), `seal_ca_key` (PKCS#8, verschlüsselt mit `pki_password`, 0600); frühere Zertifikate als `seal_ca.crt.<Zeitstempel>` |
| Zertifikat | Subject `O=<Organisation>, CN=<Organisation> Siegel-CA`, `CA:TRUE, pathlen:0`, keyUsage `keyCertSign, cRLSign`, EKU nur `1.3.6.1.5.5.7.3.36`, Name Constraints (kritisch) nur `dirName: O=<Organisation>`; Laufzeit wie die Zwischen-CA (5 Jahre) |
| Erneuerung | automatisch, `havora-pki-seal-ca.timer` (täglich, von `havora apply` aktiviert) ruft `havora-pki renew-seal-ca`: neu, sobald sie höchstens 825 Tage gilt (so bekommt jedes Siegel die volle Laufzeit), die Organisation sich ändert oder Kette, EKU bzw. Schlüssel nicht passen. Der Wiederherstellungsschlüssel kommt nur dann über Clevis; Siegel stellt `issue-seal` danach beim nächsten Aufruf neu aus |
| Wirkung | Ein mit ihrem Schlüssel ausgestelltes TLS-Zertifikat weisen Prüfprogramme ab, die die EKU über die Kette verfolgen (OpenSSL: „unsuitable certificate purpose“ an Tiefe 1, im Test belegt); Siegel fremder Organisationen scheitern am Name Constraint. Die Name Constraints der Root (DNS/IP) gelten weiter |

```sh
havora-pki issue-seal --cn "Muster GmbH Siegel" --out /srv/hv/sign/seal/pki --owner hv-sign
```

| | |
|---|---|
| Aufruf | als root (z. B. aus dem `bin/setup` eines Moduls), beliebig oft; Optionen `--days N` (Standard und höchstens 825), `--renew-days N` (Standard 60), `--key-type rsa3072\|rsa4096\|p256` (Standard `rsa3072`), `--owner NUTZER[:GRUPPE]` (Standard root), `--force` |
| Zertifikat | Subject `O=<Organisation der Siegel-Zwischen-CA>, CN=<--cn>` (1–64 Zeichen), **kein SAN**, EKU **Document Signing** (`1.3.6.1.5.5.7.3.36`, RFC 9336), keyUsage `digitalSignature, nonRepudiation` (kritisch), `CA:FALSE`, 825 Tage, nie über den Ablauf der Siegel-Zwischen-CA hinaus (dann gekürzt mit WARNUNG) |
| Ausgabe in `--out` | Verzeichnis 0700; `seal.key` (PEM PKCS#8, unverschlüsselt, 0600), `seal.crt` (0644), `chain.pem` (Siegel-Zwischen-CA, dann Root; 0644); Eigentümer `--owner`. Dateien atomar ersetzt, Symlinks nicht verfolgt (havora.safefs) |
| Idempotenz | Nichts geändert, solange `seal.crt` denselben CN hat, zum Schlüssel passt, EKU Document Signing trägt, gegen die heutige Siegel-Zwischen-CA und Root prüft und mehr als `--renew-days` Tage gilt. Sonst neu, immer mit neuem Schlüssel (auch nach `renew-seal-ca`; `renew-intermediate` berührt Siegel nicht) |
| stdout | eine JSON-Zeile: `{"changed": true\|false, "cn", "not_after", "sha256", "files": {"key", "cert", "chain"}, "reason"}` (`reason` nur bei Neuausstellung) |
| Exit | `0` gültig bzw. neu ausgestellt, `1` Fehler (Meldung auf stderr), `2` Aufruf falsch, `3` CA bzw. Siegel-Zwischen-CA noch nicht eingerichtet (später erneut, z. B. beim nächsten Timer-Lauf) |
| Nachweis | `/var/lib/havora-pki/seals.json` (je Ausgabeverzeichnis CN, Seriennummer, SHA-256, Ablauf), Syslog `havora-pki`, `havora-pki info` |

Das Modul baut daraus selbst sein Format, z. B. PKCS#12 für Documenso: `openssl pkcs12 -export -inkey seal.key -in seal.crt -certfile chain.pem`. Wurde neu ausgestellt (`"changed": true`), muss es das PKCS#12 neu bauen und den Dienst neu starten.

**Wie ausgestellt wird:** `havora-pki` signiert lokal mit dem Schlüssel der Siegel-Zwischen-CA (Passwort `pki_password` per Pipe, Schlüssel nur im tmpfs) und prüft vorher Kette und EKU der Siegel-Zwischen-CA und vor dem Schreiben das Siegel mit `openssl verify -x509_strict` (Name Constraints). step-ca ist nicht beteiligt: kein Provisioner, nichts über ACME oder `/1.0/sign` anforderbar, die Richtlinie bleibt `allow: {dns, ip}`. Gründe: step-ca (0.30) prüft den Subject-CN gegen die Richtlinie (`validateCommonName`: ohne `cn`-Liste als DNS-Name), ein CN wie „Muster GmbH Siegel“ würde abgewiesen; eine `cn`-Liste in der Richtlinie gälte für alle Provisioner. Ein eigener Provisioner (JWK/X5C) bräuchte außerdem einen auf dem Server erzeugten Schlüssel in `ca.json`, den `havora apply` nicht rendern kann, und machte `/1.0/sign` für jeden lokalen Prozess mit Token nutzbar. Die DNS-/IP-Name-Constraints der Root gelten nur für SANs; ohne SAN bleibt das Siegel davon unberührt. Ausnahme bei OpenSSL: Sieht der CN wie ein Hostname aus (`siegel.example.com`), wird er wie ein DNS-Name geprüft; außerhalb der Domains des Kunden bricht `issue-seal` deshalb mit Fehler ab.

**Was Prüfprogramme zeigen:** Die Root ist eine private CA (ADR 0027, Abschnitt 10), kein Vertrauensdiensteanbieter. Adobe Acrobat, pdfsig, EU DSS & Co. melden deshalb „Aussteller nicht vertrauenswürdig“ bzw. „Identität unbekannt“; die Signatur selbst (Unversehrtheit des Dokuments seit dem Siegeln) ist gültig. Wer die Root importiert (Seite „Zertifikat einrichten“), sieht das Siegel als vertrauenswürdig. Das Siegel ist ein technischer Nachweis, kein fortgeschrittenes oder qualifiziertes Siegel nach eIDAS (dafür `kunden/qes-ueber-vda.md` in freehold-docs).

**EKU-Verkettung:** Weil die Siegel-Zwischen-CA nur Document Signing trägt, lehnen Prüfprogramme, die die EKU über die Kette verfolgen (Windows CryptoAPI, NSS), das Siegel nicht mehr wegen der EKU der Zwischen-CA ab (so war es im Entwurf mit der Zwischen-CA für TLS).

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
  # root_fingerprint: 3fa9…       # trägt init selbst ein (answers.d/pki.yaml): abweichende Root → validate/apply FEHLER, status CRIT
  # download: internal            # Seite „Zertifikat einrichten“: public | internal | off (Standard: off bei Let's Encrypt, internal bei pki)
```

## Befehle

```sh
havora apply                      # Dienstnutzer, Secret, ca.json; beim ersten Mal auch havora-pki init (Hook)
havora-pki init                   # von Hand: Root + Zwischen-CA, Root in den Speicher des Servers, step-ca starten
havora-pki init --key-file -      # Installer: Wiederherstellungsschlüssel auf stdin statt über Clevis
havora-pki export --format gpo -o root.json    # pem | der | mobileconfig | gpo
havora-pki info
havora-pki pin                    # bestehende Root nach Prüfung in die Antwortdatei (answers.d/pki.yaml)
havora-pki page                   # Seite „Zertifikat einrichten“ neu schreiben (läuft sonst von selbst)
havora-pki renew-intermediate     # fragt den Wiederherstellungsschlüssel ab (Ausdruck)
havora-pki renew-seal-ca          # Siegel-Zwischen-CA, wenn fällig (Timer täglich; --force immer)
havora-pki rewrap                 # nach rotate-key ohne Hook: alten Ausdruck eingeben
havora-pki issue-seal --cn NAME --out DIR [--owner NUTZER]   # Siegel für Dokumentsignaturen (Abschnitt oben)
```

`init` ist nicht interaktiv und ändert nichts, wenn die CA schon steht (außer einer fehlenden bzw. fälligen Siegel-Zwischen-CA). `havora apply` ruft es über `hooks.apply` (`module/bin/init`), solange die Zwischen-CA oder die Siegel-Zwischen-CA fehlt; scheitert es (z. B. Tang nicht erreichbar), bricht `apply` am Ende ab und versucht es beim nächsten Mal erneut. Steht `pki.root_fingerprint` in der Antwortdatei, legt `init` keine neue Root an (Backup zurückspielen) und weist eine abweichende ab. Nach `havora recovery rotate-key` verschlüsselt der Hook `/usr/lib/havora/recovery-rotate.d/pki` den Root-Schlüssel neu.

**Fingerabdruck in der Antwortdatei (ab 0.6.0, ADR 0027):** Nach dem Erzeugen trägt `init` den Fingerabdruck der neuen Root selbst ein, als individuelle Anpassung `/var/lib/havora/answers.d/pki.yaml` neben der Antwortdatei (`supplements: [pki.root_fingerprint]` in `module.yaml`, abgelegt über `havora answers import`, Datei 0600, nichts Geheimes). Die `havora.yaml` selbst bleibt unberührt; steht dort schon ein Wert, wird nur verglichen (ein anderer Wert ist ein Konflikt, nichts wird überschrieben). Server mit älterer CA: `havora-pki pin` zeigt Fingerabdruck und Ablauf, trägt nach Bestätigung (bzw. `--yes`) ein und verweigert bei einem anderen eingetragenen Wert oder einer Root, die nicht die bei `init` gespeicherte ist (`/etc/havora/pki/root.sha256`); danach `havora apply`. `apply` und `status` tragen bewusst nichts selbst ein: Eine untergeschobene Root würde sonst still festgeschrieben. `PKI Root` im Status liest den Wert auch direkt aus `answers.d`, gilt also schon vor dem nächsten `apply`.

**Root per GPO (Windows im AD, ab 0.4.0):** `havora-pki trust` (nach `init`, beim Start über `havora-pki-trust.service`) schreibt die Definition der GPO „Havora Root-CA“ nach `/etc/havora/gpo.d/pki-root.json`. havora-identity (≥ 0.28.0, „verwaltete GPOs“) legt die GPO an, verknüpft sie mit der Domäne und ersetzt ihren Inhalt bei einer neuen Root vollständig (die alte Root fällt heraus). Nichts mehr von Hand. Eine früher von Hand angelegte GPO „Havora Root-CA“ (ohne Kennzeichnung) lässt havora-identity unberührt und meldet WARN: sie löschen (`samba-tool gpo del <GUID> -U Administrator`). `havora-pki export --format gpo` liefert weiter die Eingabe für `samba-tool gpo load`.

## Seite „Zertifikat einrichten“

Statische Seite mit der Root zum Herunterladen und Anleitungen je Gerät (Entscheidung Thorsten 2026-11-03). Kundenanleitung dazu: `kunden/zertifikat-einrichten.md` in freehold-docs.

- **Inhalt:** Fingerabdruck (SHA-256, vier Zeilen zum Vergleichen), Gültigkeit und Name Constraints der Root; Downloads `havora-root-ca.cer` (DER, Windows), `havora-root-ca.mobileconfig` (Profil für iPhone, iPad, Mac) und `havora-root-ca.crt` (PEM, Android, Linux, Firefox); Anleitungen für Windows ohne Domäne, macOS, iOS/iPadOS, Android, Linux (Debian/Ubuntu, Fedora) und Firefox mit eigenem Speicher.
- **Gerät erkennen:** `zertifikat.js` (eigene Datei, nichts von außen) erkennt das Betriebssystem am User-Agent, öffnet dessen Anleitung und stellt sie nach oben. Ohne Skript lassen sich alle Anleitungen aufklappen (`<details>`). CSP `default-src 'none'`, Skript, Stil und Schrift nur von der Seite selbst.
- **Standard (ab 0.9.0, Entscheidung Thorsten 2026-11-11):** mit `certificates: letsencrypt` `off` – alle Dienste haben Zertifikate von Let's Encrypt, niemand braucht die eigene Root; keine Seite, keine Kachel, kein Abschnitt der Startseite. Wer Geräte im internen Netz über `ca.<domain>/acme/devices/` versorgt (der Provisioner läuft immer), setzt `internal` oder `public` selbst. Mit `certificates: pki` bzw. lokaler Domain `internal`.
- **Wo:** `pki.download: public` (nur mit Let's Encrypt, ausdrücklich gesetzt) öffentlich unter `https://start.<domain>/zertifikat/` mit dem Zertifikat von Let's Encrypt: Der Download ist so ohne Warnung authentisch, auch auf Handys ohne WireGuard. `start.<domain>` ist schon die Willkommensseite der Einladungen (havora-identity); die Site gehört deshalb havora-proxy (ab 0.14.0, `proxy.d/start/`), die Seite ist ein Pfad darin (Rate-Limit 60/min je Adresse). Zusätzlich immer intern unter `https://ca.<domain>/zertifikat/` (`/` leitet dorthin; Rückfall, wenn `start.<domain>` noch kein Zertifikat von Let's Encrypt hat). `internal` (Standard bei `domain.mode: local` bzw. `certificates: pki`, `public` wirkt dort wie `internal`): nur intern; der Browser warnt beim Aufruf, die Seite sagt das und verlangt den Vergleich mit dem Fingerabdruck auf dem Einrichtungsblatt. `off`: keine Seite.
- **Startseite (ab 0.5.0):** `havora-pki page` schreibt neben `index.html` das Fragment `abschnitt.html` (derselbe Inhalt ohne Rahmen, Überschriften eine Ebene tiefer, Dateien unter `/zertifikat/`). havora-proxy (≥ 0.17.0) bindet es bei `pki.download: public` zur Laufzeit als Abschnitt `#zertifikat` in die Startseite ein; `start.<domain>/zertifikat/` und die Wurzel von `ca.<domain>` leiten dorthin. `ca.<domain>/zertifikat/` bleibt als vollständige Seite (Rückfall ohne Zertifikat von Let's Encrypt für `start.<domain>` bzw. intern). Kachel „Zertifikat einrichten“ im Dashboard (Modulvertrag `portal`, havora-core 0.67.0): öffentlich `/#zertifikat`, intern `ca.<domain>/zertifikat/`, bei `off` keine.
- **Dateien:** `havora-pki page` schreibt nach `/var/lib/havora-www/pki/zertifikat/` (havora-proxy bindet `/var/lib/havora-www` als `/srv/www` ein) und `/etc/havora/pki/download.json` (Adresse, Fingerabdruck; für andere Module, z. B. das Einrichtungsblatt von havora-identity). Nur geänderte Dateien werden ersetzt; Caddy liefert sie direkt aus.
- **Aktualisiert:** nach `havora-pki init`, beim Start und bei jeder Änderung von `/etc/havora/pki.json` (`havora-pki-trust.service` mit `havora-pki page`, `reload` in `module.yaml`), also auch nach einem Wechsel der Root (Backup zurückgespielt, neues init).
- **Apple-Profil unsigniert:** Signieren ginge nur mit einem Zertifikat, dem die Geräte schon vertrauen, also dem von Let's Encrypt für `start.<domain>` bzw. das Wildcard. Dessen Schlüssel liegt bei havora-proxy (auch für DANE/TLSA festgehalten); havora-pki müsste ihn lesen, nur damit iOS „Überprüft“ statt „Nicht überprüft“ anzeigt, und nach jeder Erneuerung (90, bald 45 Tage) neu signieren. Bei lokaler Domain bzw. `certificates: pki` gibt es kein solches Zertifikat. Die Echtheit sichern schon HTTPS mit Let's Encrypt bzw. der Fingerabdruck; die Seite erklärt den Hinweis „Nicht überprüft“.

## Bauen und testen

```sh
sh tests/run-in-container.sh      # Lint, pytest, Paketbau, lintian, Installationstest (debian:trixie)
```

E2E auf pvebuild: `tests/vm/run-e2e.sh` (lokale Domain `firma.internal`, Minimalausstattung plus vault).

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).
