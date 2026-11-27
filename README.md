# WID Ticket Generator

Erstellt aus einer CERT-Bund-WID-Meldung (BSI, CSAF 2.0) einen standardisierten
Klartext für ein Vulnerability-Ticket in einem beliebigen Ticketsystem. Die Meldung wird um
Angaben aus CISA KEV, FIRST EPSS und CVE.org ergänzt und mit einer
Einschätzung versehen, ob es Hinweise auf eine Ausnutzung gibt.

> Kein offizielles Werkzeug des BSI oder des CERT-Bund. Das Projekt nutzt
> ausschließlich die öffentlich bereitgestellten CSAF-Daten (TLP:WHITE).

![Generator mit Einschätzung, Übersicht und fertigem Ticket für eine Linux-Kernel-Sammelmeldung](docs/screenshot.png)

## Betrieb mit Docker

```sh
cp .env.example .env   # optional: eigene Tenable-Adresse eintragen
docker compose up -d --build
```

Danach ist der Generator unter <http://localhost:8000> erreichbar.
`/healthz` liefert den Status für Monitoring und den Docker-Healthcheck.

### Konfiguration

| Variable              | Standard                                   | Bedeutung                                         |
|-----------------------|--------------------------------------------|---------------------------------------------------|
| `WID_TENABLE_CVE_URL` | leer (aus)                                 | Basis der Tenable-Links, z. B. `https://tenable.example.org/tsc/search/cve/` |
| `WID_HTTP_TIMEOUT`    | `30`                                       | Timeout für den Abruf beim BSI in Sekunden        |
| `WID_KEV_URL`         | CISA-KEV-Feed                              | Abgleich aktiver Ausnutzung, `-` schaltet ab      |
| `WID_KEV_TTL_HOURS`   | `12`                                       | Cache-Dauer des KEV-Katalogs in Stunden           |
| `WID_EPSS_URL`        | FIRST-EPSS-API                             | EPSS-Werte, `-` schaltet ab                       |
| `WID_CVE_API_URL`     | CVE.org-API                                | CWE, CVSS-Fallback, CISA-SSVC, `-` schaltet ab    |
| `WID_CVE_LOOKUP_MAX`  | `30`                                       | Höchstzahl CVE-Datensätze pro Ticket              |
| `WID_ENRICHMENT_TIMEOUT` | `10`                                    | Timeout für EPSS und CVE.org in Sekunden          |
| `WID_TICKET_MAX_CVES` | `25`                                       | Ab hier: 10 CVEs hervorheben statt alle (0 = nie) |
| `WID_TICKET_MAX_REFERENCES` | `30`                                 | Ab hier: Referenzen gruppieren (0 = nie)          |
| `WID_LOG_LEVEL`       | `INFO`                                     | Log-Level                                         |
| `HTTPS_PROXY`         | –                                          | Ausgehender Proxy                                 |
| `REQUESTS_CA_BUNDLE`  | –                                          | Eigene CA-Datei, z. B. bei TLS-Inspection         |

Der Container braucht ausgehenden HTTPS-Zugriff auf:

- `wid.cert-bund.de`: BSI-Meldungen (erforderlich)
- `www.cisa.gov`: KEV-Katalog
- `api.first.org`: EPSS
- `cveawg.mitre.org`: CVE-Datensätze (CWE, CVSS, CISA-SSVC)

Keine dieser Quellen braucht einen API-Key. Übertragen werden nur öffentliche
CVE-Kennungen. Ist eine optionale Quelle nicht erreichbar, wird das Ticket
trotzdem erzeugt und das betroffene Feld gekennzeichnet.

Der Container läuft als unprivilegierter Benutzer mit read-only-Dateisystem.

### Einschätzung

Ganz oben im Ticket steht, ob es Hinweise auf eine Ausnutzung gibt:

| Einschätzung   | Wann                                                                   |
|----------------|------------------------------------------------------------------------|
| DRINGEND       | CVE in CISA KEV oder laut CISA (SSVC) „aktiv ausgenutzt“               |
| ERHÖHT – Angriff wahrscheinlich | EPSS ≥ 10 %                                 |
| ERHÖHT – Exploit-Code öffentlich | Proof of Concept laut CISA oder PoC-/Exploit-Link der BSI (EPSS wird zum Vergleich genannt) |
| NORMAL         | keiner dieser Hinweise (das Ticket nennt, was geprüft wurde)           |
| NICHT BEWERTET | keine Quelle zur Ausnutzung verfügbar                                  |

Konnte eine Quelle nicht oder nur teilweise geprüft werden, steht ein
„Achtung“-Hinweis dabei. Die Regeln stehen in `assess()` in
`wid_ticket/ticket.py`.

### Große Meldungen

Sammelmeldungen (etwa zum Linux-Kernel) enthalten oft Hunderte CVEs und über
tausend Referenzen. Ab den oben genannten Schwellen wird das Ticket kompakt:

- **Schwachstellen:** die 10 wichtigsten CVEs nach CISA KEV, CISA-Einschätzung
  (SSVC), PoC-/Exploit-Referenzen in der BSI-Meldung, höchstem CVSS-Wert und
  EPSS, jeweils mit
  Begründung. Der Rest steht in der WID-Meldung.
  In der Oberfläche gibt es einen Button, der alle CVEs kopiert.
- **Referenzen:** gleichartige Meldungen (z. B. 370 SUSE-Updates) werden zu
  Anzahl plus den 3 neuesten zusammengefasst. Einzelne Referenzen wie PoCs
  bleiben vollständig.
- **EPSS:** nur der Höchstwert. Die Einzelwerte stehen bei den hervorgehobenen CVEs.
- **Tenable:** Links nur für die hervorgehobenen CVEs.

### Ticketvorlage anpassen

Aufbau und Texte des Tickets stehen in `wid_ticket/templates/ticket.txt`
(Jinja-Syntax). Für Änderungen ohne Neubau lässt sich die Datei mounten:

```yaml
    volumes:
      - ./ticket.txt:/app/wid_ticket/templates/ticket.txt:ro
```

### Hinweis zur Zwischenablage

Browser erlauben die Clipboard-API nur über HTTPS oder `localhost`. Bei Aufruf
über `http://<server>:8000` nutzt die Seite einen Fallback. Für den
Dauerbetrieb empfiehlt sich trotzdem ein Reverse-Proxy mit TLS davor.

## Sicherheit

Die Anwendung hat **keine eigene Anmeldung**: Wer den Port erreicht, kann sie
nutzen. Sie ist für den Betrieb im internen Netz gedacht. Soll sie darüber
hinaus erreichbar sein, gehört ein Reverse-Proxy mit Authentisierung und TLS
davor.

Ausgehend ruft der Server nur feste Adressen ab (die aus der WID-ID gebildete
CSAF-Adresse sowie die oben genannten Datenquellen); Eingaben können keine
beliebigen Ziele ansteuern.

## Entwicklung

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest            # Tests
FLASK_DEBUG=1 python -m wid_ticket   # Dev-Server auf http://127.0.0.1:5000
```

Die Tests vergleichen die komplette Ticketausgabe mit den Referenzdateien in
`tests/expected/`. Echte BSI-Abrufe finden dabei nicht statt.

## Aufbau

```
wid_ticket/
  csaf.py        WID-URL prüfen, CSAF laden, Inhalte extrahieren
  bsi_text.py    BSI-Angriffstext: Angreifermodell und Auswirkungen
  cvss.py        Angriffsvoraussetzungen aus CVSS-Vektoren
  kev.py         Abgleich mit dem CISA-KEV-Katalog
  enrichment.py  FIRST EPSS und CVE.org, parallel und mit Cache
  ticket.py      Einschätzung, Formatierung und Rendern des Tickets
  web.py         Flask-Routen, Fehlerbehandlung, Security-Header
  config.py      Einstellungen aus Umgebungsvariablen
  templates/     ticket.txt, HTML-Seiten
  static/        CSS, JavaScript
tests/           Golden-Tests, BSI-Textkorpus, Beispielantworten der APIs
```

## Datenquellen

| Quelle | Verwendung | Hinweis |
|--------|------------|---------|
| [BSI / CERT-Bund WID](https://wid.cert-bund.de/) | Sicherheitsmeldungen (CSAF 2.0) | TLP:WHITE |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | bekannte aktive Ausnutzung | US-Regierungsdaten |
| [FIRST EPSS](https://www.first.org/epss/) | Wahrscheinlichkeit einer Ausnutzung | Quelle wird im Ticket genannt |
| [CVE.org](https://www.cve.org/) | CWE, CVSS, CISA-SSVC | [Nutzungsbedingungen](https://www.cve.org/Legal/TermsOfUse) |

Die Testdaten unter `tests/fixtures/` sind Auszüge aus diesen öffentlichen
Quellen bzw. synthetische Beispiele.

## Lizenz

[MIT](LICENSE)
