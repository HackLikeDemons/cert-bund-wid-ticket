"""Konfiguration über Umgebungsvariablen (Docker-freundlich)."""

import os
from dataclasses import dataclass

from .enrichment import DEFAULT_CVE_API_URL, DEFAULT_EPSS_URL
from .kev import DEFAULT_KEV_URL


def _env(name, default):
    value = os.environ.get(name, "").strip()
    return value or default


@dataclass(frozen=True)
class Settings:
    # Basis-URL der CVE-Suche im Tenable Security Center, z. B.
    # "https://tenable.example.org/tsc/search/cve/". Die CVE wird angehängt.
    # Leer (Standard) oder "-": kein Tenable-Abschnitt im Ticket.
    tenable_cve_url: str = ""

    # Timeout in Sekunden für den Abruf der CSAF-Datei.
    http_timeout: float = 30.0

    # CISA-KEV-Katalog. WID_KEV_URL=- schaltet den Abgleich ab.
    kev_url: str = DEFAULT_KEV_URL

    # Cache-Dauer des KEV-Katalogs in Stunden.
    kev_ttl_hours: float = 12.0

    # FIRST EPSS. WID_EPSS_URL=- schaltet die Abfrage ab.
    epss_url: str = DEFAULT_EPSS_URL

    # CVE.org (CWE, CVSS-Fallback, CISA-SSVC). WID_CVE_API_URL=- schaltet ab.
    cve_api_url: str = DEFAULT_CVE_API_URL

    # Höchstzahl der CVE-Datensätze, die pro Ticket abgefragt werden.
    cve_lookup_max: int = 30

    # Timeout in Sekunden für EPSS und CVE.org.
    enrichment_timeout: float = 10.0

    # Ab dieser Anzahl CVEs bzw. Referenzen wird das Ticket kompakt
    # dargestellt (Hervorhebung bzw. Gruppierung). 0 = immer vollständig.
    ticket_max_cves: int = 25
    ticket_max_references: int = 30

    @classmethod
    def from_env(cls):
        tenable = _env("WID_TENABLE_CVE_URL", cls.tenable_cve_url)
        kev = _env("WID_KEV_URL", cls.kev_url)
        epss = _env("WID_EPSS_URL", cls.epss_url)
        cve_api = _env("WID_CVE_API_URL", cls.cve_api_url)

        return cls(
            tenable_cve_url="" if tenable == "-" else tenable,
            http_timeout=float(_env("WID_HTTP_TIMEOUT", cls.http_timeout)),
            kev_url="" if kev == "-" else kev,
            kev_ttl_hours=float(_env("WID_KEV_TTL_HOURS", cls.kev_ttl_hours)),
            epss_url="" if epss == "-" else epss,
            cve_api_url="" if cve_api == "-" else cve_api,
            cve_lookup_max=int(_env("WID_CVE_LOOKUP_MAX", cls.cve_lookup_max)),
            enrichment_timeout=float(_env("WID_ENRICHMENT_TIMEOUT", cls.enrichment_timeout)),
            ticket_max_cves=int(_env("WID_TICKET_MAX_CVES", cls.ticket_max_cves)),
            ticket_max_references=int(
                _env("WID_TICKET_MAX_REFERENCES", cls.ticket_max_references)
            ),
        )
