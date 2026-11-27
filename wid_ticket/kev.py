"""Abgleich mit dem CISA-Katalog „Known Exploited Vulnerabilities“ (KEV).

Der Katalog ist eine einzelne JSON-Datei (~2 MB), die CISA etwa täglich
aktualisiert. Sie wird beim ersten Bedarf geladen und im Speicher gehalten.
Schlägt eine Aktualisierung fehl, wird die zuletzt geladene Fassung
weiterverwendet.
"""

import logging
import threading
import time
from dataclasses import dataclass, field

import requests

from . import __version__

log = logging.getLogger(__name__)

DEFAULT_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
KEV_CATALOG_PAGE = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
KEV_CVE_URL = KEV_CATALOG_PAGE + "?field_cve={cve}"

# Nach einem Fehlschlag frühestens so viele Sekunden später erneut versuchen,
# damit nicht jede Ticketanfrage auf einen Timeout wartet.
RETRY_AFTER_FAILURE = 300


class KevUnavailable(Exception):
    pass


@dataclass(frozen=True)
class KevEntry:
    cve: str
    date_added: str
    ransomware: str  # "Known" oder "Unknown"
    name: str
    cwes: tuple = ()


@dataclass(frozen=True)
class KevResult:
    """Ergebnis des Abgleichs für eine Meldung.

    status: "disabled" | "unavailable" | "no_cves" | "none" | "listed"
    """

    status: str
    catalog_version: str = ""
    entries: list = field(default_factory=list)


def parse_catalog(data):
    """JSON des KEV-Feeds -> (Katalogversion, {CVE: KevEntry})."""

    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise ValueError("Unerwartetes Format des KEV-Katalogs")

    entries = {}

    for item in data["vulnerabilities"]:
        if not isinstance(item, dict):
            continue

        cve = str(item.get("cveID", "")).strip().upper()

        if cve:
            entries[cve] = KevEntry(
                cve=cve,
                date_added=str(item.get("dateAdded", "")).strip(),
                ransomware=str(item.get("knownRansomwareCampaignUse", "")).strip(),
                name=str(item.get("vulnerabilityName", "")).strip(),
                cwes=tuple(
                    str(cwe).strip().upper()
                    for cwe in item.get("cwes", []) or []
                    if str(cwe).strip().upper().startswith("CWE-")
                ),
            )

    if not entries:
        raise ValueError("KEV-Katalog enthält keine Einträge")

    version = str(data.get("catalogVersion") or data.get("dateReleased") or "").strip()

    return version, entries


class KevCatalog:
    """Thread-sicherer In-Memory-Cache des KEV-Katalogs."""

    def __init__(self, url=DEFAULT_KEV_URL, ttl=12 * 3600, timeout=15.0):
        self.url = url
        self.ttl = ttl
        self.timeout = timeout
        self._lock = threading.Lock()
        self._version = ""
        self._entries = None
        self._loaded_at = 0.0
        self._failed_at = 0.0

    def _download(self):
        response = requests.get(
            self.url,
            timeout=self.timeout,
            headers={
                "Accept": "application/json",
                "User-Agent": f"WID-Ticket-Generator/{__version__}",
            },
        )
        response.raise_for_status()

        return parse_catalog(response.json())

    def _catalog(self):
        now = time.monotonic()

        with self._lock:
            fresh = self._entries is not None and now - self._loaded_at < self.ttl
            recently_failed = now - self._failed_at < RETRY_AFTER_FAILURE

            if not fresh and not recently_failed:
                try:
                    self._version, self._entries = self._download()
                    self._loaded_at = now
                    log.info(
                        "KEV-Katalog geladen: Version %s, %d Einträge",
                        self._version,
                        len(self._entries),
                    )
                except Exception as error:  # Netzwerk, HTTP, JSON, Format
                    self._failed_at = now
                    log.warning("KEV-Katalog konnte nicht geladen werden: %s", error)

            if self._entries is None:
                raise KevUnavailable()

            return self._version, self._entries

    def lookup(self, cves):
        """Gleicht CVE-Kennungen mit dem Katalog ab."""

        if not cves:
            return KevResult("no_cves")

        try:
            version, entries = self._catalog()
        except KevUnavailable:
            return KevResult("unavailable")

        hits = [entries[cve] for cve in cves if cve in entries]

        return KevResult("listed" if hits else "none", version, hits)
