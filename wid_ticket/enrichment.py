"""Anreicherung aus öffentlichen Quellen ohne API-Key.

- FIRST EPSS: Wahrscheinlichkeit einer Ausnutzung in den nächsten 30 Tagen
- CVE.org (CVE Services): CWE, CVSS des Herstellers (CNA) bzw. von CISA (ADP)
  und CISAs SSVC-Einschätzung zur Ausnutzung
- CISA KEV (siehe kev.py)

Alle Quellen sind optional: Fällt eine aus, wird das Ticket trotzdem erzeugt
und das betroffene Feld entsprechend gekennzeichnet.
"""

import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import requests

from . import __version__
from .csaf import Cwe, CvssScore
from .kev import KevResult

log = logging.getLogger(__name__)

DEFAULT_EPSS_URL = "https://api.first.org/data/v1/epss"
DEFAULT_CVE_API_URL = "https://cveawg.mitre.org/api/cve/"

CWE_ID = re.compile(r"^CWE-\d+$")
CWE_PREFIX = re.compile(r"^CWE-\d+\s*[:\-]?\s*")

# Metrik-Schlüssel im CVE-Record-Format 5.x -> CVSS-Version
CVE_RECORD_CVSS = (
    ("cvssV4_0", "4.0"),
    ("cvssV3_1", "3.1"),
    ("cvssV3_0", "3.0"),
    ("cvssV2_0", "2.0"),
)

USER_AGENT = f"WID-Ticket-Generator/{__version__}"


class TtlCache:
    """Kleiner thread-sicherer Cache mit Ablaufzeit pro Eintrag."""

    def __init__(self, ttl, max_entries=5000):
        self.ttl = ttl
        self.max_entries = max_entries
        self._data = {}
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            item = self._data.get(key)

            if item and time.monotonic() - item[0] < self.ttl:
                return True, item[1]

            return False, None

    def set(self, key, value):
        with self._lock:
            if len(self._data) >= self.max_entries:
                # Älteste Hälfte verwerfen – einfach und ausreichend.
                for old in sorted(self._data, key=lambda k: self._data[k][0])[
                    : self.max_entries // 2
                ]:
                    del self._data[old]

            self._data[key] = (time.monotonic(), value)


# ---------------------------------------------------------------------------
# EPSS
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EpssScore:
    cve: str
    epss: float  # 0..1
    percentile: float  # 0..1
    date: str


@dataclass(frozen=True)
class EpssResult:
    """status: "disabled" | "unavailable" | "no_cves" | "none" | "ok" """

    status: str
    scores: list = field(default_factory=list)


def parse_epss(data):
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ValueError("Unerwartetes EPSS-Antwortformat")

    scores = {}

    for item in data["data"]:
        if not isinstance(item, dict):
            continue

        try:
            cve = str(item["cve"]).strip().upper()
            scores[cve] = EpssScore(
                cve, float(item["epss"]), float(item["percentile"]), str(item.get("date", ""))
            )
        except (KeyError, TypeError, ValueError):
            continue

    return scores


class EpssClient:
    BATCH = 100  # maximale Anzahl CVEs pro Anfrage

    def __init__(self, url=DEFAULT_EPSS_URL, timeout=10.0, ttl=6 * 3600):
        self.url = url
        self.timeout = timeout
        self.cache = TtlCache(ttl)

    def lookup(self, cves):
        if not cves:
            return EpssResult("no_cves")

        found = {}
        missing = []

        for cve in cves:
            hit, value = self.cache.get(cve)

            if hit:
                if value:
                    found[cve] = value
            else:
                missing.append(cve)

        try:
            for start in range(0, len(missing), self.BATCH):
                batch = missing[start : start + self.BATCH]
                response = requests.get(
                    self.url,
                    params={"cve": ",".join(batch)},
                    timeout=self.timeout,
                    headers={"Accept": "application/json", "User-Agent": USER_AGENT},
                )
                response.raise_for_status()
                scores = parse_epss(response.json())

                for cve in batch:
                    self.cache.set(cve, scores.get(cve))  # None = kein EPSS-Wert

                found.update(scores)
        except Exception as error:
            log.warning("EPSS-Abfrage fehlgeschlagen: %s", error)

            if not found:
                return EpssResult("unavailable")

        ordered = [found[cve] for cve in cves if cve in found]

        return EpssResult("ok" if ordered else "none", ordered)


# ---------------------------------------------------------------------------
# CVE.org (CVE Services API)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CveRecord:
    cve: str
    cwes: tuple = ()  # (Cwe, ...)
    scores: tuple = ()  # (CvssScore, ...)
    ssvc_exploitation: str | None = None  # "none" | "poc" | "active"


@dataclass(frozen=True)
class RecordsResult:
    """status: "disabled" | "unavailable" | "no_cves" | "ok"

    records: {CVE: CveRecord}; queried/total für den Hinweis bei Begrenzung.
    """

    status: str
    records: dict = field(default_factory=dict)
    queried: int = 0
    total: int = 0
    failed: int = 0
    by_epss: bool = False  # Auswahl nach EPSS priorisiert (bei Begrenzung)


def _provider(container):
    meta = container.get("providerMetadata")
    return str(meta.get("shortName", "")).strip() if isinstance(meta, dict) else ""


def _list(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def parse_cve_record(data, cve):
    """CVE-Record (JSON 5.x) -> CveRecord oder None (z. B. REJECTED)."""

    if not isinstance(data, dict):
        return None

    meta = data.get("cveMetadata") if isinstance(data.get("cveMetadata"), dict) else {}

    if str(meta.get("state", "")).upper() != "PUBLISHED":
        return None

    containers = data.get("containers") if isinstance(data.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}
    all_containers = [cna] + _list(containers.get("adp"))

    cwes = []
    scores = []
    ssvc = None

    for container in all_containers:
        source = _provider(container) or "CVE.org"

        for problem_type in _list(container.get("problemTypes")):
            for description in _list(problem_type.get("descriptions")):
                cwe_id = str(description.get("cweId", "")).strip().upper()

                if CWE_ID.match(cwe_id):
                    name = CWE_PREFIX.sub("", str(description.get("description", "")).strip())
                    cwes.append(Cwe(cwe_id, "" if name.upper() == cwe_id else name, cve, source))

        for metric in _list(container.get("metrics")):
            for key, version in CVE_RECORD_CVSS:
                cvss = metric.get(key)

                if not isinstance(cvss, dict):
                    continue

                try:
                    score = float(cvss.get("baseScore"))
                except (TypeError, ValueError):
                    continue

                vector = str(cvss.get("vectorString") or "").strip() or None
                scores.append(CvssScore(score, version, vector, cve, source))

            other = metric.get("other")

            if isinstance(other, dict) and other.get("type") == "ssvc":
                content = other.get("content") if isinstance(other.get("content"), dict) else {}

                for option in _list(content.get("options")):
                    value = str(option.get("Exploitation", "")).strip().lower()

                    if value in ("none", "poc", "active"):
                        ssvc = value

    return CveRecord(cve, tuple(cwes), tuple(scores), ssvc)


class CveRecordClient:
    def __init__(self, url=DEFAULT_CVE_API_URL, timeout=10.0, ttl=24 * 3600,
                 max_cves=30, workers=8):
        self.url = url if url.endswith("/") else url + "/"
        self.timeout = timeout
        self.max_cves = max_cves
        self.workers = workers
        self.cache = TtlCache(ttl)
        self._session = requests.Session()
        self._session.headers.update({"Accept": "application/json", "User-Agent": USER_AGENT})

    def _fetch(self, cve):
        hit, value = self.cache.get(cve)

        if hit:
            return value

        response = self._session.get(self.url + cve, timeout=self.timeout)

        if response.status_code == 404:
            record = None
        else:
            response.raise_for_status()
            record = parse_cve_record(response.json(), cve)

        self.cache.set(cve, record)

        return record

    def lookup(self, cves):
        if not cves:
            return RecordsResult("no_cves")

        selected = cves[: self.max_cves]
        records = {}
        failed = 0

        def task(cve):
            try:
                return cve, self._fetch(cve), None
            except Exception as error:
                return cve, None, error

        with ThreadPoolExecutor(max_workers=min(self.workers, len(selected))) as pool:
            for cve, record, error in pool.map(task, selected):
                if error is not None:
                    failed += 1
                    log.warning("CVE-Record %s nicht abrufbar: %s", cve, error)
                elif record is not None:
                    records[cve] = record

        if failed == len(selected):
            return RecordsResult("unavailable", total=len(cves), queried=len(selected), failed=failed)

        return RecordsResult("ok", records, len(selected), len(cves), failed)


# ---------------------------------------------------------------------------
# Zusammenführung
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Enrichment:
    kev: KevResult = KevResult("disabled")
    epss: EpssResult = EpssResult("disabled")
    records: RecordsResult = RecordsResult("disabled")


class Enricher:
    """Fragt alle aktivierten Quellen parallel ab."""

    def __init__(self, kev=None, epss=None, cve_records=None):
        self.kev = kev
        self.epss = epss
        self.cve_records = cve_records
        self._pool = ThreadPoolExecutor(max_workers=6, thread_name_prefix="enrich")

    def enrich(self, cves):
        jobs = {}
        limit = self.cve_records.max_cves if self.cve_records else 0
        prioritize = bool(self.epss and self.cve_records and len(cves) > limit)

        if self.kev:
            jobs["kev"] = self._pool.submit(self.kev.lookup, cves)
        if self.epss:
            jobs["epss"] = self._pool.submit(self.epss.lookup, cves)
        if self.cve_records and not prioritize:
            jobs["records"] = self._pool.submit(self.cve_records.lookup, cves)

        results = {}

        for name, future in jobs.items():
            results[name] = self._result(name, future)

        if prioritize:
            # Mehr CVEs als abfragbar: zuerst die mit den höchsten EPSS-Werten.
            scores = getattr(results.get("epss"), "scores", [])
            by_epss = [score.cve for score in sorted(scores, key=lambda e: -e.epss)]
            ranked = set(by_epss)
            ordered = by_epss + [cve for cve in cves if cve not in ranked]
            future = self._pool.submit(self.cve_records.lookup, ordered)
            records = self._result("records", future)

            if records.status == "ok" and by_epss:
                records = RecordsResult(
                    records.status, records.records, records.queried,
                    records.total, records.failed, by_epss=True,
                )

            results["records"] = records

        return Enrichment(**results)

    @staticmethod
    def _result(name, future):
        try:
            return future.result()
        except Exception:
            log.exception("Anreicherung %s fehlgeschlagen", name)
            return {"kev": KevResult, "epss": EpssResult, "records": RecordsResult}[name](
                "unavailable"
            )
