"""Abruf und Auswertung von CERT-Bund-CSAF-Dokumenten."""

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

import requests

from . import __version__

ALLOWED_HOST = "wid.cert-bund.de"
CSAF_URL_TEMPLATE = (
    "https://wid.cert-bund.de/.well-known/csaf/white/{year}/{filename}.json"
)
WID_ID_PATTERN = re.compile(r"WID-SEC-(\d{4})-(\d+)", re.IGNORECASE)
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Reihenfolge = Priorität bei gleichem Score (wie bisher).
CVSS_FIELDS = (
    ("cvss_v4_0", "4.0"),
    ("cvss_v4", "4.0"),
    ("cvss_v3_1", "3.1"),
    ("cvss_v3_0", "3.0"),
    ("cvss_v3", "3.x"),
    ("cvss_v2", "2.0"),
)


class CsafError(Exception):
    """Fachlicher Fehler, dessen Meldung dem Benutzer angezeigt werden darf."""

    status_code = 400


class CsafFetchError(CsafError):
    status_code = 502


class CsafTimeoutError(CsafFetchError):
    status_code = 504


# ---------------------------------------------------------------------------
# Hilfsfunktionen
# ---------------------------------------------------------------------------


def unique_values(values):
    """Entfernt leere Einträge und Duplikate (ohne Groß-/Kleinschreibung),
    die Reihenfolge bleibt erhalten."""

    result = []
    seen = set()

    for value in values:
        if value is None:
            continue

        cleaned = str(value).strip()
        key = cleaned.casefold()

        if cleaned and key not in seen:
            seen.add(key)
            result.append(cleaned)

    return result


def _dicts(value):
    """Liefert nur die dict-Einträge einer Liste; alles andere wird ignoriert."""

    if not isinstance(value, list):
        return []

    return [item for item in value if isinstance(item, dict)]


def _dict(value):
    return value if isinstance(value, dict) else {}


def is_valid_cve(value):
    return bool(CVE_PATTERN.fullmatch(str(value).strip()))


# ---------------------------------------------------------------------------
# URL und Abruf
# ---------------------------------------------------------------------------


def build_csaf_url(wid_url):
    """Wandelt eine WID-Portal-URL in die zugehörige CSAF-URL um."""

    if not isinstance(wid_url, str) or not wid_url.strip():
        raise CsafError("Bitte eine WID-URL eingeben.")

    try:
        parsed = urlparse(wid_url.strip())
        hostname = parsed.hostname
    except ValueError as error:
        raise CsafError("Die eingegebene URL ist ungültig.") from error

    if parsed.scheme != "https":
        raise CsafError("Die WID-URL muss HTTPS verwenden.")

    if hostname != ALLOWED_HOST:
        raise CsafError("Es werden nur URLs von wid.cert-bund.de unterstützt.")

    names = parse_qs(parsed.query).get("name", [])

    if not names:
        raise CsafError("In der WID-URL fehlt der Parameter 'name'.")

    advisory = names[0].strip()
    match = WID_ID_PATTERN.fullmatch(advisory)

    if not match:
        raise CsafError(
            "Der WID-Name hat nicht das erwartete Format 'WID-SEC-JJJJ-NUMMER'."
        )

    filename = advisory.lower().replace("wid-sec-", "wid-sec-w-", 1)

    return CSAF_URL_TEMPLATE.format(year=match.group(1), filename=filename)


def fetch_csaf(csaf_url, timeout):
    """Lädt die CSAF-Datei und gibt das JSON-Objekt zurück."""

    try:
        response = requests.get(
            csaf_url,
            timeout=timeout,
            headers={
                "Accept": "application/json",
                "User-Agent": f"WID-Ticket-Generator/{__version__}",
            },
        )
        response.raise_for_status()
    except requests.exceptions.Timeout as error:
        raise CsafTimeoutError(
            "Der Abruf der CSAF-Datei hat länger als "
            f"{timeout:g} Sekunden gedauert."
        ) from error
    except requests.exceptions.HTTPError as error:
        status = error.response.status_code if error.response is not None else 502
        raise CsafFetchError(
            f"Die CSAF-Datei konnte nicht abgerufen werden. HTTP-Status: {status}."
        ) from error
    except requests.exceptions.RequestException as error:
        raise CsafFetchError(
            "Beim Abruf der CSAF-Datei ist ein Verbindungsfehler aufgetreten."
        ) from error

    try:
        data = response.json()
    except requests.exceptions.JSONDecodeError as error:
        raise CsafError("Die Antwort des BSI ist keine gültige JSON-Datei.") from error

    if not isinstance(data, dict):
        raise CsafError("Die CSAF-Datei besitzt nicht die erwartete Struktur.")

    return data


# ---------------------------------------------------------------------------
# Auswertung
# ---------------------------------------------------------------------------


@dataclass
class Reference:
    summary: str
    url: str


@dataclass
class Advisory:
    """Die für das Ticket relevanten Inhalte einer WID-Meldung."""

    title: str = ""
    product_description: str = ""
    attack: str = ""
    impact: str = ""
    operating_systems: str = ""
    vendors: list = field(default_factory=list)
    affected_products: list = field(default_factory=list)
    fixed_products: list = field(default_factory=list)
    cves: list = field(default_factory=list)
    vulnerability_notes: list = field(default_factory=list)
    remediations: list = field(default_factory=list)
    references: list = field(default_factory=list)
    severity: str = ""  # vom BSI aggregierter Schweregrad
    cvss: "CvssInfo" = None  # vom BSI geliefert; leer, falls nicht vorhanden
    cwes: list = field(default_factory=list)

    def __post_init__(self):
        if self.cvss is None:
            self.cvss = CvssInfo()


def get_document_note(document, title):
    """Sucht einen Eintrag in document.notes anhand des Titels."""

    expected = title.casefold().strip()

    for note in _dicts(document.get("notes")):
        if str(note.get("title", "")).casefold().strip() == expected:
            return str(note.get("text", "")).strip()

    return ""


def iter_branches(branches):
    """Durchläuft product_tree.branches rekursiv (Tiefensuche)."""

    for branch in _dicts(branches):
        yield branch
        yield from iter_branches(branch.get("branches"))


def iter_products(product_tree):
    """Liefert (product_id, name) aus full_product_names und branches."""

    for product in _dicts(product_tree.get("full_product_names")):
        yield product.get("product_id"), product.get("name")

    for branch in iter_branches(product_tree.get("branches")):
        product = branch.get("product")

        if isinstance(product, dict):
            yield product.get("product_id"), product.get("name")


def extract_vendors(product_tree):
    return unique_values(
        branch.get("name")
        for branch in iter_branches(product_tree.get("branches"))
        if str(branch.get("category", "")).casefold().strip() == "vendor"
        and branch.get("name")
    )


def extract_products(product_tree):
    return unique_values(name for _, name in iter_products(product_tree) if name)


def extract_product_map(product_tree):
    """Zuordnung Produkt-ID -> Produktname."""

    return {
        str(product_id): str(name).strip()
        for product_id, name in iter_products(product_tree)
        if product_id and name
    }


def products_with_status(vulnerabilities, product_map, status):
    """Produktnamen aus product_status.<status> (z. B. known_affected, fixed)."""

    product_ids = []

    for vulnerability in vulnerabilities:
        ids = _dict(vulnerability.get("product_status")).get(status)

        if isinstance(ids, list):
            product_ids.extend(str(product_id) for product_id in ids)

    return unique_values(
        product_map.get(product_id) for product_id in unique_values(product_ids)
    )


def extract_cves(vulnerabilities):
    cves = (
        str(vulnerability.get("cve", "")).strip().upper()
        for vulnerability in vulnerabilities
    )

    return unique_values(cve for cve in cves if is_valid_cve(cve))


def extract_vulnerability_notes(vulnerabilities):
    return unique_values(
        note.get("text")
        for vulnerability in vulnerabilities
        for note in _dicts(vulnerability.get("notes"))
        if note.get("text")
    )


def extract_remediations(vulnerabilities):
    return unique_values(
        remediation.get("details")
        for vulnerability in vulnerabilities
        for remediation in _dicts(vulnerability.get("remediations"))
        if remediation.get("details")
    )


@dataclass(frozen=True)
class CvssScore:
    score: float | None
    version: str | None
    vector: str | None
    cve: str | None
    source: str = ""  # leer = BSI-CSAF, sonst z. B. CNA-Kürzel aus CVE.org


@dataclass(frozen=True)
class Cwe:
    id: str  # "CWE-79"
    name: str
    cve: str | None
    source: str = ""  # leer = BSI-CSAF


@dataclass(frozen=True)
class CvssInfo:
    """Der für das Ticket maßgebliche CVSS-Wert."""

    score: float | None = None
    version: str | None = None
    vector: str | None = None
    cve: str | None = None  # Schwachstelle, zu der Wert und Vektor gehören
    distinct_vectors: int = 0  # Anzahl unterschiedlicher Vektoren insgesamt
    source: str = ""  # leer = BSI-CSAF


def _cvss_entries(vulnerabilities):
    """Liefert je CVSS-Angabe im CSAF einen CvssScore."""

    for vulnerability in vulnerabilities:
        cve = str(vulnerability.get("cve", "")).strip().upper() or None

        for score_entry in _dicts(vulnerability.get("scores")):
            for field_name, version in CVSS_FIELDS:
                cvss = score_entry.get(field_name)

                if not isinstance(cvss, dict):
                    continue

                value = cvss.get("baseScore")

                if value is None:
                    value = cvss.get("base_score")

                try:
                    score = float(value)
                except (TypeError, ValueError):
                    score = None

                vector = cvss.get("vectorString") or cvss.get("vector_string")
                vector = str(vector).strip() if vector else None

                if score is not None or vector:
                    yield CvssScore(score, version, vector, cve)


def select_cvss(scores):
    """Höchster Basiswert samt Vektor aus einer Liste von CvssScore.

    Bei gleichem Score gewinnt die zuerst gefundene Angabe. Hat keine Angabe
    einen Score, wird der erste vorhandene Vektor verwendet (ohne Score)."""

    scores = list(scores)
    distinct = len(unique_values(entry.vector for entry in scores))
    best = None

    for entry in scores:
        if entry.score is not None and (best is None or entry.score > best.score):
            best = entry

    if best is None:
        best = next((entry for entry in scores if entry.vector), None)

        if best is None:
            return CvssInfo()

        return CvssInfo(None, None, best.vector, best.cve, distinct, best.source)

    return CvssInfo(best.score, best.version, best.vector, best.cve, distinct, best.source)


def extract_cvss(vulnerabilities):
    return select_cvss(_cvss_entries(vulnerabilities))


def extract_cwes(vulnerabilities):
    """CWE-Angaben aus vulnerabilities[].cwe (CSAF 2.0) und .cwes (CSAF 2.1)."""

    cwes = []

    for vulnerability in vulnerabilities:
        cve = str(vulnerability.get("cve", "")).strip().upper() or None
        candidates = _dicts(vulnerability.get("cwes"))

        if isinstance(vulnerability.get("cwe"), dict):
            candidates.insert(0, vulnerability["cwe"])

        for item in candidates:
            cwe_id = str(item.get("id", "")).strip().upper()

            if re.fullmatch(r"CWE-\d+", cwe_id):
                cwes.append(Cwe(cwe_id, str(item.get("name", "")).strip(), cve))

    return cwes


def extract_external_references(document, vulnerabilities):
    """Externe Referenzen aus document.references und
    vulnerabilities[].references.

    Referenzen mit category = self entfallen, weil die WID-URL bereits als
    Quelle im Ticket steht. Nur http(s)-URLs werden übernommen."""

    references = []
    seen_urls = set()

    candidates = list(_dicts(document.get("references")))

    for vulnerability in vulnerabilities:
        candidates.extend(_dicts(vulnerability.get("references")))

    for reference in candidates:
        if str(reference.get("category", "")).strip().casefold() == "self":
            continue

        url = str(reference.get("url", "")).strip()

        if not url or urlparse(url).scheme not in ("http", "https"):
            continue

        if url.casefold() in seen_urls:
            continue

        seen_urls.add(url.casefold())
        summary = str(reference.get("summary", "")).strip()
        references.append(Reference(summary or "Externe Referenz", url))

    return references


def parse_advisory(data):
    """Wertet ein CSAF-Dokument aus."""

    document = _dict(data.get("document"))
    product_tree = _dict(data.get("product_tree"))
    vulnerabilities = _dicts(data.get("vulnerabilities"))

    product_map = extract_product_map(product_tree)
    affected = products_with_status(vulnerabilities, product_map, "known_affected")

    if not affected:
        affected = extract_products(product_tree)

    severity = _dict(document.get("aggregate_severity")).get("text", "")

    return Advisory(
        title=str(document.get("title") or ""),
        product_description=get_document_note(document, "Produktbeschreibung"),
        attack=get_document_note(document, "Angriff"),
        impact=get_document_note(document, "Auswirkung"),
        operating_systems=get_document_note(document, "Betroffene Betriebssysteme"),
        vendors=extract_vendors(product_tree),
        affected_products=affected,
        fixed_products=products_with_status(vulnerabilities, product_map, "fixed"),
        cves=extract_cves(vulnerabilities),
        vulnerability_notes=extract_vulnerability_notes(vulnerabilities),
        remediations=extract_remediations(vulnerabilities),
        references=extract_external_references(document, vulnerabilities),
        severity=str(severity or "").strip().lower(),
        cvss=extract_cvss(vulnerabilities),
        cwes=extract_cwes(vulnerabilities),
    )
