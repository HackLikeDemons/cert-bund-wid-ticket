"""Erzeugung des Klartext-Tickets aus einer Advisory."""

import re
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from .csaf import CVE_PATTERN, CvssInfo, Cwe, is_valid_cve, select_cvss, unique_values
from .bsi_text import parse_attacker, parse_impacts
from .cvss import Prerequisites, derive_prerequisites, parse_vector
from .enrichment import Enrichment
from .kev import KEV_CVE_URL

EPSS_MAX_LINES = 10

# Große Meldungen: so viele CVEs hervorheben bzw. Referenzen je Gruppe zeigen.
HIGHLIGHT_CVES = 10
REFERENCE_GROUP_SHOW = 3

# Bis zu so vielen CVEs mit SSVC "none" einzeln auflisten, sonst zusammenfassen.
SSVC_NONE_MAX_LINES = 3

SSVC_EXPLOITATION = {
    "active": "aktiv ausgenutzt",
    "poc": "Proof of Concept öffentlich verfügbar",
    "none": "keine Ausnutzung bekannt",
}

RANSOMWARE = {"known": "bekannt", "unknown": "nicht bekannt"}

NOT_SPECIFIED = "Nicht angegeben"

# Reine Textausgabe: kein HTML-Escaping, fehlende Variablen sind ein Fehler.
_env = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=False,
    keep_trailing_newline=False,
    undefined=StrictUndefined,
)

TITLE_PREFIXES = (
    re.compile(r"^\[Sicherheitslücke\]\s*", re.IGNORECASE),
    re.compile(r"^VULN\s*-\s*", re.IGNORECASE),
)


def clean_title(title):
    """Entfernt bereits vorhandene Ticketpräfixe (in beliebiger Reihenfolge)."""

    title = str(title or "").strip()
    previous = None

    while title != previous:
        previous = title

        for prefix in TITLE_PREFIXES:
            title = prefix.sub("", title).strip()

    return title or NOT_SPECIFIED


def format_list(values):
    if not values:
        return NOT_SPECIFIED

    return "\n".join(f"* {value}" for value in values)


def format_cvss(info):
    """CVSS-Text; Werte aus CVE.org werden mit Quelle gekennzeichnet."""

    if info.score is None:
        return NOT_SPECIFIED

    text = f"{info.score:.1f} (CVSS {info.version})" if info.version else f"{info.score:.1f}"

    if info.source:
        text += (
            f" laut CVE-Datensatz zu {info.cve} (Quelle: {info.source}). "
            "Das BSI gibt keinen CVSS-Wert an."
        )

    return text


def effective_cvss(advisory, enrichment):
    """BSI-CVSS hat Vorrang; nur ohne BSI-Angabe wird CVE.org herangezogen."""

    if advisory.cvss.score is not None or advisory.cvss.vector:
        return advisory.cvss

    scores = [
        score
        for record in enrichment.records.records.values()
        for score in record.scores
    ]

    return select_cvss(scores) if scores else CvssInfo()


def severity_from_cvss(score):
    """Schweregrad aus CVSS, falls das BSI keinen aggregierten liefert."""

    if score is None:
        return NOT_SPECIFIED
    if score >= 9.0:
        return "kritisch"
    if score >= 7.0:
        return "hoch"
    if score >= 4.0:
        return "mittel"
    if score > 0:
        return "niedrig"
    return "keine"


def format_operating_systems(value):
    """Vereinheitlicht die BSI-Angabe ('- Linux\\n- Windows') als Aufzählung."""

    if not value:
        return NOT_SPECIFIED

    lines = (re.sub(r"^[*-]\s*", "", line.strip()) for line in value.splitlines())

    return format_list(unique_values(lines))


def build_short_description(attack):
    intro = "Das BSI informiert über eine Sicherheitsmeldung."

    return f"{intro} {attack}" if attack else intro


def build_technical_description(vulnerability_notes):
    if vulnerability_notes:
        return "\n\n".join(vulnerability_notes)

    return (
        "Die BSI-Meldung enthält keine weiterführende technische "
        "Beschreibung. Für technische Details sind die "
        "weiterführenden Referenzen zu prüfen."
    )


def build_possible_impacts(impact, attack):
    """Explizite BSI-Auswirkung, sonst die im Angriffstext genannten
    (siehe bsi_text.IMPACTS)."""

    if impact:
        return impact

    if not attack:
        return NOT_SPECIFIED

    impacts = parse_impacts(attack).impacts

    if impacts:
        return format_list(impacts)

    return (
        "Aus der BSI-Meldung konnten keine eindeutig "
        "formulierten Auswirkungen extrahiert werden. "
        "Siehe Abschnitt „Angriff“."
    )


def _reference_line(reference):
    summary = reference.summary
    cve_match = CVE_PATTERN.search(reference.url)

    if cve_match:
        cve = cve_match.group(0).upper()

        if cve.casefold() not in summary.casefold():
            summary = f"{summary} - {cve}"

    return f"* {summary}\n  {reference.url}"


# Kennungen wie "SUSE-SU-2026:1234-1", "RHSA-2026:104030", "CVE-2026-1" und
# ein abschließendes "vom JJJJ-MM-TT" bilden nicht die Art der Referenz.
_REFERENCE_DATE = re.compile(r"\s+vom\s+(\d{4}-\d{2}-\d{2})\s*$")
_REFERENCE_ID = re.compile(r"\s+(?=\S*\d)\S+\s*$")  # letztes Wort mit Ziffer


def reference_group(summary):
    """'SUSE Security Update SUSE-SU-2026:1-1 vom 2026-11-27'
    -> 'SUSE Security Update'"""

    text = _REFERENCE_DATE.sub("", summary).strip()
    previous = None

    while text != previous:
        previous = text
        text = _REFERENCE_ID.sub("", text).strip()

    return text or summary


def format_references(references, max_references=None):
    """Klartext-URLs, damit die Links beim Kopieren ins Ticketsystem erhalten bleiben.

    Bei mehr als ``max_references`` Referenzen werden gleichartige Meldungen
    gruppiert: Anzahl plus die neuesten Einträge. Einzelne Referenzen (z. B.
    PoC, Blogbeitrag) bleiben vollständig erhalten."""

    if not references:
        return NOT_SPECIFIED

    if not max_references or len(references) <= max_references:
        return "\n".join(_reference_line(reference) for reference in references)

    groups = {}

    for index, reference in enumerate(references):
        groups.setdefault(reference_group(reference.summary), []).append((index, reference))

    def newest_first(item):
        index, reference = item
        match = _REFERENCE_DATE.search(reference.summary)
        return (match.group(1) if match else "", index)

    singles = []
    grouped = []

    for name, items in groups.items():
        if len(items) <= REFERENCE_GROUP_SHOW:
            singles.extend(items)
        else:
            grouped.append((name, sorted(items, key=newest_first, reverse=True)))

    lines = [
        f"{len(references)} Referenzen, gleichartige Meldungen sind zusammengefasst. "
        "Die vollständige Liste enthält die Quelle (WID-Meldung)."
    ]
    lines.extend(_reference_line(reference) for _, reference in sorted(singles, key=lambda i: i[0]))

    for name, items in sorted(grouped, key=lambda group: -len(group[1])):
        lines.append(
            f"* {name}: {len(items)} Meldungen, die neuesten {REFERENCE_GROUP_SHOW}:"
        )
        lines.extend(
            f"  {reference.summary}\n  {reference.url}"
            for _, reference in items[:REFERENCE_GROUP_SHOW]
        )

    return "\n".join(lines)


_EXPLOIT_REFERENCE = re.compile(r"^\s*poc\b|\bexploit", re.IGNORECASE)


def exploit_reference_cves(advisory):
    """CVEs, zu denen die BSI-Meldung eine PoC- oder Exploit-Referenz nennt."""

    cves = []

    for reference in advisory.references:
        if _EXPLOIT_REFERENCE.search(reference.summary):
            for match in CVE_PATTERN.finditer(f"{reference.summary} {reference.url}"):
                cves.append(match.group(0).upper())

    return unique_values(cves)


def highlight_cves(advisory, enrichment, limit=HIGHLIGHT_CVES):
    """Die wichtigsten CVEs einer großen Meldung, mit Begründung.

    Reihenfolge: CISA KEV, CISA-SSVC „active“, „poc“, PoC/Exploit-Referenz
    in der BSI-Meldung, die CVE mit dem angezeigten CVSS-Wert, dann höchster
    EPSS-Wert, zuletzt die Reihenfolge der Meldung.
    Ergebnis: [(CVE, Begründung|None)]."""

    reasons = {}

    def add(cve, reason):
        if cve in advisory.cves and cve not in reasons and len(reasons) < limit:
            reasons[cve] = reason

    for entry in enrichment.kev.entries:
        add(entry.cve, "CISA KEV")

    ssvc = dict(ssvc_entries(advisory, enrichment.records))

    for level, label in (("active", "CISA: aktiv ausgenutzt"), ("poc", "CISA: Proof of Concept")):
        for cve, value in ssvc.items():
            if value == level:
                add(cve, label)

    for cve in exploit_reference_cves(advisory):
        add(cve, "PoC/Exploit in den Referenzen")

    cvss = effective_cvss(advisory, enrichment)

    if cvss.cve and cvss.score is not None:
        add(cvss.cve, f"höchster CVSS-Wert {cvss.score:.1f}")

    epss = {score.cve: score.epss for score in enrichment.epss.scores}

    for cve in sorted(epss, key=lambda c: -epss[c]):
        add(cve, f"EPSS {epss_percent(epss[cve])}")

    for cve in advisory.cves:
        add(cve, None)

    result = []

    for cve, reason in reasons.items():
        # Bei KEV-/SSVC-Treffern den EPSS-Wert zusätzlich nennen.
        if reason and not reason.startswith("EPSS") and cve in epss:
            reason = f"{reason}, EPSS {epss_percent(epss[cve])}"

        result.append((cve, reason))

    return result


def format_cve_list(advisory, enrichment, max_cves=None):
    note = records_limit_note(enrichment.records)

    if not max_cves or len(advisory.cves) <= max_cves:
        text = format_list(advisory.cves)
        return f"{text}\n{note}" if note else text

    highlighted = highlight_cves(advisory, enrichment)
    prioritized = any(reason for _, reason in highlighted)
    selection = (
        f"Hervorgehoben sind die {len(highlighted)} wichtigsten "
        "(nach CISA KEV, CISA-Einschätzung, PoC-Referenzen, CVSS und EPSS):"
        if prioritized
        else f"Aufgeführt sind die ersten {len(highlighted)}:"
    )
    lines = [f"{len(advisory.cves)} CVEs. {selection}"]
    lines.extend(
        f"* {cve} ({reason})" if reason else f"* {cve}" for cve, reason in highlighted
    )
    lines.append(
        f"Die übrigen {len(advisory.cves) - len(highlighted)} CVEs enthält die "
        "Quelle (WID-Meldung)."
    )

    if note:
        lines.append(note)

    return "\n".join(lines)


def format_tenable_links(cves, base_url):
    links = [
        f"{base_url}{cve.strip().upper()}"
        for cve in unique_values(cves)
        if is_valid_cve(cve)
    ]

    return "\n".join(links) if links else NOT_SPECIFIED


def build_prerequisites(cvss, attack_text=""):
    """Angriffsvoraussetzungen aus BSI-Angriffsbeschreibung und CVSS-Vektor.

    Das BSI-Angreifermodell („Ein entfernter, anonymer Angreifer …“) gilt für
    die gesamte Meldung und ist Primärquelle für Remote/Lokal, Authentisierung
    und Angreiferposition. Der CVSS-Vektor (eine einzelne Schwachstelle)
    liefert Benutzerinteraktion, Berechtigungen und Komplexität sowie die
    Werte, zu denen das BSI nichts sagt.

    Ergebnis: (Prerequisites ohne Quellenangabe, {Feld: "BSI"|"CVSS"},
    Herkunftstext oder None)."""

    from_cvss = derive_prerequisites(cvss.vector) or Prerequisites()
    attacker = parse_attacker(attack_text)
    values = dict(from_cvss.__dict__)
    sources = {name: "CVSS" for name, value in values.items() if value}

    if attacker.known_position:
        if attacker.remote:
            values.update(remote="Ja (über das Netzwerk)",
                          local="Nicht erforderlich (remote ausnutzbar)",
                          attacker_position="Netzwerk")
        elif attacker.adjacent:
            values.update(remote="Ja (nur aus dem angrenzenden Netz)",
                          local="Nicht erforderlich (aus dem angrenzenden Netz ausnutzbar)",
                          attacker_position="Angrenzendes Netz")
        elif attacker.local:
            values.update(remote="Nein", local="Ja", attacker_position="Lokal")
        else:
            values.update(remote="Nein", local="Ja (physischer Zugriff erforderlich)",
                          attacker_position="Physisch")

        sources.update(remote="BSI", local="BSI", attacker_position="BSI")

    if attacker.known_authentication:
        if attacker.anonymous and attacker.authenticated:
            values["authentication"] = "Nein (für mindestens eine Schwachstelle)"
        elif attacker.anonymous:
            values["authentication"] = "Nein"
        else:
            values["authentication"] = "Ja"

        sources["authentication"] = "BSI"

    prerequisites = Prerequisites(**values)
    lines = []

    if attacker.known_position or attacker.known_authentication:
        quoted = "“, „".join(attacker.descriptions)
        lines.append(f"[BSI] = BSI-Angriffsbeschreibung („{quoted} Angreifer“), gilt für die gesamte Meldung.")

    if "CVSS" in sources.values():
        line = f"[CVSS] = CVSS-Vektor {cvss.vector}"

        if cvss.source:
            line += f" (Quelle: CVE-Datensatz, {cvss.source})"

        if cvss.cve:
            line += f" von {cvss.cve}"

        line += "; gilt nur für diese Schwachstelle."
        lines.append(line)

    lines.extend(_prerequisite_conflicts(attacker, cvss))

    return prerequisites, sources, "\n".join(lines) if lines else None


def _prerequisite_conflicts(attacker, cvss):
    """Widersprüche zwischen BSI-Angreifermodell und CVSS-Vektor benennen."""

    version, metrics = parse_vector(cvss.vector)

    if version is None:
        return []

    notes = []
    av = metrics.get("AV")
    which = f"CVSS-Vektor von {cvss.cve}" if cvss.cve else "CVSS-Vektor"

    only_local = attacker.local and not (attacker.remote or attacker.adjacent)
    if only_local and av in ("N", "A"):
        notes.append(f"Achtung: Das BSI nennt nur lokale Angreifer, der {which} weist AV:{av} aus.")
    if attacker.remote and not attacker.local and av in ("L", "P"):
        notes.append(f"Achtung: Das BSI nennt entfernte Angreifer, der {which} weist AV:{av} aus.")

    no_auth = metrics.get("PR") == "N" or metrics.get("Au") == "N"  # CVSS 3/4 bzw. 2
    if attacker.authenticated and not attacker.anonymous and no_auth:
        notes.append(
            f"Achtung: Das BSI nennt nur authentisierte Angreifer, der {which} "
            "erfordert keine Authentisierung."
        )

    return notes


def tagged_prerequisites(prerequisites, sources):
    """Werte mit Quellenkennung [BSI]/[CVSS] für das Ticket."""

    return Prerequisites(**{
        name: f"{value} [{sources[name]}]" if value else None
        for name, value in prerequisites.__dict__.items()
    })


def format_kev(kev):
    """KEV-Teil von „Bekannte aktive Ausnutzung“ oder None."""

    if kev.status in ("disabled", "no_cves"):
        return None

    if kev.status == "unavailable":
        return f"{NOT_SPECIFIED} (der CISA-KEV-Katalog konnte nicht abgefragt werden)"

    stand = f" (Stand {kev.catalog_version})" if kev.catalog_version else ""

    if kev.status == "none":
        return (
            f"Keine der genannten CVEs ist im CISA-KEV-Katalog gelistet{stand}. "
            "Eine Ausnutzung ist damit nicht ausgeschlossen."
        )

    lines = [f"Ja, laut CISA-KEV-Katalog{stand}:"]

    for entry in kev.entries:
        ransomware = RANSOMWARE.get(entry.ransomware.casefold(), NOT_SPECIFIED.lower())
        added = entry.date_added or NOT_SPECIFIED.lower()
        lines.append(
            f"* {entry.cve}: aufgenommen am {added}, "
            f"Nutzung durch Ransomware {ransomware}\n"
            f"  {KEV_CVE_URL.format(cve=entry.cve)}"
        )

    return "\n".join(lines)


def ssvc_entries(advisory, records):
    """[(CVE, SSVC-Wert)] in CVE-Reihenfolge der Meldung."""

    return [
        (cve, records.records[cve].ssvc_exploitation)
        for cve in advisory.cves
        if cve in records.records and records.records[cve].ssvc_exploitation
    ]


def format_exploitation(advisory, enrichment):
    """Text für „Bekannte aktive Ausnutzung“ aus KEV und CISA-SSVC."""

    parts = []
    kev_text = format_kev(enrichment.kev)

    if kev_text:
        parts.append(kev_text)

    ssvc = ssvc_entries(advisory, enrichment.records)

    if ssvc:
        lines = ["Einschätzung von CISA (SSVC, aus dem CVE-Datensatz):"]

        for level in ("active", "poc", "none"):
            cves = [cve for cve, value in ssvc if value == level]

            if level == "none" and len(cves) > SSVC_NONE_MAX_LINES:
                lines.append(f"* {len(cves)} CVEs: {SSVC_EXPLOITATION[level]}")
            else:
                lines.extend(f"* {cve}: {SSVC_EXPLOITATION[level]}" for cve in cves)

        parts.append("\n".join(lines))

    return "\n\n".join(parts) if parts else NOT_SPECIFIED


def _percent(value, digits):
    """0.74315 -> '74,32 %' (kaufmännisch gerundet, deutsches Komma)."""

    exponent = Decimal(1).scaleb(-digits)
    rounded = (Decimal(str(value)) * 100).quantize(exponent, rounding=ROUND_HALF_UP)

    return f"{rounded}".replace(".", ",") + " %"


# Einstufung der EPSS-Wahrscheinlichkeit. FIRST definiert keine offiziellen
# Stufen; 10 % ist ein gängiger Schwellenwert für „vorrangig behandeln“.
EPSS_LEVELS = ((0.10, "hoch"), (0.01, "erhöht"), (0.0, "gering"))


def epss_level(value):
    """Stufe passend zum angezeigten Wert (auf 0,1 Prozentpunkte gerundet)."""

    shown = Decimal(str(value)).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)

    return next(label for threshold, label in EPSS_LEVELS if shown >= Decimal(str(threshold)))


def epss_percent(value):
    """0.00926 -> '0,9 %', sehr kleine Werte -> 'unter 0,1 %'."""

    return "unter 0,1 %" if value < 0.0005 else _percent(value, 1)


def format_epss(epss, compact=False):
    """Text für den EPSS-Abschnitt oder None, wenn deaktiviert.

    Erste Zeile: Bewertung in Worten anhand des höchsten Werts. Darunter
    (nicht in der kompakten Darstellung) die Werte je CVE."""

    if epss.status == "disabled":
        return None

    if epss.status == "no_cves":
        return NOT_SPECIFIED

    if epss.status == "unavailable":
        return f"{NOT_SPECIFIED} (FIRST EPSS konnte nicht abgefragt werden)"

    if epss.status == "none":
        return f"{NOT_SPECIFIED} (für die genannten CVEs liegen keine EPSS-Werte vor)"

    ranked = sorted(epss.scores, key=lambda score: score.epss, reverse=True)
    top = ranked[0]
    dates = unique_values(score.date for score in epss.scores)
    lines = [
        f"{epss_level(top.epss).capitalize()} – höchster Wert {epss_percent(top.epss)} "
        f"({top.cve})"
    ]

    if not compact and len(ranked) > 1:
        lines.extend(
            f"* {score.cve}: {epss_percent(score.epss)} ({epss_level(score.epss)})"
            for score in ranked[:EPSS_MAX_LINES]
        )

        if len(ranked) > EPSS_MAX_LINES:
            lines.append(f"* {len(ranked) - EPSS_MAX_LINES} weitere mit niedrigeren Werten")

    stand = f", Stand {dates[0]}" if len(dates) == 1 else ""
    lines.append(
        "Wahrscheinlichkeit, dass eine Lücke in den nächsten 30 Tagen angegriffen "
        f"wird (FIRST EPSS{stand}). Hoch ab 10 %, erhöht ab 1 %."
    )

    return "\n".join(lines)


def merge_cwes(advisory, enrichment):
    """CWE-Angaben aus BSI-CSAF, CVE.org und CISA KEV zusammenführen.

    Ergebnis: [(CWE-ID, Name, [CVEs])] in Reihenfolge des ersten Auftretens.
    Der Name stammt aus der ersten Quelle, die einen liefert (BSI vor CVE.org);
    KEV liefert nur IDs."""

    candidates = list(advisory.cwes)

    for cve in advisory.cves:
        record = enrichment.records.records.get(cve)

        if record:
            candidates.extend(record.cwes)

    for entry in enrichment.kev.entries:
        candidates.extend(Cwe(cwe, "", entry.cve, "CISA KEV") for cwe in entry.cwes)

    merged = {}

    for cwe in candidates:
        item = merged.setdefault(cwe.id, {"name": "", "cves": []})

        if not item["name"] and cwe.name:
            item["name"] = cwe.name

        if cwe.cve and cwe.cve not in item["cves"]:
            item["cves"].append(cwe.cve)

    return [(cwe_id, item["name"], item["cves"]) for cwe_id, item in merged.items()]


def format_cwes(advisory, enrichment):
    merged = merge_cwes(advisory, enrichment)
    lines = []

    for cwe_id, name, cves in merged:
        label = f"{cwe_id}: {name}" if name else cwe_id
        suffix = f" ({', '.join(cves)})" if cves and len(advisory.cves) > 1 else ""
        lines.append(f"* {label}{suffix}")

    if not lines:
        lines.append(NOT_SPECIFIED)

    return "\n".join(lines)


def records_limit_note(records):
    """Hinweis, falls nicht alle CVE-Datensätze abgefragt wurden."""

    if records.status != "ok" or records.queried >= records.total:
        return None

    selection = (
        "die mit den höchsten EPSS-Werten" if records.by_epss else "die ersten"
    )

    return (
        f"CWE-, CVSS- und CISA-Angaben aus CVE.org beruhen auf {records.queried} "
        f"von {records.total} CVEs ({selection})."
    )


# ---------------------------------------------------------------------------
# Einschätzung: auf einen Blick, ob es Hinweise auf Ausnutzung gibt
# ---------------------------------------------------------------------------

ASSESSMENT_LABELS = {
    "urgent": "DRINGEND – aktive Ausnutzung bekannt",
    # ERHÖHT wird nach Grund beschriftet: Ein öffentlicher PoC macht einen
    # Angriff leichter, sagt aber nichts über die Wahrscheinlichkeit – die
    # misst EPSS.
    "elevated_epss": "ERHÖHT – Angriff wahrscheinlich",
    "elevated_poc": "ERHÖHT – Exploit-Code öffentlich",
    "normal": "NORMAL – kein Hinweis auf Ausnutzung",
    "unknown": "NICHT BEWERTET – keine Quelle zur Ausnutzung verfügbar",
}

ASSESSMENT_MAX_CVES = 3  # je Begründung genannte CVEs


@dataclass(frozen=True)
class Assessment:
    level: str  # urgent | elevated | normal | unknown
    reasons: list = field(default_factory=list)
    caveats: list = field(default_factory=list)
    label_key: str = ""

    @property
    def label(self):
        return ASSESSMENT_LABELS[self.label_key or self.level]


def _cve_list(cves):
    shown = ", ".join(cves[:ASSESSMENT_MAX_CVES])
    more = len(cves) - ASSESSMENT_MAX_CVES
    return f"{shown} und {more} weitere" if more > 0 else shown


def assess(advisory, enrichment):
    """Leitet die Einschätzung aus KEV, CISA-SSVC, PoC-Referenzen und EPSS ab.

    DRINGEND: CISA KEV oder CISA-SSVC „active“.
    ERHÖHT:   EPSS hoch („Angriff wahrscheinlich“) oder CISA-SSVC „poc“ bzw.
              PoC/Exploit-Referenz der BSI („Exploit-Code öffentlich“).
    NORMAL:   nichts davon (mit Hinweisen, was nicht geprüft werden konnte)."""

    kev, epss, records = enrichment.kev, enrichment.epss, enrichment.records
    ssvc = ssvc_entries(advisory, records)
    urgent, elevated, caveats = [], [], []

    kev_cves = [entry.cve for entry in kev.entries]
    if kev_cves:
        urgent.append(f"CISA KEV: {_cve_list(kev_cves)}")

    active = [cve for cve, value in ssvc if value == "active"]
    if active:
        urgent.append(f"CISA-Einschätzung „aktiv ausgenutzt“: {_cve_list(active)}")

    poc = [cve for cve, value in ssvc if value == "poc"]
    if poc:
        elevated.append(f"CISA-Einschätzung „Proof of Concept“: {_cve_list(poc)}")

    exploit_refs = exploit_reference_cves(advisory)
    if exploit_refs:
        elevated.append(f"PoC/Exploit in der BSI-Meldung: {_cve_list(exploit_refs)}")

    ranked = sorted(epss.scores, key=lambda score: score.epss, reverse=True)
    high = [score for score in ranked if epss_level(score.epss) == "hoch"]
    if high:
        elevated.append(
            "EPSS hoch: "
            + _cve_list([f"{score.cve} ({epss_percent(score.epss)})" for score in high])
        )

    # Was konnte nicht (vollständig) geprüft werden?
    if advisory.cves:
        if kev.status in ("disabled", "unavailable"):
            caveats.append("CISA KEV nicht geprüft")
        if records.status in ("disabled", "unavailable"):
            caveats.append("CISA-Einschätzung nicht geprüft")
        elif records.queried < records.total:
            caveats.append(
                f"CISA-Einschätzung nur für {records.queried} von {records.total} CVEs geprüft"
            )
        if epss.status in ("disabled", "unavailable"):
            caveats.append("EPSS nicht geprüft")

    if urgent:
        return Assessment("urgent", urgent + elevated, caveats)

    if elevated:
        if high:
            return Assessment("elevated", elevated, caveats, "elevated_epss")

        # Nur PoC-Hinweise: EPSS als Gegensignal mitnennen, damit kein
        # scheinbarer Widerspruch zum EPSS-Abschnitt entsteht.
        if ranked:
            top = ranked[0]
            elevated.append(
                f"EPSS dagegen {epss_level(top.epss)}: höchster Wert "
                f"{epss_percent(top.epss)} ({top.cve}), also bisher wenig "
                "Angriffsaktivität erwartet"
            )

        return Assessment("elevated", elevated, caveats, "elevated_poc")

    checked = []
    if kev.status == "none":
        checked.append("kein Eintrag im CISA-KEV-Katalog")
    if ranked:
        top = ranked[0]
        checked.append(
            f"höchster EPSS-Wert {epss_percent(top.epss)} ({epss_level(top.epss)})"
        )
    if records.status == "ok" and records.records and not ssvc:
        checked.append("keine CISA-Einschätzung vorhanden")
    elif ssvc:
        checked.append("CISA-Einschätzung: keine Ausnutzung bekannt")

    if not checked:
        return Assessment("unknown", [], caveats)

    return Assessment("normal", checked, caveats)


def format_assessment(assessment):
    lines = [assessment.label]
    lines.extend(f"* {reason}" for reason in assessment.reasons)

    if assessment.caveats:
        lines.append(f"Achtung: {', '.join(assessment.caveats)}.")

    return "\n".join(lines)


def resolve_severity(advisory, cvss):
    """BSI-Einstufung hat Vorrang, sonst Ableitung aus CVSS."""

    return advisory.severity or severity_from_cvss(cvss.score)


def _summarize_kev(kev):
    if kev.status in ("disabled", "no_cves"):
        return None

    return {
        "status": kev.status,
        "catalogVersion": kev.catalog_version,
        "cves": [entry.cve for entry in kev.entries],
        "ransomware": any(e.ransomware.casefold() == "known" for e in kev.entries),
    }


def _summarize_epss(epss):
    if epss.status in ("disabled", "no_cves"):
        return None

    summary = {"status": epss.status}

    if epss.scores:
        top = max(epss.scores, key=lambda score: score.epss)
        summary.update(
            max=top.epss, maxCve=top.cve, percentile=top.percentile,
            level=epss_level(top.epss), text=epss_percent(top.epss),
        )

    return summary


def _summarize_assessment(assessment):
    return {
        "level": assessment.level,
        "label": assessment.label,
        "reasons": assessment.reasons,
        "caveats": assessment.caveats,
    }


def build_summary(advisory, enrichment=None):
    """Strukturierte Kurzfassung für die Oberfläche."""

    enrichment = enrichment or Enrichment()
    cvss = effective_cvss(advisory, enrichment)

    return {
        "title": clean_title(advisory.title),
        "severity": resolve_severity(advisory, cvss) or NOT_SPECIFIED,
        "cvss": format_cvss(CvssInfo(cvss.score, cvss.version)),
        "cvssSource": cvss.source,
        "cves": advisory.cves,
        "vendors": advisory.vendors,
        "affectedProducts": advisory.affected_products,
        "fixedProducts": advisory.fixed_products,
        "referenceCount": len(advisory.references),
        "attack": build_prerequisites(cvss, advisory.attack)[0].short(),
        "cwes": [
            {"id": cwe_id, "name": name}
            for cwe_id, name, _ in merge_cwes(advisory, enrichment)
        ],
        "exploitation": _summarize_kev(enrichment.kev),
        "ssvc": [
            {"cve": cve, "value": value}
            for cve, value in ssvc_entries(advisory, enrichment.records)
        ],
        "epss": _summarize_epss(enrichment.epss),
        # Reihenfolge wie im Ticket: wichtigste CVEs zuerst
        "highlighted": [cve for cve, _ in highlight_cves(advisory, enrichment)],
        "assessment": _summarize_assessment(assess(advisory, enrichment)),
    }


def render_ticket(advisory, source_url, tenable_cve_url="", enrichment=None,
                  max_cves=None, max_references=None):
    """``max_cves``/``max_references``: ab dieser Anzahl kompakte Darstellung."""

    enrichment = enrichment or Enrichment()
    cvss = effective_cvss(advisory, enrichment)
    prerequisites, sources, prerequisites_source = build_prerequisites(cvss, advisory.attack)
    compact = bool(max_cves) and len(advisory.cves) > max_cves
    tenable_cves = (
        [cve for cve, _ in highlight_cves(advisory, enrichment)] if compact else advisory.cves
    )

    return _env.get_template("ticket.txt").render(
        title=clean_title(advisory.title),
        assessment=format_assessment(assess(advisory, enrichment)),
        short_description=build_short_description(advisory.attack),
        product_description=advisory.product_description or NOT_SPECIFIED,
        attack=advisory.attack or NOT_SPECIFIED,
        vendors=", ".join(advisory.vendors) or NOT_SPECIFIED,
        affected_products=format_list(advisory.affected_products),
        operating_systems=format_operating_systems(advisory.operating_systems),
        fixed_products=format_list(advisory.fixed_products),
        cves=format_cve_list(advisory, enrichment, max_cves),
        cwes=format_cwes(advisory, enrichment),
        severity=resolve_severity(advisory, cvss) or NOT_SPECIFIED,
        cvss=format_cvss(cvss),
        epss=format_epss(enrichment.epss, compact=compact),
        technical_description=build_technical_description(advisory.vulnerability_notes),
        possible_impacts=build_possible_impacts(advisory.impact, advisory.attack),
        prerequisites=tagged_prerequisites(prerequisites, sources),
        prerequisites_source=prerequisites_source,
        exploitation=format_exploitation(advisory, enrichment),
        remediations=format_list(advisory.remediations),
        references=format_references(advisory.references, max_references),
        source_url=source_url,
        tenable_links=(
            format_tenable_links(tenable_cves, tenable_cve_url)
            + (
                f"\nLinks nur für die {len(tenable_cves)} hervorgehobenen CVEs."
                if compact
                else ""
            )
            if tenable_cve_url
            else None
        ),
    ).strip()
