import json
from pathlib import Path
from unittest import mock

import pytest
import requests

from conftest import offline_settings
from wid_ticket import create_app
from wid_ticket.csaf import Advisory, CvssInfo, Cwe
from wid_ticket.enrichment import (
    CveRecordClient,
    CveRecord,
    Enricher,
    Enrichment,
    EpssClient,
    EpssResult,
    EpssScore,
    RecordsResult,
    parse_cve_record,
    parse_epss,
)
from wid_ticket.kev import KevEntry, KevResult
from wid_ticket.ticket import (
    effective_cvss,
    format_cvss,
    format_cwes,
    format_epss,
    format_exploitation,
)

EXTERNAL = Path(__file__).parent / "fixtures" / "external"
PORTAL = "https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-{}"


def load(name):
    return json.loads((EXTERNAL / name).read_text(encoding="utf-8"))


# --- Parser mit echten API-Antworten -------------------------------------------


def test_parse_epss_real_response():
    scores = parse_epss(load("epss.json"))
    top = scores["CVE-2026-97229"]
    assert top.epss == pytest.approx(0.74315)
    assert top.percentile == pytest.approx(0.99641)
    assert top.date == "2026-11-26"


def test_parse_cve_record_with_ssvc_and_cvss():
    record = parse_cve_record(load("CVE-2026-97229.json"), "CVE-2026-97229")
    assert record.ssvc_exploitation == "active"
    assert [(c.id, c.name, c.source) for c in record.cwes] == [
        ("CWE-190", "Integer Overflow or Wraparound", "GitLab")
    ]
    assert [(s.score, s.version, s.source) for s in record.scores] == [(10.0, "3.1", "GitLab")]
    assert record.scores[0].vector.startswith("CVSS:3.1/AV:N/AC:L/PR:N/UI:N")


def test_parse_cve_record_strips_cwe_prefix_with_space():
    record = parse_cve_record(load("CVE-2025-22247.json"), "CVE-2025-22247")
    assert record.cwes[0].name == "Improper Link Resolution Before File Access ('Link Following')"
    assert record.ssvc_exploitation == "none"


@pytest.mark.parametrize("data", [None, [], {}, {"cveMetadata": {"state": "REJECTED"}}])
def test_parse_cve_record_ignores_unusable(data):
    assert parse_cve_record(data, "CVE-2024-1") is None


@pytest.mark.parametrize("data", [None, {"data": "x"}])
def test_parse_epss_rejects_bad_format(data):
    with pytest.raises(ValueError):
        parse_epss(data)


# --- Clients: Cache, Begrenzung, Fehler ----------------------------------------


def fake_response(payload, status=200):
    response = mock.Mock(status_code=status)
    response.json.return_value = payload
    response.raise_for_status.side_effect = (
        requests.exceptions.HTTPError(response=response) if status >= 400 else None
    )
    return response


def test_epss_client_caches_and_handles_failure():
    client = EpssClient("https://epss.invalid")

    with mock.patch("wid_ticket.enrichment.requests.get", return_value=fake_response(load("epss.json"))) as get:
        first = client.lookup(["CVE-2026-97229", "CVE-2099-0001"])
        second = client.lookup(["CVE-2026-97229", "CVE-2099-0001"])

    assert get.call_count == 1  # zweiter Aufruf komplett aus dem Cache
    assert first.status == second.status == "ok"
    assert [s.cve for s in first.scores] == ["CVE-2026-97229"]

    failing = EpssClient("https://epss.invalid")
    with mock.patch("wid_ticket.enrichment.requests.get", side_effect=requests.exceptions.ConnectionError()):
        assert failing.lookup(["CVE-2026-97229"]).status == "unavailable"


def test_cve_record_client_limit_404_and_errors():
    client = CveRecordClient("https://cve.invalid/api/cve", max_cves=3)
    record = load("CVE-2026-97229.json")

    def fake_get(url, timeout):
        cve = url.rsplit("/", 1)[1]
        if cve == "CVE-2026-97229":
            return fake_response(record)
        if cve == "CVE-2024-0404":
            return fake_response({}, status=404)
        raise requests.exceptions.ConnectionError()

    with mock.patch.object(client._session, "get", side_effect=fake_get) as get:
        result = client.lookup(["CVE-2026-97229", "CVE-2024-0404", "CVE-2024-0500", "CVE-2024-0600"])

    assert get.call_count == 3  # Begrenzung greift
    assert result.status == "ok"
    assert list(result.records) == ["CVE-2026-97229"]
    assert (result.queried, result.total, result.failed) == (3, 4, 1)


def test_cve_record_client_all_failed_is_unavailable():
    client = CveRecordClient("https://cve.invalid/api/cve/")
    with mock.patch.object(client._session, "get", side_effect=requests.exceptions.Timeout()):
        assert client.lookup(["CVE-2024-1"]).status == "unavailable"


def test_enricher_survives_crashing_source():
    broken = mock.Mock()
    broken.lookup.side_effect = RuntimeError("boom")
    result = Enricher(epss=broken).enrich(["CVE-2024-1"])
    assert result.epss.status == "unavailable"
    assert result.kev.status == "disabled"


# --- Ticket-Formatierung --------------------------------------------------------


def records_for(*names):
    records = {}
    for name in names:
        cve = name.removesuffix(".json")
        records[cve] = parse_cve_record(load(name), cve)
    return RecordsResult("ok", records, len(records), len(records))


def test_cvss_fallback_only_without_bsi_value():
    enrichment = Enrichment(records=records_for("CVE-2026-97229.json"))
    advisory = Advisory(cves=["CVE-2026-97229"])

    cvss = effective_cvss(advisory, enrichment)
    assert (cvss.score, cvss.source, cvss.cve) == (10.0, "GitLab", "CVE-2026-97229")
    assert format_cvss(cvss) == (
        "10.0 (CVSS 3.1) laut CVE-Datensatz zu CVE-2026-97229 (Quelle: GitLab). "
        "Das BSI gibt keinen CVSS-Wert an."
    )

    bsi = Advisory(cves=["CVE-2026-97229"], cvss=CvssInfo(5.0, "3.1"))
    assert effective_cvss(bsi, enrichment).score == 5.0


def test_cwes_merged_from_all_sources():
    kev = KevResult("listed", "x", [KevEntry("CVE-2026-97229", "2026-10-29", "Unknown", "", ("CWE-190", "CWE-20"))])
    advisory = Advisory(
        cves=["CVE-2026-97229", "CVE-2025-22247"],
        cwes=[Cwe("CWE-190", "", "CVE-2026-97229")],  # BSI ohne Namen
    )
    enrichment = Enrichment(kev=kev, records=records_for("CVE-2026-97229.json", "CVE-2025-22247.json"))

    assert format_cwes(advisory, enrichment) == (
        "* CWE-190: Integer Overflow or Wraparound (CVE-2026-97229)\n"
        "* CWE-59: Improper Link Resolution Before File Access ('Link Following') (CVE-2025-22247)\n"
        "* CWE-20 (CVE-2026-97229)"
    )


def test_records_limit_note_appears_once_under_cve_list():
    from wid_ticket.ticket import format_cve_list

    enrichment = Enrichment(records=RecordsResult("ok", {}, queried=30, total=120))
    advisory = Advisory(cves=["CVE-2024-1"])
    note = "CWE-, CVSS- und CISA-Angaben aus CVE.org beruhen auf 30 von 120 CVEs (die ersten)."

    assert format_cwes(advisory, enrichment) == "Nicht angegeben"
    assert format_cve_list(advisory, enrichment) == f"* CVE-2024-1\n{note}"


def test_compact_epss_and_cvss_cve_highlighted():
    from wid_ticket.csaf import CvssScore
    from wid_ticket.ticket import highlight_cves

    scores = [EpssScore("CVE-2024-0002", 0.5, 0.9, "d"), EpssScore("CVE-2024-0003", 0.1, 0.5, "d")]
    assert format_epss(EpssResult("ok", scores), compact=True) == (
        "Hoch – höchster Wert 50,0 % (CVE-2024-0002)\n"
        "Wahrscheinlichkeit, dass eine Lücke in den nächsten 30 Tagen angegriffen "
        "wird (FIRST EPSS, Stand d). Hoch ab 10 %, erhöht ab 1 %."
    )

    record = CveRecord("CVE-2024-0009", scores=(CvssScore(10.0, "3.1", None, "CVE-2024-0009", "Linux"),))
    enrichment = Enrichment(
        epss=EpssResult("ok", scores),
        records=RecordsResult("ok", {"CVE-2024-0009": record}, 1, 1),
    )
    advisory = Advisory(cves=[f"CVE-2024-{i:04d}" for i in range(1, 11)])
    assert highlight_cves(advisory, enrichment, limit=2) == [
        ("CVE-2024-0009", "höchster CVSS-Wert 10.0"),
        ("CVE-2024-0002", "EPSS 50,0 %"),
    ]


def test_epss_texts():
    scores = list(parse_epss(load("epss.json")).values())[:1]
    assert format_epss(EpssResult("disabled")) is None
    assert "nicht abgefragt" in format_epss(EpssResult("unavailable"))
    assert format_epss(EpssResult("ok", scores)) == (
        "Hoch – höchster Wert 74,3 % (CVE-2026-97229)\n"
        "Wahrscheinlichkeit, dass eine Lücke in den nächsten 30 Tagen angegriffen "
        "wird (FIRST EPSS, Stand 2026-11-26). Hoch ab 10 %, erhöht ab 1 %."
    )


def test_exploitation_combines_kev_and_ssvc():
    advisory = Advisory(cves=["CVE-2026-97229", "CVE-2025-22247"])
    enrichment = Enrichment(
        kev=KevResult("none", "2026.11.25"),
        records=records_for("CVE-2026-97229.json", "CVE-2025-22247.json"),
    )
    text = format_exploitation(advisory, enrichment)
    assert text.startswith("Keine der genannten CVEs ist im CISA-KEV-Katalog gelistet")
    assert text.endswith(
        "Einschätzung von CISA (SSVC, aus dem CVE-Datensatz):\n"
        "* CVE-2026-97229: aktiv ausgenutzt\n"
        "* CVE-2025-22247: keine Ausnutzung bekannt"
    )


# --- Ende-zu-Ende über die Route ----------------------------------------------


class StaticEnricher:
    def __init__(self, enrichment):
        self.enrichment = enrichment

    def enrich(self, cves):
        return self.enrichment


def test_route_with_full_enrichment():
    csaf = json.loads((Path(__file__).parent / "fixtures" / "2025-1000.json").read_text(encoding="utf-8"))
    enrichment = Enrichment(
        kev=KevResult("none", "2026.11.25"),
        epss=EpssResult("ok", [parse_epss(load("epss.json"))["CVE-2025-22247"]]),
        records=records_for("CVE-2025-22247.json"),
    )
    client = create_app(offline_settings(), enricher=StaticEnricher(enrichment)).test_client()

    with mock.patch("wid_ticket.csaf.requests.get", return_value=fake_response(csaf)):
        body = client.post("/generate", json={"widUrl": PORTAL.format("2025-1000")}).get_json()

    ticket = body["ticket"]
    assert "CVSS\n6.1 (CVSS 3.1) laut CVE-Datensatz zu CVE-2025-22247 (Quelle: vmware)." in ticket
    assert "EPSS\nGering – höchster Wert 0,3 % (CVE-2025-22247)\n" in ticket
    assert "Schwachstellentyp (CWE)\n* CWE-59: Improper Link Resolution" in ticket
    assert "Lokaler Angriff:\nJa [BSI]\n" in ticket  # BSI: „Ein lokaler Angreifer“
    assert "Benutzerinteraktion erforderlich:\nNein [CVSS]\n" in ticket
    assert "(Quelle: CVE-Datensatz, vmware) von CVE-2025-22247" in ticket
    assert body["summary"]["cvssSource"] == "vmware"
    assert body["summary"]["severity"] == "mittel"  # BSI-Einstufung bleibt maßgeblich
    assert body["summary"]["epss"]["maxCve"] == "CVE-2025-22247"
    assert body["summary"]["ssvc"] == [{"cve": "CVE-2025-22247", "value": "none"}]


def test_enricher_prioritizes_cve_lookups_by_epss():
    cves = [f"CVE-2024-{i:04d}" for i in range(1, 6)]
    epss = mock.Mock()
    epss.lookup.return_value = EpssResult(
        "ok", [EpssScore("CVE-2024-0004", 0.9, 0.99, "d"), EpssScore("CVE-2024-0002", 0.5, 0.9, "d")]
    )
    records = CveRecordClient("https://cve.invalid/", max_cves=2)
    seen = []

    def fake_fetch(cve):
        seen.append(cve)
        return CveRecord(cve)

    with mock.patch.object(records, "_fetch", side_effect=fake_fetch):
        result = Enricher(epss=epss, cve_records=records).enrich(cves)

    assert sorted(seen) == ["CVE-2024-0002", "CVE-2024-0004"]
    assert result.records.by_epss is True
    assert (result.records.queried, result.records.total) == (2, 5)


def test_epss_is_ranked_and_capped():
    scores = [EpssScore(f"CVE-2024-{i:04d}", i / 100, 0.5, "d") for i in range(1, 13)]
    lines = format_epss(EpssResult("ok", scores)).splitlines()
    assert lines[0] == "Hoch – höchster Wert 12,0 % (CVE-2024-0012)"
    assert lines[1] == "* CVE-2024-0012: 12,0 % (hoch)"
    assert lines[10] == "* CVE-2024-0003: 3,0 % (erhöht)"
    assert lines[11] == "* 2 weitere mit niedrigeren Werten"
    assert len(lines) == 13


def test_ssvc_none_entries_are_grouped():
    cves = [f"CVE-2024-{i:04d}" for i in range(1, 6)]
    records = {cve: CveRecord(cve, ssvc_exploitation="none") for cve in cves}
    records["CVE-2024-0003"] = CveRecord("CVE-2024-0003", ssvc_exploitation="poc")
    text = format_exploitation(
        Advisory(cves=cves), Enrichment(records=RecordsResult("ok", records, 5, 5))
    )
    assert text == (
        "Einschätzung von CISA (SSVC, aus dem CVE-Datensatz):\n"
        "* CVE-2024-0003: Proof of Concept öffentlich verfügbar\n"
        "* 4 CVEs: keine Ausnutzung bekannt"
    )


def test_highlight_priority_kev_then_ssvc_then_epss():
    from wid_ticket.ticket import format_cve_list, highlight_cves

    cves = [f"CVE-2024-{i:04d}" for i in range(1, 31)]
    enrichment = Enrichment(
        kev=KevResult("listed", "v", [KevEntry("CVE-2024-0020", "2024-01-01", "Known", "")]),
        epss=EpssResult("ok", [
            EpssScore("CVE-2024-0030", 0.9, 0.99, "d"),
            EpssScore("CVE-2024-0020", 0.5, 0.95, "d"),
            EpssScore("CVE-2024-0005", 0.1, 0.80, "d"),
        ]),
        records=RecordsResult("ok", {
            "CVE-2024-0010": CveRecord("CVE-2024-0010", ssvc_exploitation="poc"),
            "CVE-2024-0015": CveRecord("CVE-2024-0015", ssvc_exploitation="active"),
        }, 2, 30),
    )
    advisory = Advisory(cves=cves)

    assert highlight_cves(advisory, enrichment, limit=6) == [
        ("CVE-2024-0020", "CISA KEV, EPSS 50,0 %"),
        ("CVE-2024-0015", "CISA: aktiv ausgenutzt"),
        ("CVE-2024-0010", "CISA: Proof of Concept"),
        ("CVE-2024-0030", "EPSS 90,0 %"),
        ("CVE-2024-0005", "EPSS 10,0 %"),
        ("CVE-2024-0001", None),
    ]

    text = format_cve_list(advisory, enrichment, max_cves=25)
    assert text.startswith("30 CVEs. Hervorgehoben sind die 10 wichtigsten")
    assert text.endswith(
        "Die übrigen 20 CVEs enthält die Quelle (WID-Meldung).\n"
        "CWE-, CVSS- und CISA-Angaben aus CVE.org beruhen auf 2 von 30 CVEs (die ersten)."
    )
    assert format_cve_list(advisory, enrichment, max_cves=0).count("\n* ") == 29  # 0 = vollständig


def test_exploit_reference_is_prioritized_after_cisa():
    from wid_ticket.csaf import Reference
    from wid_ticket.ticket import highlight_cves

    advisory = Advisory(
        cves=["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"],
        references=[
            Reference("PoC CVE-2024-0003", "https://github.com/x/poc"),
            Reference("Exploit-DB", "https://www.exploit-db.com/exploits/1?cve=CVE-2024-0002"),
            Reference("Pocket Guide CVE-2024-0001", "https://example.org"),  # kein PoC
        ],
    )
    enrichment = Enrichment(epss=EpssResult("ok", [EpssScore("CVE-2024-0001", 0.9, 0.99, "d")]))

    assert highlight_cves(advisory, enrichment, limit=3) == [
        ("CVE-2024-0003", "PoC/Exploit in den Referenzen"),
        ("CVE-2024-0002", "PoC/Exploit in den Referenzen"),
        ("CVE-2024-0001", "EPSS 90,0 %"),
    ]


@pytest.mark.parametrize("value, level, text", [
    (0.743, "hoch", "74,3 %"), (0.10, "hoch", "10,0 %"), (0.0999, "hoch", "10,0 %"), (0.0994, "erhöht", "9,9 %"),
    (0.00926, "gering", "0,9 %"), (0.0004, "gering", "unter 0,1 %"),
])
def test_epss_level_and_text(value, level, text):
    from wid_ticket.ticket import epss_level, epss_percent
    assert (epss_level(value), epss_percent(value)) == (level, text)
