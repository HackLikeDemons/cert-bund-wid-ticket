from wid_ticket.csaf import Advisory
from wid_ticket.enrichment import CveRecord, Enrichment, EpssResult, EpssScore, RecordsResult
from wid_ticket.kev import KevEntry, KevResult
from wid_ticket.ticket import assess, format_assessment

CVES = ["CVE-2024-0001", "CVE-2024-0002"]


def checked(**kwargs):
    """Enrichment, bei dem alle Quellen erfolgreich geprüft wurden."""
    values = {
        "kev": KevResult("none", "v"),
        "epss": EpssResult("ok", [EpssScore("CVE-2024-0001", 0.009, 0.5, "d")]),
        "records": RecordsResult("ok", {}, 2, 2),
    }
    values.update(kwargs)
    return Enrichment(**values)


def test_urgent_by_kev_and_ssvc():
    enrichment = checked(
        kev=KevResult("listed", "v", [KevEntry("CVE-2024-0002", "2024-01-01", "Known", "")]),
        records=RecordsResult("ok", {"CVE-2024-0001": CveRecord("CVE-2024-0001", ssvc_exploitation="active")}, 2, 2),
    )
    result = assess(Advisory(cves=CVES), enrichment)
    assert result.level == "urgent"
    assert format_assessment(result) == (
        "DRINGEND – aktive Ausnutzung bekannt\n"
        "* CISA KEV: CVE-2024-0002\n"
        "* CISA-Einschätzung „aktiv ausgenutzt“: CVE-2024-0001"
    )


def test_elevated_by_high_epss():
    enrichment = checked(epss=EpssResult("ok", [EpssScore("CVE-2024-0002", 0.25, 0.99, "d")]))
    assert format_assessment(assess(Advisory(cves=CVES), enrichment)) == (
        "ERHÖHT – Angriff wahrscheinlich\n"
        "* EPSS hoch: CVE-2024-0002 (25,0 %)"
    )


def test_normal_lists_what_was_checked_and_caveats():
    enrichment = checked(records=RecordsResult("ok", {}, 30, 850, by_epss=True))
    assert format_assessment(assess(Advisory(cves=CVES), enrichment)) == (
        "NORMAL – kein Hinweis auf Ausnutzung\n"
        "* kein Eintrag im CISA-KEV-Katalog\n"
        "* höchster EPSS-Wert 0,9 % (gering)\n"
        "Achtung: CISA-Einschätzung nur für 30 von 850 CVEs geprüft."
    )


def test_normal_with_unreachable_kev_says_so():
    result = assess(Advisory(cves=CVES), checked(kev=KevResult("unavailable")))
    assert result.level == "normal"
    assert result.caveats == ["CISA KEV nicht geprüft"]


def test_unknown_without_sources():
    result = assess(Advisory(cves=CVES), Enrichment())
    assert result.level == "unknown"
    assert result.caveats == ["CISA KEV nicht geprüft", "CISA-Einschätzung nicht geprüft", "EPSS nicht geprüft"]


def test_many_cves_are_shortened():
    cves = [f"CVE-2024-{i:04d}" for i in range(1, 7)]
    enrichment = checked(kev=KevResult("listed", "v", [KevEntry(c, "", "", "") for c in cves]))
    reason = assess(Advisory(cves=cves), enrichment).reasons[0]
    assert reason == "CISA KEV: CVE-2024-0001, CVE-2024-0002, CVE-2024-0003 und 3 weitere"


def test_poc_with_low_epss_shows_counter_signal():
    from wid_ticket.csaf import Reference

    advisory = Advisory(cves=CVES, references=[Reference("PoC CVE-2024-0002", "https://x/poc")])
    assert format_assessment(assess(advisory, checked())) == (
        "ERHÖHT – Exploit-Code öffentlich\n"
        "* PoC/Exploit in der BSI-Meldung: CVE-2024-0002\n"
        "* EPSS dagegen gering: höchster Wert 0,9 % (CVE-2024-0001), "
        "also bisher wenig Angriffsaktivität erwartet"
    )
