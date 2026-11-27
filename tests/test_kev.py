import json
from pathlib import Path
from unittest import mock

import pytest

from wid_ticket import create_app
from conftest import offline_settings
from wid_ticket.kev import KevCatalog, KevResult, parse_catalog
from wid_ticket.ticket import format_kev

HERE = Path(__file__).parent
PORTAL = "https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-{}"

CATALOG = {
    "catalogVersion": "2026.11.25",
    "vulnerabilities": [
        {"cveID": "CVE-2024-1234", "dateAdded": "2024-05-01", "knownRansomwareCampaignUse": "Known", "vulnerabilityName": "Foo RCE"},
        {"cveID": "CVE-2024-9999", "dateAdded": "2024-06-01", "knownRansomwareCampaignUse": "Unknown"},
        "junk",
    ],
}


class FakeCatalog(KevCatalog):
    def __init__(self, catalog=CATALOG, fail=False):
        super().__init__(url="https://example.invalid/kev.json")
        self.catalog, self.fail, self.downloads = catalog, fail, 0

    def _download(self):
        self.downloads += 1
        if self.fail:
            raise ConnectionError("offline")
        return parse_catalog(self.catalog)


def test_lookup_listed_and_none():
    kev = FakeCatalog()
    hit = kev.lookup(["CVE-2024-1234", "CVE-2024-0001"])
    assert hit.status == "listed"
    assert [e.cve for e in hit.entries] == ["CVE-2024-1234"]
    assert hit.catalog_version == "2026.11.25"
    assert kev.lookup(["CVE-2024-0001"]).status == "none"
    assert kev.lookup([]).status == "no_cves"
    assert kev.downloads == 1  # Cache greift


def test_unavailable_and_retry_backoff():
    kev = FakeCatalog(fail=True)
    assert kev.lookup(["CVE-2024-1234"]).status == "unavailable"
    assert kev.lookup(["CVE-2024-1234"]).status == "unavailable"
    assert kev.downloads == 1  # kein erneuter Versuch direkt nach Fehlschlag


def test_stale_catalog_is_used_when_refresh_fails():
    kev = FakeCatalog()
    kev.ttl = 0
    assert kev.lookup(["CVE-2024-1234"]).status == "listed"
    kev.fail = True
    assert kev.lookup(["CVE-2024-1234"]).status == "listed"
    assert kev.downloads == 2


@pytest.mark.parametrize("bad", [None, [], {"vulnerabilities": "x"}, {"vulnerabilities": []}])
def test_parse_catalog_rejects_bad_data(bad):
    with pytest.raises(ValueError):
        parse_catalog(bad)


def test_format_kev_texts():
    assert format_kev(KevResult("disabled")) is None
    assert format_kev(KevResult("no_cves")) is None
    assert "nicht abgefragt" in format_kev(KevResult("unavailable"))
    none = format_kev(KevResult("none", "2026.11.25"))
    assert "nicht ausgeschlossen" in none and "Stand 2026.11.25" in none


def test_ticket_with_kev_hit():
    client = create_app(offline_settings(), kev_catalog=FakeCatalog()).test_client()
    data = json.loads((HERE / "fixtures" / "2024-0001.json").read_text(encoding="utf-8"))
    response = mock.Mock()
    response.json.return_value = data
    response.raise_for_status.return_value = None

    with mock.patch("wid_ticket.csaf.requests.get", return_value=response):
        body = client.post("/generate", json={"widUrl": PORTAL.format("2024-0001")}).get_json()

    section = body["ticket"].split("Bekannte aktive Ausnutzung\n")[1].split("\n\n")[0]
    assert section == (
        "Ja, laut CISA-KEV-Katalog (Stand 2026.11.25):\n"
        "* CVE-2024-1234: aufgenommen am 2024-05-01, Nutzung durch Ransomware bekannt\n"
        "  https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2024-1234"
    )
    assert body["summary"]["exploitation"] == {
        "status": "listed", "catalogVersion": "2026.11.25",
        "cves": ["CVE-2024-1234"], "ransomware": True,
    }


def test_settings_disable_sources(monkeypatch):
    for name in ("WID_KEV_URL", "WID_EPSS_URL", "WID_CVE_API_URL"):
        monkeypatch.setenv(name, "-")
    enricher = create_app().config["ENRICHER"]
    assert (enricher.kev, enricher.epss, enricher.cve_records) == (None, None, None)
