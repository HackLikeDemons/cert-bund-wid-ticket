import json
from pathlib import Path
from unittest import mock

import pytest
import requests

from wid_ticket import create_app
from conftest import offline_settings
from wid_ticket.csaf import CsafError, build_csaf_url

HERE = Path(__file__).parent
FIXTURES = sorted((HERE / "fixtures").glob("20*.json"))
PORTAL = "https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-{}"


@pytest.fixture
def client():
    return create_app(offline_settings()).test_client()


def fake_response(data=None, status=200, json_error=False):
    response = mock.Mock()
    response.status_code = status

    if status >= 400:
        response.raise_for_status.side_effect = requests.exceptions.HTTPError(
            response=response
        )

    if json_error:
        response.json.side_effect = requests.exceptions.JSONDecodeError("x", "", 0)
    else:
        response.json.return_value = data

    return response


def post(client, wid_url, response=None, side_effect=None):
    with mock.patch(
        "wid_ticket.csaf.requests.get", return_value=response, side_effect=side_effect
    ) as get:
        result = client.post("/generate", json={"widUrl": wid_url})

    return result, get


# --- Golden-Tests: komplette Ticketausgabe ---------------------------------


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda p: p.stem)
def test_ticket_matches_expected(client, fixture):
    data = json.loads(fixture.read_text(encoding="utf-8"))
    result, get = post(client, PORTAL.format(fixture.stem), fake_response(data))

    assert result.status_code == 200
    body = result.get_json()
    assert body["success"] is True
    expected = (HERE / "expected" / f"{fixture.stem}.txt").read_text(encoding="utf-8")
    assert body["ticket"] == expected
    assert get.call_args.args[0].endswith(f"/wid-sec-w-{fixture.stem}.json")
    expected_cves = [
        v["cve"].upper() for v in data["vulnerabilities"]
        if isinstance(v, dict) and str(v.get("cve", "")).upper().startswith("CVE-")
        and len(v["cve"]) > 9
    ]
    assert body["summary"]["cves"] == expected_cves


def test_tenable_section_can_be_disabled():
    client = create_app(offline_settings(tenable_cve_url="")).test_client()
    data = json.loads(FIXTURES[0].read_text(encoding="utf-8"))
    result, _ = post(client, PORTAL.format(FIXTURES[0].stem), fake_response(data))

    ticket = result.get_json()["ticket"]
    assert "Tenable" not in ticket
    assert ticket.endswith(PORTAL.format(FIXTURES[0].stem))


# --- URL-Validierung -----------------------------------------------------------


def test_build_csaf_url():
    assert build_csaf_url(PORTAL.format("2026-4783")) == (
        "https://wid.cert-bund.de/.well-known/csaf/white/2026/wid-sec-w-2026-4783.json"
    )


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "http://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1",
        "https://evil.example/portal?name=WID-SEC-2026-1",
        "https://wid.cert-bund.de.evil.example/?name=WID-SEC-2026-1",
        "https://wid.cert-bund.de/portal/wid/securityadvisory",
        "https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1/../x",
        "https://[::1/",
    ],
)
def test_build_csaf_url_rejects(url):
    with pytest.raises(CsafError):
        build_csaf_url(url)


# --- Fehlerbehandlung im Endpoint ----------------------------------------------


@pytest.mark.parametrize("payload", [None, [], "x", {"widUrl": 5}])
def test_generate_bad_payload(client, payload):
    result = client.post("/generate", json=payload)
    assert result.status_code == 400
    assert result.get_json()["success"] is False


@pytest.mark.parametrize(
    "kwargs, status",
    [
        ({"side_effect": requests.exceptions.Timeout()}, 504),
        ({"side_effect": requests.exceptions.ConnectionError()}, 502),
        ({"response": fake_response(status=404)}, 502),
        ({"response": fake_response(json_error=True)}, 400),
        ({"response": fake_response(data=[1, 2])}, 400),
    ],
)
def test_generate_fetch_errors(client, kwargs, status):
    result, _ = post(client, PORTAL.format("2026-4783"), **kwargs)
    assert result.status_code == status
    assert result.get_json()["success"] is False


def test_generate_unexpected_error_is_hidden(client):
    result, _ = post(client, PORTAL.format("2026-4783"), side_effect=RuntimeError("secret"))
    assert result.status_code == 500
    assert "secret" not in result.get_json()["error"]


# --- Seiten --------------------------------------------------------------------


@pytest.mark.parametrize("path", ["/", "/about", "/healthz", "/static/app.js"])
def test_pages(client, path):
    result = client.get(path)
    assert result.status_code == 200
    assert "unsafe-inline" not in result.headers["Content-Security-Policy"]
