import pytest

from wid_ticket.csaf import extract_cvss
from wid_ticket.cvss import Prerequisites, derive_prerequisites, parse_vector


def test_cvss2_has_no_user_interaction_or_privileges():
    p = derive_prerequisites("AV:N/AC:M/Au:S/C:P/I:N/A:N")
    assert p == Prerequisites(
        remote="Ja (über das Netzwerk)",
        local="Nicht erforderlich (remote ausnutzbar)",
        authentication="Ja (einfach)",
        attacker_position="Netzwerk",
        complexity="Mittel",
    )


@pytest.mark.parametrize(
    "vector, remote, local, position",
    [
        ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Ja (nur aus dem angrenzenden Netz)",
         "Nicht erforderlich (aus dem angrenzenden Netz ausnutzbar)", "Angrenzendes Netz"),
        ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Nein",
         "Ja (physischer Zugriff erforderlich)", "Physisch"),
    ],
)
def test_attack_vector_mapping(vector, remote, local, position):
    p = derive_prerequisites(vector)
    assert (p.remote, p.local, p.attacker_position) == (remote, local, position)


def test_cvss3_high_privileges_and_interaction():
    p = derive_prerequisites("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H")
    assert p.authentication == "Ja"
    assert p.privileges == "Hoch"
    assert p.user_interaction == "Ja"
    assert p.complexity == "Hoch"
    assert p.short() == "Lokal · Authentisierung erforderlich · Interaktion erforderlich"


def test_cvss4_active_interaction_without_at():
    p = derive_prerequisites("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    assert p.user_interaction == "Ja (aktiv)"
    assert p.complexity == "Hoch"


@pytest.mark.parametrize(
    "vector",
    [None, "", 42, "garbage", "CVSS:3.1/", "CVSS:9.9/AV:N/AC:L", "CVSS:3.1/AV:X/AC:L",
     "CVSS:3.1/AC:L/PR:N", "AV:N/AC:L/C:P", "CVSS:3.1/AV:N/AC:L<script>"],
)
def test_invalid_vectors(vector):
    assert parse_vector(vector) == (None, {})
    assert derive_prerequisites(vector) is None


def test_vector_without_score_is_used_as_fallback():
    vulns = [{"cve": "CVE-2024-1", "scores": [{"cvss_v3": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}]
    info = extract_cvss(vulns)
    assert info.score is None
    assert info.vector.startswith("CVSS:3.1/AV:N")
    assert info.cve == "CVE-2024-1"
    assert info.distinct_vectors == 1


def test_highest_score_wins_and_ties_keep_first():
    vulns = [
        {"cve": "CVE-2024-1", "scores": [{"cvss_v3_1": {"baseScore": 7.0, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        {"cve": "CVE-2024-2", "scores": [{"cvss_v3_1": {"baseScore": 7.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
    ]
    info = extract_cvss(vulns)
    assert info.cve == "CVE-2024-1"
    assert info.distinct_vectors == 2
