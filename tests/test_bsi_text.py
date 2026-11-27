"""Tests mit Original-Formulierungen aus WID-Meldungen (Korpus 2026-11)."""

import pytest

from wid_ticket.bsi_text import parse_attacker, parse_impacts
from wid_ticket.csaf import CvssInfo
from wid_ticket.ticket import build_prerequisites, build_possible_impacts

# (BSI-Text, erwartete Kategorien in Reihenfolge des Auftretens)
REAL_SENTENCES = [
    ("Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in X ausnutzen, um beliebigen "
     "Programmcode auszuführen, Informationen offenzulegen oder einen Denial of Service Angriff durchzuführen.",
     ("code", "disclosure", "dos")),
    ("Ein Angreifer kann mehrere Schwachstellen im Linux Kernel ausnutzen, um root Rechte zu erlangen, "
     "um einen Denial of Service herbeizuführen oder einen nicht näher spezifizierten Angriff durchzuführen.",
     ("privileges", "dos", "unspecified")),
    ("Ein lokaler Angreifer kann eine Schwachstelle in Microsoft .NET ausnutzen, um die höchsten "
     "Berechtigungen auf dem System zu erlangen.", ("privileges",)),
    ("Ein lokaler Angreifer kann eine Schwachstelle in VMware Tools ausnutzen, um Dateien zu manipulieren.",
     ("tampering",)),
    ("Ein entfernter Angreifer kann mehrere Schwachstellen im Linux Kernel ausnutzen um die Vertraulichkeit, "
     "Integrität und Verfügbarkeit zu gefährden.", ("cia",)),
    ("Ein Angreifer kann mehrere Schwachstellen ausnutzen, um nicht näher spezifizierte Angriffe durchzuführen, "
     "welche zu einem Denial-of-Service-Zustand, einer Rechteausweitung, der Ausführung von Code oder einer "
     "Speicherbeschädigung führen könnten.", ("unspecified", "dos", "privileges", "code", "memory")),
    ("Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen ausnutzen, um Zugriffskontrollen zu umgehen, "
     "Berechtigungen zu erweitern, vertrauliche Informationen offenzulegen, Daten zu manipulieren, "
     "Cross-Site-Scripting- und SQL-Injection-Angriffe durchzuführen, beliebigen Code auszuführen oder einen "
     "Denial-of-Service-Zustand zu verursachen.",
     ("security_bypass", "privileges", "disclosure", "tampering", "xss", "sqli", "code", "dos")),
    ("Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen ausnutzen, um Sicherheitsmaßnahmen zu umgehen, "
     "Benutzerkonten (einschließlich Administratorkonten) zu übernehmen, Berechtigungen zu erweitern, "
     "Cross-Site-Scripting-Angriffe durchzuführen, Benutzer auf bösartige Websites umzuleiten, Daten zu "
     "manipulieren und offenzulegen oder einen Denial-of-Service-Zustand auszulösen.",
     ("security_bypass", "takeover", "privileges", "xss", "spoofing", "tampering", "disclosure", "dos")),
    ("Ein Angreifer kann eine Schwachstelle ausnutzen, um Sicherheitsvorkehrungen zu umgehen, um einen Denial of "
     "Service herbeizufürhen oder seine Rechte auszuweiten.", ("security_bypass", "dos", "privileges")),
    ("Ein entfernter Angreifer kann eine Schwachstelle ausnutzen, um Sicherheitsvorkehrungen zu umgehen, "
     "Informationen offenzulegen, oder beliebige Befehle im Kontext des Systems auszuführen.",
     ("security_bypass", "disclosure", "code")),
    ("Ein Angreifer kann mehrere Schwachstellen ausnutzen, um einen Denial-of-Service-Zustand zu erzeugen oder "
     "andere, nicht näher bezeichnete Angriffe durchzuführen.", ("dos", "unspecified")),
    ("Ein entfernter, authentisierter Angreifer kann eine Schwachstelle ausnutzen, um die Authentisierung zu umgehen.",
     ("auth_bypass",)),
]


@pytest.mark.parametrize("text, keys", REAL_SENTENCES)
def test_impacts_from_real_bsi_sentences(text, keys):
    assert parse_impacts(text).keys == keys


def test_truncated_bsi_sentence_is_not_guessed():
    # Im BSI-Text fehlt das Verb – die Absicht wird nicht unterstellt.
    result = parse_impacts("Ein Angreifer kann eine Schwachstelle ausnutzen, um seine Privilegien zu erhöhen "
                           "und um beliebigen Programmcode.")
    assert result.keys == ("privileges",)
    assert result.unmatched


@pytest.mark.parametrize("desc, expected", [
    ("Ein entfernter, anonymer Angreifer kann", dict(remote=True, anonymous=True)),
    ("Ein entfernter, authentisierter Angreifer kann", dict(remote=True, authenticated=True)),
    ("Ein entfernter, anonymer oder authentisierter Angreifer kann", dict(remote=True, anonymous=True, authenticated=True)),
    ("Ein lokaler Angreifer kann", dict(local=True)),
    ("Ein Angreifer kann", dict()),
])
def test_attacker_model(desc, expected):
    model = parse_attacker(desc + " eine Schwachstelle ausnutzen, um Daten zu manipulieren.")
    for flag in ("remote", "local", "anonymous", "authenticated"):
        assert getattr(model, flag) == expected.get(flag, False), flag


def test_prerequisites_prefer_bsi_and_flag_conflicts():
    cvss = CvssInfo(9.8, "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVE-2024-1", 1, "Linux")
    text = "Ein lokaler, authentisierter Angreifer kann eine Schwachstelle ausnutzen, um Daten zu manipulieren."
    prerequisites, sources, note = build_prerequisites(cvss, text)

    assert (prerequisites.remote, sources["remote"]) == ("Nein", "BSI")
    assert (prerequisites.authentication, sources["authentication"]) == ("Ja", "BSI")
    assert (prerequisites.user_interaction, sources["user_interaction"]) == ("Nein", "CVSS")
    assert "Achtung: Das BSI nennt nur lokale Angreifer, der CVSS-Vektor von CVE-2024-1 weist AV:N aus." in note
    assert "Achtung: Das BSI nennt nur authentisierte Angreifer" in note


def test_prerequisites_mixed_authentication():
    text = "Ein entfernter, anonymer oder authentisierter Angreifer kann mehrere Schwachstellen ausnutzen, um X."
    prerequisites, sources, note = build_prerequisites(CvssInfo(), text)
    assert prerequisites.authentication == "Nein (für mindestens eine Schwachstelle)"
    assert prerequisites.user_interaction is None  # ohne CVSS-Vektor keine Aussage
    assert note == "[BSI] = BSI-Angriffsbeschreibung („entfernter, anonymer oder authentisierter Angreifer“), gilt für die gesamte Meldung."


def test_possible_impacts_formatting():
    assert build_possible_impacts("", "Ein lokaler Angreifer kann eine Schwachstelle in VMware Tools "
                                      "ausnutzen, um Dateien zu manipulieren.") == "* Manipulation von Daten"
    assert build_possible_impacts("Explizit vom BSI", "egal") == "Explizit vom BSI"


def test_corpus_every_bsi_text_yields_an_impact():
    """Regressionsschutz: Für jeden Angriffstext im Korpus wird mindestens
    eine Auswirkung erkannt (Stand 2026-11: 100 %)."""
    import json
    from pathlib import Path

    corpus = json.loads((Path(__file__).parent / "fixtures" / "bsi_angriff_korpus.json").read_text(encoding="utf-8"))
    missing = [text for text in corpus["texte"] if not parse_impacts(text).impacts]
    assert not missing, missing[:3]
    assert len(corpus["texte"]) > 300
