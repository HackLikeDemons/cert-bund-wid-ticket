"""Auswertung der standardisierten BSI-Angriffsbeschreibung.

Das BSI formuliert den Abschnitt „Angriff“ nach festem Muster, z. B.:

    Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in X
    ausnutzen, um beliebigen Programmcode auszuführen, Informationen
    offenzulegen oder einen Denial of Service Angriff durchzuführen.

Daraus lassen sich zwei Dinge ableiten:

- das Angreifermodell (entfernt/lokal, anonym/authentisiert) – gilt für die
  gesamte Meldung und ist damit Primärquelle für die Angriffsvoraussetzungen;
- die möglichen Auswirkungen.

Die Begriffsgruppen unten wurden aus 400 aktuellen WID-Meldungen abgeleitet
(Stand 2026-11): Für alle 400 wird mindestens eine Auswirkung erkannt.
Nicht zugeordnete Textteile stehen in ``unmatched`` (für Tests und Analyse);
im Ticket geht nichts verloren, weil der BSI-Text unter „Angriff“ wörtlich
erhalten bleibt.
"""

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Angreifermodell
# ---------------------------------------------------------------------------

_ATTACKER = re.compile(
    r"\b(?:Ein|Eine)\s+(?P<desc>[\w\s,\-]*?)\s*Angreifer(?:in)?\s+(?:kann|könnte)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class AttackerModel:
    """Aus allen Sätzen zusammengefasst (Worst Case über alle Schwachstellen)."""

    remote: bool = False  # mindestens ein Angriff aus der Ferne möglich
    adjacent: bool = False  # aus dem angrenzenden Netz
    local: bool = False  # mindestens ein lokaler Angriff
    physical: bool = False
    anonymous: bool = False  # mindestens ein Angriff ohne Authentisierung
    authenticated: bool = False  # mindestens ein Angriff erfordert Authentisierung
    descriptions: tuple = ()  # Originalformulierungen, z. B. "entfernter, anonymer"

    @property
    def known_position(self):
        return self.remote or self.adjacent or self.local or self.physical

    @property
    def known_authentication(self):
        return self.anonymous or self.authenticated


def parse_attacker(text):
    descriptions = []
    flags = dict(remote=False, adjacent=False, local=False, physical=False,
                 anonymous=False, authenticated=False)

    for match in _ATTACKER.finditer(" ".join(str(text or "").split())):
        desc = " ".join(match.group("desc").split()).strip(" ,")
        lowered = desc.casefold()

        if desc and desc not in descriptions:
            descriptions.append(desc)

        if "entfernt" in lowered:
            flags["remote"] = True
        if "angrenzend" in lowered:
            flags["adjacent"] = True
        if "lokal" in lowered:
            flags["local"] = True
        if "physisch" in lowered:
            flags["physical"] = True
        if "anonym" in lowered:
            flags["anonymous"] = True
        if "authentisiert" in lowered or "authentifiziert" in lowered:
            flags["authenticated"] = True

    return AttackerModel(**flags, descriptions=tuple(descriptions))


# ---------------------------------------------------------------------------
# Auswirkungen
# ---------------------------------------------------------------------------

# (Kennung, Bezeichnung im Ticket, Muster). Reihenfolge = Priorität bei
# Überschneidungen; im Ticket erscheinen die Auswirkungen in der Reihenfolge,
# in der das BSI sie nennt.
IMPACTS = (
    ("code", "Ausführung von beliebigem Programmcode",
     r"(?:programm)?code\w*\s+(?:[\w\s-]+\s+)?(?:auszuführen|zur\s+ausführung)"
     r"|ausführung\s+(?:von\s+)?(?:beliebigem\s+|beliebigen\s+)?(?:programm)?code"
     r"|codeausführung|remote\s+code\s+execution"
     r"|befehle\b[\w\s]{0,40}?auszuführen|befehlsausführung"),
    ("privileges", "Erweiterung von Berechtigungen",
     r"privilegien\s+zu\s+(?:erhöhen|erweitern|erlangen)"
     r"|(?:rechte|berechtigungen)\s+zu\s+(?:erhöhen|erweitern)"
     r"|(?:administrator|admin|root|system)[\s-]*(?:rechte|privilegien)\s+zu\s+erlangen"
     r"|(?:rechte|berechtigungen|privilegien)\b[\w\s-]{0,40}?(?:zu\s+)?erlangen"
     r"|(?:rechte|berechtigungen|privilegien)\b[\w\s-]{0,40}?zu\s+(?:erhöhen|erweitern)"
     r"|(?:rechte|berechtigungen|privilegien)\s+auszuweiten"
     r"|(?:ausweitung|erweiterung|erlangung|eskalation)\s+(?:von\s+|der\s+)?(?:erweiterter\s+)?"
     r"(?:berechtigungen|rechte|privilegien)"
     r"|administrative\s+aktionen|rechteausweitung|privilege\s+escalation"),
    ("takeover", "Übernahme von Konten oder Systemen",
     r"(?:konten|konto|seite|system\w*|kontrolle)\b[\w\s()]{0,40}?zu\s+übernehmen"
     r"|übernahme\s+von\s+(?:konten|systemen)"),
    ("auth_bypass", "Umgehen der Authentisierung",
     r"authenti(?:s|f)i\w*\s+zu\s+umgehen|umgehung\s+der\s+authenti"),
    ("security_bypass", "Umgehen von Sicherheitsmaßnahmen",
     r"sicherheits(?:maßnahmen|vorkehrungen|mechanismen|funktionen|beschränkungen)"
     r"[\w\s,]*?(?:zu\s+umgehen|umgehung)"
     r"|umgehung\s+von\s+sicherheits\w+"
     r"|(?:zugriffs\w*|beschränkungen|schutzmechanismen)\s+zu\s+umgehen"),
    ("disclosure", "Offenlegung von Informationen",
     r"offenzulegen|offenlegung|auszulesen|auszuspähen|preiszugeben"
     r"|informationen\s+zu\s+erlangen|zugriff\s+auf\s+(?:vertrauliche\s+)?(?:daten|informationen)"),
    ("tampering", "Manipulation von Daten",
     r"manipulieren|manipulation|zu\s+löschen|zu\s+verändern|zu\s+überschreiben"
     r"|zu\s+ändern"),
    ("xss", "Cross-Site-Scripting",
     r"cross[\s-]*site[\s-]*scripting|\bxss\b"),
    ("csrf", "Cross-Site-Request-Forgery",
     r"cross[\s-]*site[\s-]*request[\s-]*forgery|\bcsrf\b"),
    ("sqli", "SQL-Injection", r"sql[\s-]*injection"),
    ("spoofing", "Täuschung (Spoofing, Falschdarstellung)",
     r"spoofing|phishing|falsche\s+informationen\s+dar|informationen\s+falsch\s+dar"
     r"|auf\s+bösartige\s+\w+\s+umzuleiten|umleitung"),
    ("memory", "Speicherbeschädigung",
     r"speicher\w*\s*(?:zu\s+)?beschädig|speicherbeschädigung|speicherfehler"
     r"|beschädigung\s+des\s+speichers"),
    ("dos", "Beeinträchtigung der Verfügbarkeit (Denial of Service)",
     r"denial[\s-]*of[\s-]*service|\bdos\b|abst(?:u|ü)rz"
     r"|verfügbarkeit\s+(?:zu\s+)?(?:beeinträchtigen|gefährden)"),
    ("cia", "Gefährdung von Vertraulichkeit, Integrität und Verfügbarkeit",
     r"vertraulichkeit,?\s+integrität\s+und\s+verfügbarkeit"),
    ("unspecified", "Nicht näher spezifizierte Angriffe",
     r"nicht\s+(?:näher\s+|genauer\s+)?(?:spezifiziert|beschrieben|bezeichnet)"
     r"|weitere\s+sicherheitsauswirkungen"),
)

_IMPACT_PATTERNS = [(key, label, re.compile(pattern, re.IGNORECASE)) for key, label, pattern in IMPACTS]

# Teil des Satzes nach „ausnutzen[,] um“ – dort stehen die Auswirkungen.
_IMPACT_TAIL = re.compile(r"ausnutzen,?\s+um\s+(?P<tail>.+?)(?:\.\s|\.$|$)", re.IGNORECASE)

# Füllwörter, die nach dem Herauslösen erkannter Auswirkungen übrig bleiben.
_FILLER = re.compile(
    r"\b(?:um|und|oder|sowie|möglicherweise|andere|weitere|darunter|einen?|eine|die|der|"
    r"das|zu|durchzuführen|auszuführen|herbeizuführen|verursachen|auszulösen|führen|"
    r"können|kann|könnten|angriffe?|angriff|zustände?|zustand|bedingung|mit|von|des|dienstes|"
    r"informationen|daten|dateien|beliebigen?|vertrauliche[n]?|seine[n]?|ihre[n]?|"
    r"potentiell|potenziell|welche|einem|einer|eines|zu|erzeugen|erreichen|erzielen|"
    r"auswirkungen|beziehungsweise|sowie|in|einzelnen|fällen|auf|dem|den|system)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ImpactResult:
    impacts: tuple = ()  # (label, ...) in Reihenfolge des Auftretens
    keys: tuple = ()
    unmatched: tuple = ()  # Textteile ohne Zuordnung


def parse_impacts(text):
    text = " ".join(str(text or "").split())
    found = []  # (Position, key, label)
    unmatched = []

    for tail_match in _IMPACT_TAIL.finditer(text):
        tail = tail_match.group("tail")
        covered = [False] * len(tail)

        for key, label, pattern in _IMPACT_PATTERNS:
            for match in pattern.finditer(tail):
                found.append((tail_match.start("tail") + match.start(), key, label))
                covered[match.start():match.end()] = [True] * (match.end() - match.start())

        rest = "".join(" " if hit else char for char, hit in zip(tail, covered))
        words = [
            word for word in re.findall(r"[\wäöüÄÖÜß]+", _FILLER.sub(" ", rest))
            if len(word) > 3
        ]

        if words:
            unmatched.append(" ".join(words))

    found.sort()
    keys, labels = [], []

    for _, key, label in found:
        if key not in keys:
            keys.append(key)
            labels.append(label)

    # Spezifische Kategorien schlagen allgemeine:
    if "cia" in keys and "dos" in keys:
        index = keys.index("dos")
        del keys[index], labels[index]
    if "auth_bypass" in keys and "security_bypass" in keys:
        index = keys.index("security_bypass")
        del keys[index], labels[index]

    return ImpactResult(tuple(labels), tuple(keys), tuple(unmatched))
