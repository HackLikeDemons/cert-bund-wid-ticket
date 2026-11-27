"""Ableitung von Angriffsvoraussetzungen aus CVSS-Vektoren (2.0, 3.x, 4.0).

Es wird nur übernommen, was der Vektor tatsächlich aussagt. Metriken, die eine
CVSS-Version nicht kennt (z. B. Benutzerinteraktion in CVSS 2.0), bleiben leer.
"""

import re
from dataclasses import dataclass

VECTOR_PART = re.compile(r"^[A-Za-z]{1,3}:[A-Za-z]$")


@dataclass(frozen=True)
class Prerequisites:
    remote: str | None = None
    local: str | None = None
    authentication: str | None = None
    user_interaction: str | None = None
    privileges: str | None = None
    attacker_position: str | None = None
    complexity: str | None = None

    def short(self):
        """Kompakte Zusammenfassung für die Oberfläche, z. B.
        'Netzwerk · keine Authentisierung · keine Interaktion'."""

        parts = []

        if self.attacker_position:
            parts.append(self.attacker_position)
        if self.authentication == "Nein":
            parts.append("keine Authentisierung")
        elif self.authentication:
            parts.append("Authentisierung erforderlich")
        if self.user_interaction == "Nein":
            parts.append("keine Interaktion")
        elif self.user_interaction:
            parts.append("Interaktion erforderlich")

        return " · ".join(parts)


def parse_vector(vector):
    """Zerlegt einen Vektor in (Version, {Metrik: Wert}).

    Version ist '2.0', '3.0', '3.1' oder '4.0'; bei ungültigen Vektoren
    wird (None, {}) geliefert."""

    if not isinstance(vector, str):
        return None, {}

    vector = vector.strip().strip("()")
    parts = [part for part in vector.split("/") if part]
    version = "2.0"

    if parts and parts[0].upper().startswith("CVSS:"):
        version = parts.pop(0).split(":", 1)[1]

    if version not in ("2.0", "3.0", "3.1", "4.0") or not parts:
        return None, {}

    if not all(VECTOR_PART.match(part) for part in parts):
        return None, {}

    metrics = dict(part.split(":", 1) for part in parts)

    # Pflichtmetrik des Angriffsvektors muss vorhanden sein.
    if metrics.get("AV") not in ("N", "A", "L", "P"):
        return None, {}

    if version == "2.0" and "Au" not in metrics:
        return None, {}

    return version, metrics


ATTACK_VECTOR = {
    # AV: (Remoteangriff, Lokaler Angriff, Angreiferposition)
    "N": ("Ja (über das Netzwerk)", "Nicht erforderlich (remote ausnutzbar)", "Netzwerk"),
    "A": ("Ja (nur aus dem angrenzenden Netz)", "Nicht erforderlich (aus dem angrenzenden Netz ausnutzbar)", "Angrenzendes Netz"),
    "L": ("Nein", "Ja", "Lokal"),
    "P": ("Nein", "Ja (physischer Zugriff erforderlich)", "Physisch"),
}

PRIVILEGES = {"N": "Keine", "L": "Niedrig", "H": "Hoch"}

AUTH_FROM_PRIVILEGES = {"N": "Nein", "L": "Ja", "H": "Ja"}

AUTH_V2 = {"N": "Nein", "S": "Ja (einfach)", "M": "Ja (mehrfach)"}

USER_INTERACTION = {
    "N": "Nein",
    "R": "Ja",  # CVSS 3.x
    "P": "Ja (passiv)",  # CVSS 4.0
    "A": "Ja (aktiv)",  # CVSS 4.0
}

COMPLEXITY = {"L": "Niedrig", "M": "Mittel", "H": "Hoch"}


def derive_prerequisites(vector):
    """Liefert Prerequisites für einen Vektor oder None, wenn er ungültig ist."""

    version, metrics = parse_vector(vector)

    if version is None:
        return None

    remote, local, position = ATTACK_VECTOR[metrics["AV"]]
    complexity = COMPLEXITY.get(metrics.get("AC"))

    if version == "4.0" and complexity and metrics.get("AT") == "P":
        complexity += ", zusätzliche Angriffsvoraussetzungen erforderlich (AT:P)"

    if version == "2.0":
        return Prerequisites(
            remote=remote,
            local=local,
            authentication=AUTH_V2.get(metrics.get("Au")),
            attacker_position=position,
            complexity=complexity,
        )

    return Prerequisites(
        remote=remote,
        local=local,
        authentication=AUTH_FROM_PRIVILEGES.get(metrics.get("PR")),
        user_interaction=USER_INTERACTION.get(metrics.get("UI")),
        privileges=PRIVILEGES.get(metrics.get("PR")),
        attacker_position=position,
        complexity=complexity,
    )
