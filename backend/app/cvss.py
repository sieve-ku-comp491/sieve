"""CVSS v4.0 base scores, computed from the vector with FIRST's algorithm (the cvss package).

The AI and the reviewer choose the vector. The score and the level always come from here, so
nobody chooses a score by hand (docs/ui-mockups.md, finding detail). CVSS v3.1 scores are only
for evaluation runs on CVEs that have no v4.0 vector (requirement F4, test 4).
"""

from dataclasses import dataclass

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSS3Error, CVSS4Error

BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
PREFIX = "CVSS:4.0/"
V31_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
V31_PREFIX = "CVSS:3.1/"


@dataclass(frozen=True)
class Severity:
    vector: str
    score: float
    level: str


class VectorError(ValueError):
    pass


def score_v4(vector: str) -> Severity:
    """The score and level of a CVSS v4.0 vector with the 11 base metrics and nothing else,
    each given once. The vector comes back in the standard order of the metrics."""
    if not vector.startswith(PREFIX):
        raise VectorError(f"a CVSS v4.0 vector starts with {PREFIX}")
    parts = vector[len(PREFIX) :].split("/")
    names = [part.partition(":")[0] for part in parts]
    if sorted(names) != sorted(BASE_METRICS):
        raise VectorError("give each of the 11 base metrics once, and no other metric")
    try:
        cvss = CVSS4(vector)
    except CVSS4Error as error:
        raise VectorError(str(error)) from error
    return Severity(cvss.clean_vector(), float(cvss.base_score), level(float(cvss.base_score)))


def score_v31(vector: str) -> Severity:
    """The score and level of a CVSS v3.1 vector with the 8 base metrics and nothing else, each
    given once. v3.1 has the same levels as v4.0."""
    if not vector.startswith(V31_PREFIX):
        raise VectorError(f"a CVSS v3.1 vector starts with {V31_PREFIX}")
    names = [part.partition(":")[0] for part in vector[len(V31_PREFIX) :].split("/")]
    if sorted(names) != sorted(V31_METRICS):
        raise VectorError("give each of the 8 base metrics once, and no other metric")
    try:
        cvss = CVSS3(vector)
    except CVSS3Error as error:
        raise VectorError(str(error)) from error
    return Severity(cvss.clean_vector(), float(cvss.base_score), level(float(cvss.base_score)))


def level(score: float) -> str:
    """The qualitative level of a score, as in the CVSS v4.0 specification, section 6."""
    if score == 0:
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"
