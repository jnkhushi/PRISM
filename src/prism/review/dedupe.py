"""Finding deduplication (SYSTEM_ARCHITECTURE Q2): exact fingerprint, then overlap clustering.

Merged findings keep every source, the widest range and the highest scanner severity.
Corroboration is recorded but is not used as proof (verdicts ignore the source count).
Findings in different CWE families stay separate even on the same line.
"""

import hashlib
from dataclasses import dataclass, field

from prism.review.models import ScannerFinding
from prism.review.source import Snapshot

CLUSTER_DISTANCE = 3

CWE_FAMILY = {
    "CWE-77": "command-injection",
    "CWE-78": "command-injection",
    "CWE-89": "sql-injection",
    "CWE-502": "deserialization",
    "CWE-327": "weak-crypto",
    "CWE-328": "weak-crypto",
    "CWE-259": "hard-coded-secret",
    "CWE-798": "hard-coded-secret",
}


def family(item: ScannerFinding) -> str:
    if item.cwe and item.cwe in CWE_FAMILY:
        return CWE_FAMILY[item.cwe]
    return f"{item.category}:{item.cwe or item.rule_id}"


def _normalised_code(line: str) -> str:
    code = line.split("#", 1)[0]
    return "".join(code.split())


def fingerprint(item: ScannerFinding, head: Snapshot) -> str:
    lines = head.lines(item.path) if item.path in head.files else []
    code = lines[item.start_line - 1] if 0 < item.start_line <= len(lines) else ""
    key = f"{family(item)}|{item.path}|{_normalised_code(code)}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


@dataclass
class Cluster:
    family: str
    path: str
    start_line: int
    end_line: int
    fingerprint: str
    members: list[ScannerFinding] = field(default_factory=list)

    def near(self, item: ScannerFinding, item_family: str) -> bool:
        if item_family != self.family or item.path != self.path:
            return False
        return (
            item.start_line <= self.end_line + CLUSTER_DISTANCE
            and item.end_line >= self.start_line - CLUSTER_DISTANCE
        )

    def add(self, item: ScannerFinding) -> None:
        self.members.append(item)
        self.start_line = min(self.start_line, item.start_line)
        self.end_line = max(self.end_line, item.end_line)


def deduplicate(items: list[ScannerFinding], head: Snapshot) -> list[Cluster]:
    ordered = sorted(items, key=lambda f: (f.path, f.start_line, f.end_line, f.tool, f.rule_id))
    by_print: dict[str, Cluster] = {}
    clusters: list[Cluster] = []
    for item in ordered:
        item_family = family(item)
        printed = fingerprint(item, head)
        cluster = by_print.get(printed) or next(
            (c for c in clusters if c.near(item, item_family)), None
        )
        if cluster is None:
            cluster = Cluster(item_family, item.path, item.start_line, item.end_line, printed)
            clusters.append(cluster)
        cluster.add(item)
        by_print.setdefault(printed, cluster)
    return clusters
