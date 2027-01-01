"""Finding deduplication (SYSTEM_ARCHITECTURE Q2): overlap and proximity clustering.

Merged findings keep every source, the widest range and the highest scanner severity.
Corroboration is recorded but is not used as proof (verdicts ignore the source count).
Findings in different CWE families stay separate even on the same line.

Results that only sit *near* each other merge when the pull request added both or neither, and
are not secrets: an old issue must not borrow a new one's status, and two secrets on adjacent
lines are two secrets. The fingerprint identifies a finding across reviews; it does not cause
merging, because identical code in two places is two findings.
"""

import hashlib
from dataclasses import dataclass, field

from prism.review.models import ScannerFinding
from prism.review.redaction import Redactor
from prism.review.source import Snapshot

CLUSTER_DISTANCE = 3
SECRET_FAMILY = "hard-coded-secret"  # noqa: S105 - a group name

CWE_FAMILY = {
    "CWE-77": "command-injection",
    "CWE-78": "command-injection",
    "CWE-89": "sql-injection",
    "CWE-502": "deserialization",
    "CWE-327": "weak-crypto",
    "CWE-328": "weak-crypto",
    "CWE-259": SECRET_FAMILY,
    "CWE-798": SECRET_FAMILY,
    "CWE-22": "path-traversal",
    "CWE-94": "code-injection",
    "CWE-918": "ssrf",
}
# Bandit files these under a CWE that stands for a different problem.
RULE_FAMILY = {
    "bandit:B102": "code-injection",
    "bandit:B307": "code-injection",
    "bandit:B310": "ssrf",  # CWE-22
    "bandit:B502": "tls-version",  # CWE-327, like a weak hash
    "bandit:B503": "tls-version",
    "bandit:B504": "tls-version",
    "bandit:B506": "deserialization",
    "bandit:B609": "command-injection",
    # PRISM has no category for these. Each import belongs with the calls of its own module only.
    **dict.fromkeys(("bandit:B401", "bandit:B312"), "telnetlib"),
    **dict.fromkeys(("bandit:B402", "bandit:B321"), "ftplib"),
    **dict.fromkeys(("bandit:B405", "bandit:B313", "bandit:B314"), "xml.etree"),
    **dict.fromkeys(("bandit:B406", "bandit:B315", "bandit:B317"), "xml.sax"),
    **dict.fromkeys(("bandit:B407", "bandit:B316"), "xml.dom.expatbuilder"),
    **dict.fromkeys(("bandit:B408", "bandit:B318"), "xml.dom.minidom"),
    **dict.fromkeys(("bandit:B409", "bandit:B319"), "xml.dom.pulldom"),
}


def family(item: ScannerFinding) -> str:
    special = RULE_FAMILY.get(f"{item.tool}:{item.rule_id}")
    if special is not None:
        return special
    if item.category == "OTHER_SECURITY":
        return f"{item.tool}:{item.rule_id}"  # a shared CWE is too broad to call them the same
    if item.cwe and item.cwe in CWE_FAMILY:
        return CWE_FAMILY[item.cwe]
    return f"{item.category}:{item.cwe or item.rule_id}"


def _normalised_code(line: str) -> str:
    code = line.split("#", 1)[0]
    return "".join(code.split())


def fingerprint(item: ScannerFinding, head: Snapshot, redactor: Redactor) -> str:
    """Stable ID from the redacted line: a hash of a weak secret could be guessed offline."""
    lines = head.lines(item.path) if item.path in head.files else []
    n = item.start_line
    code = redactor.line(item.path, n, lines[n - 1]) if 0 < n <= len(lines) else ""
    key = f"{family(item)}|{item.path}|{_normalised_code(code)}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


@dataclass
class Cluster:
    family: str
    path: str
    start_line: int
    end_line: int
    fingerprint: str
    introduced: bool = False
    members: list[ScannerFinding] = field(default_factory=list)

    def accepts(self, item: ScannerFinding, item_family: str, introduced: bool) -> bool:
        if item_family != self.family or item.path != self.path:
            return False
        same_origin = introduced == self.introduced
        gap = CLUSTER_DISTANCE if same_origin and item_family != SECRET_FAMILY else 0
        return item.start_line <= self.end_line + gap and item.end_line >= self.start_line - gap

    def add(self, item: ScannerFinding, introduced: bool) -> None:
        self.members.append(item)
        self.introduced = self.introduced or introduced
        self.start_line = min(self.start_line, item.start_line)
        self.end_line = max(self.end_line, item.end_line)


def touches(item: ScannerFinding, added: dict[str, frozenset[int]]) -> bool:
    """Whether this scanner result's own lines include one the pull request added."""
    lines = added.get(item.path, frozenset())
    return any(n in lines for n in range(item.start_line, item.end_line + 1))


def deduplicate(
    items: list[ScannerFinding],
    head: Snapshot,
    added: dict[str, frozenset[int]],
    redactor: Redactor,
) -> list[Cluster]:
    ordered = sorted(items, key=lambda f: (f.path, f.start_line, f.end_line, f.tool, f.rule_id))
    clusters: list[Cluster] = []
    for item in ordered:
        item_family = family(item)
        introduced = touches(item, added)
        cluster = next((c for c in clusters if c.accepts(item, item_family, introduced)), None)
        if cluster is None:
            cluster = Cluster(
                item_family,
                item.path,
                item.start_line,
                item.end_line,
                fingerprint(item, head, redactor),
                introduced,
            )
            clusters.append(cluster)
        cluster.add(item, introduced)
    return clusters
