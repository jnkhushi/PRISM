"""Finding deduplication (SYSTEM_ARCHITECTURE Q2): overlap and proximity clustering.

Merged findings keep every source, the widest range and the highest scanner severity.
Corroboration is recorded but is not used as proof (verdicts ignore the source count).
Findings in different CWE families stay separate even on the same line.

Results that only sit *near* each other merge when the pull request added both or neither, and
are not secrets: an old issue must not borrow a new one's status, and two secrets on adjacent
lines are two secrets. The fingerprint identifies a finding across reviews; it does not cause
merging, because identical code in two places is two findings.

Bandit also reports the mere import of some modules. Such a note is folded into a finding about a
use of the same module in the same file, however far apart they are: see ``fold_imports``.
"""

import ast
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

# Bandit's notes about an import, and the modules each is about.
IMPORT_MODULES = {
    "bandit:B403": ("pickle", "cPickle", "dill", "shelve"),
    "bandit:B404": ("subprocess",),
    "bandit:B405": ("xml.etree.cElementTree", "xml.etree.ElementTree"),
    "bandit:B406": ("xml.sax",),
    "bandit:B407": ("xml.dom.expatbuilder",),
    "bandit:B408": ("xml.dom.minidom",),
    "bandit:B409": ("xml.dom.pulldom",),
}


def is_import_note(item: ScannerFinding) -> bool:
    return f"{item.tool}:{item.rule_id}" in IMPORT_MODULES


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
    # Notes about the import this finding uses. They are named as sources and decide nothing.
    imports: list[ScannerFinding] = field(default_factory=list)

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


def _parse(text: str) -> ast.Module | None:
    try:
        return ast.parse(text.removeprefix("\ufeff"))
    except SyntaxError, ValueError, RecursionError, MemoryError:
        return None


def _bound_names(tree: ast.Module, note: ScannerFinding) -> dict[str, str]:
    """The names that the reported import statement defines, each with what it stands for."""
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Import | ast.ImportFrom):
            continue
        if not note.start_line <= node.lineno <= note.end_line:
            continue
        for alias in node.names:
            if isinstance(node, ast.ImportFrom):
                if node.level == 0 and alias.name != "*":
                    names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
            elif alias.asname:
                names[alias.asname] = alias.name
            else:
                top = alias.name.partition(".")[0]
                names[top] = top
    return names


def _dotted(node: ast.AST) -> str | None:
    """``a.b.c`` as text, or None for anything else."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    return ".".join([node.id, *reversed(parts)])


def _imported(tree: ast.Module, note: ScannerFinding) -> set[str]:
    """The modules of the note's rule that its import statement really names."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            full = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            full = [f"{node.module}.{alias.name}" for alias in node.names]
        else:
            continue
        if note.start_line <= node.lineno <= note.end_line:
            found |= {
                module
                for module in IMPORT_MODULES[f"{note.tool}:{note.rule_id}"]
                if any(f"{name}.".startswith(f"{module}.") for name in full)
            }
    return found


def _uses(tree: ast.Module, item: ScannerFinding, names: dict[str, str], module: str) -> bool:
    """Whether the lines of this result use ``module`` under one of ``names``."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Name | ast.Attribute):
            continue
        if node.lineno > item.end_line or (node.end_lineno or node.lineno) < item.start_line:
            continue
        first, _, rest = (_dotted(node) or "").partition(".")
        if first in names and f"{names[first]}.{rest}.".startswith(f"{module}."):
            return True
    return False


def _user_of(
    module: str, note: ScannerFinding, own: Cluster, clusters: list[Cluster], tree: ast.Module
) -> Cluster | None:
    """The most serious finding about a use of ``module``, or None."""
    names = _bound_names(tree, note)
    users = [
        c
        for c in clusters
        if c is not own
        and (c.path, c.family, c.introduced) == (own.path, own.family, own.introduced)
        and any(not is_import_note(m) and _uses(tree, m, names, module) for m in c.members)
    ]
    return min(
        users,
        key=lambda c: (-max(m.severity.rank for m in c.members), c.start_line),
        default=None,
    )


def fold_imports(clusters: list[Cluster], head: Snapshot) -> list[Cluster]:
    """Move notes about an import to the finding about a use of that same module.

    "This file imports subprocess" tells a reviewer nothing that "line 18 runs a shell command"
    does not. Only when nothing else was reported about the module is the note worth a finding of
    its own. So it stays one unless the other finding is in the same file, belongs to the same
    problem family, uses the very name that this import defines, and is equally new or old.
    The distance does not matter, because the name already ties them together.
    """
    trees: dict[str, ast.Module | None] = {}
    kept = []
    for cluster in clusters:
        users: list[tuple[Cluster, ScannerFinding]] = []
        if all(is_import_note(m) for m in cluster.members):
            if cluster.path not in trees:
                trees[cluster.path] = _parse(head.files[cluster.path])
            tree = trees[cluster.path]
            if tree is not None:
                users = _users(cluster, clusters, tree)
        if not users:
            kept.append(cluster)
        for user, note in users:
            if note not in user.imports:
                user.imports.append(note)
    return kept


def _users(
    own: Cluster, clusters: list[Cluster], tree: ast.Module
) -> list[tuple[Cluster, ScannerFinding]]:
    """The finding that each note of ``own`` belongs to. Empty if only one of them has none."""
    out = []
    for note in own.members:
        modules = sorted(_imported(tree, note))
        found = [_user_of(module, note, own, clusters, tree) for module in modules]
        users = [user for user in found if user is not None]
        if not users or len(users) < len(found):
            return []  # a module whose only trace is this note
        out += [(user, note) for user in users]
    return out
