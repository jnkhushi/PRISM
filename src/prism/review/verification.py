"""The independent verifier's contract (AGENT_ARCHITECTURE §8), without any model or provider.

A verifier is given one finding and fresh evidence, and tries to *disprove* it. What it says is
a claim, never a verdict: ``verdicts.decide`` applies fixed rules to the answers that survive
the checks here. The whole module is deterministic and makes no network call.

How hostile repository text is kept from steering the outcome:

- The verifier gets code as data inside JSON, with secrets removed, and may answer only with
  the fields below. Anything else is refused.
- An answer counts only if it quotes real lines from the evidence it was given. Lines that
  hold nothing but comments or text are not evidence: "# input is validated" proves nothing.
- It never sees who reported the finding or how sure they were.
- Whether the pull request introduced the problem is computed from the diff, not asked.
- It cannot dismiss a HIGH or CRITICAL finding, and it cannot raise one that fails the rules.
"""

import ast
import io
import tokenize
from enum import StrEnum
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from prism.review.models import Severity
from prism.review.redaction import Redactor
from prism.review.source import ReviewSource

MAX_PACK_LINES = 400
MAX_PACK_CHARS = 30_000
MAX_CALLERS = 5
WINDOW = 30  # lines on each side when the enclosing function cannot be found


class CheckQuestion(StrEnum):
    SOURCE_ATTACKER_CONTROLLED = "SOURCE_ATTACKER_CONTROLLED"
    PATH_EXISTS = "PATH_EXISTS"
    SANITIZED = "SANITIZED"
    REACHABLE = "REACHABLE"
    FRAMEWORK_PROTECTED = "FRAMEWORK_PROTECTED"
    TEST_OR_DEAD_CODE = "TEST_OR_DEAD_CODE"
    IMPACT_PLAUSIBLE = "IMPACT_PLAUSIBLE"


Answer = Literal["YES", "NO", "UNKNOWN", "NOT_APPLICABLE"]


class _Strict(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class EvidenceAnchor(_Strict):
    path: str = Field(max_length=1024)
    line: int = Field(ge=1)
    quote: str = Field(min_length=1, max_length=400)


class CheckItem(_Strict):
    question: CheckQuestion
    answer: Answer
    evidence: tuple[EvidenceAnchor, ...] = Field(default=(), max_length=5)
    note: str = Field(default="", max_length=400)


class VerificationResult(_Strict):
    """Exactly what a verifier may return."""

    claim_holds: Literal["HOLDS", "REFUTED", "UNDETERMINED"]
    checklist: tuple[CheckItem, ...] = Field(max_length=len(CheckQuestion))
    summary: str = Field(default="", max_length=800)


class PackLine(_Strict):
    n: int
    text: str
    code: bool  # False for blank lines, comments and bare text


class PackSection(_Strict):
    role: str  # "finding", "caller" or "before_this_change"
    path: str
    lines: tuple[PackLine, ...]


class EvidencePack(_Strict):
    """Everything a verifier may see about one finding. Secrets are already removed."""

    category: str
    cwe: str | None
    title: str
    path: str
    start_line: int
    end_line: int
    sections: tuple[PackSection, ...]
    truncated: bool


class VerifierState(StrEnum):
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"  # no usable answer: refused, malformed, timed out or unreachable
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"


class VerifierOutcome(_Strict):
    state: VerifierState
    result: VerificationResult | None = None
    error: str = ""  # a fixed PRISM phrase, never model or provider text


class Verifier(Protocol):
    def verify(self, pack: EvidencePack) -> VerifierOutcome: ...


class CheckedVerification(_Strict):
    """A verifier's answers after checking them against the evidence."""

    state: VerifierState
    claim_holds: str = "UNDETERMINED"
    answers: dict[CheckQuestion, Answer] = Field(default_factory=dict)
    discarded: int = 0  # answers whose quotes did not match the evidence


# --- Evidence pack --------------------------------------------------------------------------------


def _code_lines(text: str) -> set[int]:
    """Line numbers that hold code, not only comments or a bare string such as a docstring."""
    lines: set[int] = set()
    ignored = {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
    statement: list[tokenize.TokenInfo] = []

    def flush() -> None:
        if any(t.type != tokenize.STRING for t in statement):
            for t in statement:
                lines.update(range(t.start[0], t.end[0] + 1))
        statement.clear()

    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
                flush()
            elif token.type not in ignored:
                statement.append(token)
    except tokenize.TokenError, SyntaxError:
        return set()  # not valid Python: nothing in it can serve as proof
    return lines


def _functions(text: str) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    try:
        tree = ast.parse(text)
    except SyntaxError, ValueError, RecursionError, MemoryError:
        return []
    return [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)]


def _span(node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[int, int]:
    first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
    return first, node.end_lineno or node.lineno


def _calls(node: ast.AST, name: str) -> bool:
    return any(
        isinstance(n, ast.Call)
        and (getattr(n.func, "id", None) == name or getattr(n.func, "attr", None) == name)
        for n in ast.walk(node)
    )


def build_pack(
    *,
    category: str,
    cwe: str | None,
    title: str,
    path: str,
    start_line: int,
    end_line: int,
    source: ReviewSource,
    redactor: Redactor,
) -> EvidencePack:
    """Collect the enclosing function, its callers in changed files, and its earlier version."""
    budget_lines, budget_chars, truncated = MAX_PACK_LINES, MAX_PACK_CHARS, False
    sections: list[PackSection] = []
    head = source.head

    def add(role: str, where: str, text: str, first: int, last: int) -> None:
        nonlocal budget_lines, budget_chars, truncated
        code = _code_lines(text)
        all_lines = text.split("\n")
        out = []
        for n in range(max(1, first), min(len(all_lines), last) + 1):
            shown = redactor.line(where, n, all_lines[n - 1])
            if role == "before_this_change":
                shown = redactor.text(all_lines[n - 1])  # head line numbers do not apply
            if budget_lines <= 0 or len(shown) > budget_chars:
                truncated = True
                break
            budget_lines -= 1
            budget_chars -= len(shown)
            out.append(PackLine(n=n, text=shown, code=n in code))
        if out:
            sections.append(PackSection(role=role, path=where, lines=tuple(out)))

    text = head.files[path]
    enclosing = [f for f in _functions(text) if _span(f)[0] <= start_line <= _span(f)[1]]
    function = max(enclosing, key=lambda f: f.lineno, default=None)  # the innermost one
    if function is None:
        add("finding", path, text, start_line - WINDOW, end_line + WINDOW)
    else:
        first, last = _span(function)
        # A very long function is cut around the finding, not from its top.
        if last - first > MAX_PACK_LINES // 2:
            first = max(first, start_line - MAX_PACK_LINES // 4)
            last = min(last, end_line + MAX_PACK_LINES // 4)
            truncated = True
        add("finding", path, text, first, last)
        found = 0
        for other in sorted(head.files):
            if not other.endswith((".py", ".pyi")):
                continue
            for candidate in _functions(head.files[other]):
                if found >= MAX_CALLERS:
                    break
                same = other == path and candidate.lineno == function.lineno
                if not same and _calls(candidate, function.name):
                    add("caller", other, head.files[other], *_span(candidate))
                    found += 1
        before = source.base.files.get(source.renames.get(path, path))
        if before is not None:
            for old in _functions(before):
                if old.name == function.name:
                    add("before_this_change", path, before, *_span(old))
                    break
    return EvidencePack(
        category=category,
        cwe=cwe,
        title=title,
        path=path,
        start_line=start_line,
        end_line=end_line,
        sections=tuple(sections),
        truncated=truncated,
    )


# --- Checking answers --------------------------------------------------------------------------


def _squash(text: str) -> str:
    return "".join(text.split())


def _valid(anchor: EvidenceAnchor, pack: EvidencePack) -> bool:
    """The quote is on that line of current code the verifier was shown, and it is code."""
    quote = _squash(anchor.quote)
    return bool(quote) and any(
        line.n == anchor.line and line.code and quote in _squash(line.text)
        for section in pack.sections
        if section.path == anchor.path and section.role != "before_this_change"
        for line in section.lines
    )


def check_outcome(outcome: VerifierOutcome, pack: EvidencePack) -> CheckedVerification:
    """Keep only answers backed by real evidence; every other answer becomes UNKNOWN."""
    if outcome.state is not VerifierState.COMPLETED or outcome.result is None:
        state = outcome.state
        if state is VerifierState.COMPLETED:
            state = VerifierState.FAILED
        return CheckedVerification(state=state)
    answers: dict[CheckQuestion, Answer] = {}
    discarded = 0
    for item in outcome.result.checklist:
        if item.question in answers:
            # Two answers to one question: neither can be trusted.
            answers[item.question] = "UNKNOWN"
            discarded += 1
            continue
        answer = item.answer
        if answer in ("YES", "NO") and not (
            item.evidence and all(_valid(a, pack) for a in item.evidence)
        ):
            answer = "UNKNOWN"
            discarded += 1
        answers[item.question] = answer
    return CheckedVerification(
        state=VerifierState.COMPLETED,
        claim_holds=outcome.result.claim_holds,
        answers=answers,
        discarded=discarded,
    )


# Answers that, with evidence, are a reason to dismiss a finding.
REFUTING: tuple[tuple[CheckQuestion, Answer], ...] = (
    (CheckQuestion.SANITIZED, "YES"),
    (CheckQuestion.REACHABLE, "NO"),
    (CheckQuestion.TEST_OR_DEAD_CODE, "YES"),
    (CheckQuestion.FRAMEWORK_PROTECTED, "YES"),
    (CheckQuestion.SOURCE_ATTACKER_CONTROLLED, "NO"),
)


def refuting_answer(checked: CheckedVerification) -> str | None:
    for question, answer in REFUTING:
        if checked.answers.get(question) == answer:
            return f"{question.value}={answer}"
    return None


def confirms(checked: CheckedVerification, *, introduced: bool) -> bool:
    """§8.4: the path exists, is not sanitised, is reachable, and this pull request added it."""
    return (
        checked.claim_holds == "HOLDS"
        and introduced
        and refuting_answer(checked) is None
        and checked.answers.get(CheckQuestion.PATH_EXISTS) == "YES"
        and checked.answers.get(CheckQuestion.SANITIZED) == "NO"
        and checked.answers.get(CheckQuestion.REACHABLE) == "YES"
    )


def priority(severity: Severity, introduced: bool) -> tuple[int, int]:
    """Order for spending a limited budget: the pull request's own worst findings first."""
    return (0 if introduced else 1, -severity.rank)
