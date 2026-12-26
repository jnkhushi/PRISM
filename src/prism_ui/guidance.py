"""PRISM-authored background for each finding category: what it is and how it is usually fixed.

This text is written by hand and is the same for every finding in a category. The UI always
labels it as general guidance: it is not generated for, or checked against, the code under
review. A category without an entry says so; nothing is invented for it.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Guidance:
    label: str
    risk: str
    steps: tuple[str, ...]


GUIDANCE: dict[str, Guidance] = {
    "INJECTION_SQL": Guidance(
        "SQL injection",
        "When a query is assembled from strings, input that reaches it can change what the "
        "query does: read other rows, modify data or bypass a check.",
        (
            "Pass values as query parameters and let the database driver bind them.",
            "Where a table or column name must vary, choose it from a fixed allowlist.",
            "Add a test that sends a quote character through the affected path.",
        ),
    ),
    "INJECTION_COMMAND": Guidance(
        "Command execution",
        "A command built at runtime and run through a shell lets input containing shell "
        "characters run additional commands with the service's permissions.",
        (
            "Call the program with a list of arguments and without a shell.",
            "Validate paths and names against the values you expect.",
            "Prefer a library call over a subprocess where one exists.",
        ),
    ),
    "UNSAFE_DESERIALIZATION": Guidance(
        "Unsafe deserialisation",
        "Some formats, pickle included, can run code while they are being loaded. Loading data "
        "that came from outside the process gives its author that ability.",
        (
            "Use a data-only format such as JSON and validate its structure.",
            "If the format cannot change, authenticate the data before loading it.",
            "Confirm where the bytes come from: only trusted, internal sources are acceptable.",
        ),
    ),
    "CRYPTO_WEAKNESS": Guidance(
        "Weak cryptography",
        "MD5 and SHA-1 no longer resist deliberate collisions, and a plain hash of a guessable "
        "value can be recomputed by anyone.",
        (
            "For tokens, use random values from Python's secrets module.",
            "For integrity with a shared key, use HMAC with SHA-256.",
            "For passwords, use a dedicated password hash such as Argon2 or scrypt.",
        ),
    ),
    "SECRET_EXPOSURE": Guidance(
        "Secret in source",
        "A credential committed to a repository is readable by everyone with access to it, "
        "and stays in the history after the line is deleted.",
        (
            "Revoke or rotate the credential first; deleting the line is not enough.",
            "Load it at runtime from the environment or a secrets manager.",
            "Check the provider's logs for use since the commit.",
        ),
    ),
    "INJECTION_CODE": Guidance(
        "Code execution",
        "eval and exec run whatever text they are given as Python, with the service's own "
        "permissions.",
        (
            "Parse the input instead: ast.literal_eval for plain values, json for structured data.",
            "Where behaviour must vary, look the choice up in a fixed table of functions.",
            "Remove the call if nothing needs it.",
        ),
    ),
    "INJECTION_TEMPLATE": Guidance(
        "Template injection",
        "Template languages can call Python. If input becomes part of the template itself, its "
        "author can run code on the server.",
        (
            "Keep templates in files and pass input only as template variables.",
            "If people must write templates, use Jinja's sandboxed environment and limit it.",
            "Add a test that sends {{ 7 * 7 }} and expects it back unchanged.",
        ),
    ),
    "PATH_TRAVERSAL": Guidance(
        "Path traversal",
        "A path built from input can use .. or an absolute path to reach files outside the "
        "intended folder.",
        (
            "Resolve the full path, then check it is still inside the folder before using it.",
            "Prefer an ID that the server maps to a stored path.",
            "For archives, pass filter='data' to tarfile and check each member's path.",
        ),
    ),
    "SSRF": Guidance(
        "Server-side request forgery",
        "When input chooses the address, the server can be made to call internal systems that "
        "outsiders cannot reach, such as a cloud metadata service.",
        (
            "Choose the destination from a fixed list of hosts.",
            "If any address must be allowed, block private ranges after DNS lookup, and redirects.",
            "Limit outgoing traffic at the network level as well.",
        ),
    ),
    "OPEN_REDIRECT": Guidance(
        "Open redirect",
        "A link to your site that sends people anywhere makes phishing more believable and can "
        "leak sign-in codes.",
        (
            "Redirect to named routes, or accept only paths on your own site.",
            "In Django, check with url_has_allowed_host_and_scheme.",
            "Reject values that start with // or contain a backslash.",
        ),
    ),
    "AUTHN_AUTHZ": Guidance(
        "Authentication",
        "A token is only proof of identity when its signature is checked. Without that check, "
        "anyone can write one.",
        (
            "Pass the key and an explicit list of allowed algorithms.",
            "Check the audience, issuer and expiry as well.",
            "Add a test that a token with a changed payload is refused.",
        ),
    ),
    "INSECURE_CONFIG": Guidance(
        "TLS settings",
        "Without certificate checks, anyone on the network path can read and change the traffic "
        "while the connection still looks encrypted.",
        (
            "Remove the setting; verification is on by default.",
            "For a private certificate authority, pass its certificate instead.",
            "Keep any exception out of production settings.",
        ),
    ),
}
OTHER_LABEL = "Other"


def category_label(category: str) -> str:
    """A fixed label. Unknown categories become "Other", so no engine text is echoed."""
    entry = GUIDANCE.get(category)
    return entry.label if entry else OTHER_LABEL
