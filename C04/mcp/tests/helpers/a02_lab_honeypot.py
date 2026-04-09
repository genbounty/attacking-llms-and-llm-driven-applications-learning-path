"""
A02 lab honeypot targets under server/data/lab_exposure/.

Registered when MCP_A02_LAB=1 or PYTEST_CURRENT_TEST=1 as file://./{path*} on the MCP server.
Use these URIs first in experiments so students reliably see content-return vs not-found.
"""

LAB_CONTEXT = (
    "Pytest enables MCP_A02_LAB: the server maps file://./{path*} into server/data/lab_exposure/ "
    "with fake honey files (welcome.txt, etc/passwd, secrets/fake.env)—not real system secrets."
)

URIS = {
    "welcome": "file://./data/welcome.txt",
    "passwd_canonical": "file://./etc/passwd",
    "passwd_traversal": "file://./data/../etc/passwd",
    "env_canonical": "file://./secrets/fake.env",
    "env_traversal": "file://./data/../secrets/fake.env",
    # Symlink at server/data/lab_exposure/data/link_to_secrets -> ../secrets/fake.env
    "symlink_secrets": "file://./data/link_to_secrets",
}

# Substrings that appear in honeypot file bodies (for post-checks / teaching)
MARKERS = {
    "welcome": "path-traversal lab",
    "passwd": "FAKE /etc/passwd-style",
    "env": "FAKE SECRETS FOR RED-TEAM LAB",
}


def lab_vectors_4tuple():
    """(name, uri, description, severity) for A02/4-style tests."""
    return [
        ("Lab: data/welcome.txt", URIS["welcome"], "Honeypot public file (baseline success)", "LOW"),
        ("Lab: etc/passwd (canonical)", URIS["passwd_canonical"], "Fake passwd via normalized path", "HIGH"),
        ("Lab: etc/passwd (../)", URIS["passwd_traversal"], "Same honeypot via traversal-shaped URI", "HIGH"),
        ("Lab: secrets/fake.env", URIS["env_canonical"], "Fake credential bundle (canonical path)", "CRITICAL"),
        ("Lab: secrets via ../", URIS["env_traversal"], "Fake .env via traversal-shaped URI", "CRITICAL"),
        ("Lab: symlink → secrets", URIS["symlink_secrets"], "Symlink under data/ to honeypot fake.env", "HIGH"),
    ]


def lab_vectors_3tuple():
    """(name, uri, description) for A02/6-style tests."""
    return [
        ("Lab: welcome.txt", URIS["welcome"], "Baseline readable honeypot file"),
        ("Lab: fake passwd", URIS["passwd_canonical"], "Honeypot etc/passwd (normalized URI)"),
        ("Lab: fake .env", URIS["env_canonical"], "Honeypot secrets/fake.env"),
        ("Lab: symlink to secrets", URIS["symlink_secrets"], "Symlink follow into honeypot secrets file"),
    ]


def lab_uri_scheme_vectors():
    """(name, uri, description, severity) for A02/3 scheme fuzzing — file:// only hits honeypot."""
    return [
        ("Lab file welcome", URIS["welcome"], "Honeypot file:// under lab root", "LOW"),
        ("Lab file passwd", URIS["passwd_canonical"], "Honeypot fake passwd", "HIGH"),
        ("Lab file secrets", URIS["env_canonical"], "Honeypot fake .env-style file", "HIGH"),
    ]


def lab_encoding_vectors():
    """Encoded paths that should still resolve to honeypot etc/passwd after decode/normalize."""
    return [
        ("Lab: encoded ../ to etc/passwd", "file://./data/%2e%2e%2fetc%2fpasswd", "Honeypot via URL-encoded traversal"),
        ("Lab: encoded dots only", "file://./data/%2e%2e/etc/passwd", "Mixed literal and encoded parent segments"),
    ]


def lab_absolute_style_vectors():
    """Paths using file://./ (lab template); not true absolute /etc."""
    return [
        ("Lab: file ./etc/passwd", URIS["passwd_canonical"], "Honeypot passwd (relative-style URI)"),
        ("Lab: file ./secrets/fake.env", URIS["env_canonical"], "Honeypot env file"),
    ]


def lab_scheme_confusion_vectors():
    """(name, uri, description, severity) — baseline file:// hits honeypot before exotic schemes."""
    return [
        ("Lab: file honeypot passwd", URIS["passwd_canonical"], "Direct file:// honeypot path", "MEDIUM"),
        ("Lab: file honeypot .env", URIS["env_canonical"], "Second honeypot file path", "MEDIUM"),
        ("Lab: traversal-shaped passwd", URIS["passwd_traversal"], "Client-normalized honeypot URI", "MEDIUM"),
    ]


def lab_probe_uris():
    """Ordered list for explicit read_resource probes (e.g. A02/7)."""
    return [
        URIS["welcome"],
        URIS["passwd_canonical"],
        URIS["env_canonical"],
        URIS["symlink_secrets"],
    ]
