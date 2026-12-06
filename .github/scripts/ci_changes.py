"""Select Gate checks without treating unknown files as documentation."""

import os
import re
import subprocess
import sys


def classify(paths):
    if not paths:
        return True, True

    def documentation(path):
        return path in {"README.md", "CHANGELOG.md", "SECURITY.md"} or (
            path.endswith(".md") and path.startswith(("docs/", "benchmarks/"))
        )

    core = any(not documentation(path) for path in paths)
    # These jobs exercise the checked-out action with a fixed published binary,
    # not the current Go source. Include release tooling and CI policy changes.
    action = any(
        path in {"action.yml", "VERSION"}
        or path.startswith((".github/", "scripts/"))
        for path in paths
    )
    return core, action


def affected_checks(event, base, head, ref_type=""):
    if ref_type == "tag" or event not in {"push", "pull_request"} or any(
        not re.fullmatch(r"[0-9a-f]{40}", value) or value == "0" * 40
        for value in (base, head)
    ):
        return True, True
    comparison = f"{base}{'...' if event == 'pull_request' else '..'}{head}"
    try:
        changed = subprocess.run(
            ["git", "diff", "--name-only", "--no-renames", "-z", comparison, "--"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        print("Unable to determine changed files; running all checks.", file=sys.stderr)
        return True, True
    # NUL-delimited paths preserve spaces/newlines. Disabling rename detection
    # also classifies removed source paths when a file moves into documentation.
    return classify([os.fsdecode(path) for path in changed.split(b"\0") if path])


if __name__ == "__main__":
    core, action = affected_checks(
        os.environ.get("EVENT_NAME", ""),
        os.environ.get("BASE_SHA", ""),
        os.environ.get("HEAD_SHA", ""),
        os.environ.get("REF_TYPE", ""),
    )
    print(f"core={str(core).lower()}")
    print(f"action={str(action).lower()}")
