"""A teardown surface counts as removed only on Docker's exact not-found answer, never on any inspect error."""

import re

_NOT_FOUND = re.compile(r"no such (object|container|volume|network)|network \S+ not found", re.IGNORECASE)


def absent(result) -> bool:
    error = result.stderr if isinstance(result.stderr, str) else (result.stderr or b"").decode("utf-8", "replace")
    return result.returncode != 0 and _NOT_FOUND.search(error) is not None
