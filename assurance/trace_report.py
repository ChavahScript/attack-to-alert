"""`make trace`: statements, controls and tests that do not lead to each other (SPEC 12.4)."""

from __future__ import annotations

import sys
import time

from assurance import gov, matrix
from assurance.trace import trace


def main() -> int:
    root = gov.ROOT
    try:
        controls = gov.controls(root)
        statuses = matrix.view(root, matrix.today(root, int(time.time()))).statuses
        found = trace(
            gov.statements(root),
            {name: c.tests for name, c in controls.items()},
            gov.existing_tests(root),
            statuses,
        )
    except gov.Invalid as error:
        print(error, file=sys.stderr)
        return 65
    for statement, control in found.unknown:
        print(f"{statement} names {control}, which does not exist")
    for statement in found.unexplained:
        print(f"{statement} names no control and does not say UNENFORCED")
    for control in found.unnamed:
        print(f"{control} is named by no statement")
    for control, test in found.missing:
        print(f"{control} names {test}, which does not exist")
    print(f"{found.enforced} of {found.total} statements are enforced by a check that passes today")
    return 1 if found.unknown or found.unexplained or found.missing or not found.total else 0


if __name__ == "__main__":
    sys.exit(main())
