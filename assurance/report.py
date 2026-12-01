"""`make status`: today's status of every control, beside what out/ says."""

from __future__ import annotations

import sys
import time
from datetime import UTC, datetime

from assurance import gov, identifiers, matrix


def main() -> int:
    root = gov.ROOT
    try:
        now = matrix.view(root, matrix.today(root, int(time.time())))
        folder = root / "out"
        kept = matrix.view(root, matrix.read_basis(folder)) if folder.exists() else None
        late = gov.expired(gov.exceptions(root), datetime.now(UTC).date())
        catalogs = root / "gov" / "catalogs"
        wrong = identifiers.problems(now.controls.values(), identifiers.load(catalogs))
    except gov.Invalid as error:
        print(error, file=sys.stderr)
        return 65
    for name, status in now.statuses.items():
        before = kept.statuses[name] if kept else "no out/"
        print(f"{name}  {status:14}  out/: {before}")
    for item in late:
        print(f"exception {item} has expired")
    for problem in wrong:
        print(problem)
    print(f"{len(now.statuses)} controls, {len(late)} expired exceptions")
    print(f"{len(wrong)} identifier problems")
    return 1 if late or wrong else 0


if __name__ == "__main__":
    sys.exit(main())
