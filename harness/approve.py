"""The approval code of a plan, for table runs only (SPEC 11.1: approval is given at once).

    python -m harness.approve --plan <id>       inside the container `harness`

The container holds the lab key. Waiting for a person is measured in module C.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Sequence

from harness.gate import refuse_unless_signed
from payables import config
from respond.contain import approval_code

PLAN = re.compile(r"[0-9a-f]{16}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.approve")
    parser.add_argument("--plan", required=True)
    args = parser.parse_args(argv)
    refuse_unless_signed("HEALTH")
    if not PLAN.fullmatch(args.plan):
        print("not a plan", file=sys.stderr)
        return 2
    print(approval_code(config.key_file(config.LAB_KEY), args.plan))
    return 0


if __name__ == "__main__":
    sys.exit(main())
