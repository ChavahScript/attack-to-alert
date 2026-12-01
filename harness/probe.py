"""The probe of SPEC 11.1 step 6, inside a harness container.

    python -m harness.probe --run R --attack S05

Every 2 s one fixed request with the attack's token and from its client (another one would be what
R08 looks for), until a person's decision or the token's end.
It prints the request id of each, and nothing about the answer: whether a probe was refused as
`session_revoked` is read from its event.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Callable, Iterator, Sequence

from harness.gate import refuse_unless_signed
from harness.lab import GuardedLab, run_folder
from payables import config
from roe.client import KEY_FILE, Client
from roe.load import load_scope
from scenarios.model import split_attack
from scenarios.steps.base import Lab

EVERY = 2.0
TOKEN_LIFE = 320


def probes(lab: Lab, marker: str, stop: Callable[[], bool]) -> Iterator[dict[str, object]]:
    token, agent = lab.kept("probe"), lab.kept("probeagent")
    ends = lab.now_ms() + TOKEN_LIFE * 1000
    while lab.now_ms() < ends and not stop():
        at = lab.now_ms()
        reply = lab.send(token, "GET", "/v1/invoices", query={"q": marker}, agent=agent)
        yield {"at": at, "request_id": reply.request_id}
        lab.wait(EVERY)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m harness.probe")
    parser.add_argument("--run", required=True)
    parser.add_argument("--attack", required=True)
    args = parser.parse_args(argv)
    action = split_attack(args.attack)[0]
    refuse_unless_signed(action)
    folder = run_folder(args.run)
    marker = json.loads((folder / "record.json").read_text(encoding="utf-8"))["marker"]
    client = Client(load_scope(), args.run, KEY_FILE.read_bytes())
    lab = GuardedLab(client, action, folder, config.RUN / "log" / "api.log", sleep=time.sleep)
    for probe in probes(lab, marker, (folder / "probe.stop").exists):
        print(json.dumps(probe), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
