"""Prints a token of a seeded person: `docker compose exec dev-idp python -m idp.mint u-t1-clerk`."""

from __future__ import annotations

import argparse
import json
import sys
from http.client import HTTPConnection


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m idp.mint")
    parser.add_argument("sub")
    parser.add_argument("--mfa", action="store_true", help="with a second factor")
    args = parser.parse_args()
    connection = HTTPConnection("127.0.0.1", 8081, timeout=5)
    body = json.dumps({"sub": args.sub, "mfa": args.mfa})
    connection.request("POST", "/token", body, {"Content-Type": "application/json"})
    response = connection.getresponse()
    answer = json.loads(response.read())
    if response.status != 200:
        print(answer, file=sys.stderr)
        return 1
    print(answer["access_token"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
