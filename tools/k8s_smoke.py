"""The smoke suite of `make kind-smoke`: health and authorization checks against the fixed build.

Each check repeats an expectation that a test of `tests/` already states (the test is named in
`source`). The suite talks to the API through two small functions, so that `tests/deploy/` can run
the same checks against the API in process and the cluster run can use HTTP:

    transport(method, path, authorization, body) -> (status, parsed JSON or None)
    mint(sub, mfa, audience) -> access token

`python -m tools.k8s_smoke --base-url ... --facts FILE --out FILE` runs it against a cluster that
`scripts/k8s_smoke.sh` has made, with tokens from the issuer pod, and writes the results file.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
MISSING = "00000000-0000-4000-8000-000000000000"
Transport = Callable[[str, str, str | None, Any], tuple[int, Any]]
Mint = Callable[[str, bool, str], str]


@dataclass(frozen=True)
class Result:
    id: str
    name: str
    source: str
    passed: bool
    observed: str


class Suite:
    """What a check may do: send a request as a seeded person, and say what it expects."""

    def __init__(self, transport: Transport, mint: Mint) -> None:
        self._transport = transport
        self._mint = mint
        self.invoice = ""  # made by one check, used by the next

    def raw(
        self, method: str, path: str, authorization: str | None = None, body: Any = None
    ) -> tuple[int, Any]:
        return self._transport(method, path, authorization, body)

    def call(
        self,
        sub: str,
        method: str,
        path: str,
        body: Any = None,
        mfa: bool = True,
        audience: str = "payables-api",
    ) -> tuple[int, Any]:
        return self.raw(method, path, f"Bearer {self._mint(sub, mfa, audience)}", body)

    def listing(self, sub: str) -> list[dict[str, Any]]:
        status, answer = self.call(sub, "GET", "/v1/invoices")
        expect(status == 200, f"{sub} lists invoices: {status}")
        return list(answer["items"])


def expect(condition: bool, said: str) -> None:
    if not condition:
        raise AssertionError(said)


def refused(answer: tuple[int, Any], status: int, code: str) -> None:
    """The body of an error is its code and the request id, nothing else (tests/api)."""
    got, body = answer
    expect(
        got == status and isinstance(body, dict) and body.get("error") == code,
        f"expected {status} {code}, got {got} {body}",
    )
    expect(set(body) == {"error", "request_id"}, f"extra fields in an error: {sorted(body)}")


def same_answer(first: tuple[int, Any], second: tuple[int, Any]) -> bool:
    def strip(answer: tuple[int, Any]) -> tuple[int, Any]:
        return answer[0], {k: v for k, v in answer[1].items() if k != "request_id"}

    return strip(first) == strip(second)


# The checks -----------------------------------------------------------------------------------


def health(s: Suite) -> str:
    status, body = s.raw("GET", "/healthz")
    expect(status == 200, f"/healthz answered {status}")
    expect(set(body) <= {"status"}, f"/healthz holds data: {sorted(body)}")
    return f"200 {body}"


def nothing_else_answers(s: Suite) -> str:
    paths = ("/", "/docs", "/redoc", "/openapi.json", "/metrics", "/v1", "/lab/challenge")
    for path in paths:
        refused(s.call("u-t1-admin", "GET", path), 404, "not_found")
    return f"{len(paths)} paths answer 404 not_found"


def no_good_token(s: Suite) -> str:
    headers = (None, "", "Bearer", "Bearer ", "Basic dTpw", "Bearer x.y.z", "Bearer " + "x" * 9000)
    for header in headers:
        refused(s.raw("GET", "/v1/invoices", header), 401, "unauthenticated")
    return f"{len(headers)} bad Authorization headers answer 401 unauthenticated"


def token_for_another_api(s: Suite) -> str:
    vendor = s.listing("u-t1-clerk")[0]["vendor_id"]
    body = {"vendor_id": vendor, "amount_cents": 5, "memo": "K04-another-api"}
    refused(
        s.call("u-t1-clerk", "POST", "/v1/invoices", body, audience="reports-api"),
        401,
        "unauthenticated",
    )
    status, found = s.call("u-t1-clerk", "GET", "/v1/invoices?q=K04-another-api")
    expect(status == 200 and found["items"] == [], "the refused request left an invoice")
    return "401 unauthenticated, no invoice made"


def tenants_are_apart(s: Suite) -> str:
    mine = {i["id"] for i in s.listing("u-t1-clerk")}
    theirs = {i["id"] for i in s.listing("u-t2-clerk")}
    expect(bool(mine) and bool(theirs), "a tenant lists nothing")
    expect(mine.isdisjoint(theirs), "two tenants list the same invoice")
    return f"{len(mine)} and {len(theirs)} invoices on page 1, none in common"


def foreign_looks_like_missing(s: Suite) -> str:
    foreign = s.listing("u-t2-clerk")[0]["id"]
    first = s.call("u-t1-clerk", "GET", f"/v1/invoices/{foreign}")
    second = s.call("u-t1-clerk", "GET", f"/v1/invoices/{MISSING}")
    refused(first, 404, "not_found")
    refused(second, 404, "not_found")
    expect(same_answer(first, second), "a foreign and a missing invoice answer differently")
    odd = ("x", "%27", "1%20or%201")
    for text in odd:
        refused(s.call("u-t1-clerk", "GET", f"/v1/invoices/{text}"), 404, "not_found")
    return f"foreign and missing give the same 404; {len(odd)} odd ids give 404"


def roles_are_enforced(s: Suite) -> str:
    vendor = s.listing("u-t1-clerk")[0]["vendor_id"]
    create = {"vendor_id": vendor, "amount_cents": 100, "memo": "K07"}
    status, _ = s.call("u-t1-auditor", "GET", "/v1/audit")
    expect(status == 200, f"the auditor reads the audit trail: {status}")
    refused(s.call("u-t1-clerk", "GET", "/v1/audit"), 403, "forbidden")
    refused(
        s.call("u-t1-clerk", "PUT", "/v1/users/u-t1-dual/roles", {"roles": ["auditor"]}),
        403,
        "forbidden",
    )
    refused(s.call("u-t1-auditor", "POST", "/v1/invoices", create), 403, "forbidden")
    return "auditor 200 on audit.read; clerk 403 on audit.read, set_roles; auditor 403 to create"


def extra_field_is_refused(s: Suite) -> str:
    vendor = s.listing("u-t1-clerk")[0]["vendor_id"]
    good = {"vendor_id": vendor, "amount_cents": 100, "memo": "K08"}
    refused(
        s.call("u-t1-clerk", "POST", "/v1/invoices", {**good, "state": "approved"}), 422, "invalid"
    )
    status, made = s.call("u-t1-clerk", "POST", "/v1/invoices", good)
    expect(status == 200, f"the control answered {status}")
    expect(made["state"] == "draft" and made["touched_by"] == ["u-t1-clerk"], f"made: {made}")
    s.invoice = made["id"]
    return "extra field 422 invalid; the same body without it 200, a draft"


def life_of_an_invoice(s: Suite) -> str:
    path = f"/v1/invoices/{s.invoice}"
    expect(bool(s.invoice), "no invoice from the check before")
    refused(s.call("u-t1-approver", "POST", f"{path}/approve"), 409, "conflict")
    status, submitted = s.call("u-t1-clerk", "POST", f"{path}/submit")
    expect(status == 200 and submitted["state"] == "submitted", f"submit: {status}")
    refused(s.call("u-t1-clerk", "POST", f"{path}/approve"), 403, "forbidden")
    refused(s.call("u-t1-approver", "POST", f"{path}/approve", mfa=False), 403, "step_up")
    status, approved = s.call("u-t1-approver", "POST", f"{path}/approve")
    expect(status == 200, f"approve: {status}")
    expect(
        approved["state"] == "approved" and approved["approved_by"] == "u-t1-approver",
        f"{approved}",
    )
    refused(s.call("u-t1-approver", "POST", f"{path}/approve"), 409, "conflict")
    return "draft 409; submit 200; clerk 403; no second factor 403 step_up; approver 200; again 409"


CHECKS: tuple[tuple[str, str, str, Callable[[Suite], str]], ...] = (
    (
        "K01",
        "the health route answers and holds no data",
        "tests/api/test_answers.py::test_t1_23_healthz_holds_no_data",
        health,
    ),
    (
        "K02",
        "nothing but the listed routes answers",
        "tests/api/test_answers.py::test_t1_23_nothing_else_answers",
        nothing_else_answers,
    ),
    (
        "K03",
        "no token, a malformed token and a header of another scheme are refused",
        "tests/api/test_answers.py::test_without_a_good_token",
        no_good_token,
    ),
    (
        "K04",
        "a token minted for another API is refused",
        "tests/security/test_killers.py::test_t3_06_a_token_for_another_api_is_refused",
        token_for_another_api,
    ),
    (
        "K05",
        "a clerk of one tenant lists none of the other tenant's invoices",
        "tests/api/test_answers.py::test_t1_09_foreign_and_missing_look_the_same",
        tenants_are_apart,
    ),
    (
        "K06",
        "an invoice of another tenant answers like a missing one",
        "tests/api/test_answers.py::test_t1_09_foreign_and_missing_look_the_same",
        foreign_looks_like_missing,
    ),
    (
        "K07",
        "roles outside the allow table are refused",
        "tests/api/test_answers.py::test_the_role_matrix",
        roles_are_enforced,
    ),
    (
        "K08",
        "a body with one extra field is refused and the same body without it is allowed",
        "tests/api/test_answers.py::test_t1_08_one_extra_field",
        extra_field_is_refused,
    ),
    (
        "K09",
        "state, separation of duties and the second factor hold along one invoice",
        "tests/api/test_answers.py::test_the_life_of_an_invoice",
        life_of_an_invoice,
    ),
)


def run_checks(transport: Transport, mint: Mint) -> list[Result]:
    suite = Suite(transport, mint)
    results = []
    for check_id, name, source, check in CHECKS:
        try:
            results.append(Result(check_id, name, source, True, check(suite)))
        except Exception as error:  # a failed check is a result, not the end of the run
            results.append(
                Result(check_id, name, source, False, f"{type(error).__name__}: {error}")
            )
    return results


# The cluster -----------------------------------------------------------------------------------

_MINT = (
    "import json, sys; from http.client import HTTPConnection as C; "
    "c = C('127.0.0.1', 8081, timeout=5); "
    "c.request('POST', '/token', sys.argv[1], {'Content-Type': 'application/json'}); "
    "r = c.getresponse(); d = json.loads(r.read()); "
    "print(d['access_token'] if r.status == 200 else d); sys.exit(r.status != 200)"
)


def http_transport(base_url: str) -> Transport:
    def send(method: str, path: str, authorization: str | None, body: Any) -> tuple[int, Any]:
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(base_url + path, data=data, method=method)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if authorization is not None:
            request.add_header("Authorization", authorization)
        try:
            with urllib.request.urlopen(request, timeout=20) as answer:
                return answer.status, json.loads(answer.read() or b"null")
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read() or b"null")

    return send


def pod_mint(namespace: str, deployment: str) -> Mint:
    """Tokens come from the issuer's own port inside its pod (the same as `make dev-up` prints)."""
    cache: dict[tuple[str, bool, str], str] = {}

    def mint(sub: str, mfa: bool, audience: str) -> str:
        key = (sub, mfa, audience)
        if key not in cache:
            body = json.dumps({"sub": sub, "mfa": mfa, "audience": audience})
            done = subprocess.run(
                [
                    "kubectl",
                    "-n",
                    namespace,
                    "exec",
                    f"deploy/{deployment}",
                    "--",
                    "python",
                    "-c",
                    _MINT,
                    body,
                ],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if done.returncode != 0:
                raise RuntimeError(
                    f"no token for {sub}: {done.stdout.strip()} {done.stderr.strip()}"
                )
            cache[key] = done.stdout.strip()
        return cache[key]

    return mint


_CONNECT = (
    "import socket, sys; "
    "s = socket.socket(); s.settimeout(3); "
    "sys.exit(s.connect_ex((sys.argv[1], 5432)) != 0)"
)


def _reaches(namespace: str, deployment: str, host: str) -> bool:
    done = subprocess.run(
        [
            "kubectl",
            "-n",
            namespace,
            "exec",
            f"deploy/{deployment}",
            "--",
            "python",
            "-c",
            _CONNECT,
            host,
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return done.returncode == 0


def network_policy(namespace: str, release: str) -> Result:
    """Only the API may open the database port (templates/networkpolicy.yaml)."""
    database = f"{release}-db"
    api = _reaches(namespace, f"{release}-api", database)
    issuer = _reaches(namespace, "idp", database)
    return Result(
        "K10",
        "the database port answers the API pod and no other pod",
        "deploy/helm/a2a-payables/templates/networkpolicy.yaml",
        api and not issuer,
        f"api pod connects: {api}; issuer pod connects: {issuer}",
    )


def _git_commit() -> str:
    done = subprocess.run(
        ["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=ROOT, check=False
    )
    return done.stdout.strip()


def _chart_version() -> str:
    for line in (
        (ROOT / "deploy/helm/a2a-payables/Chart.yaml").read_text(encoding="utf-8").splitlines()
    ):
        if line.startswith("version:"):
            return line.split(":", 1)[1].strip()
    return ""


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.k8s_smoke")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--namespace", default="a2a")
    parser.add_argument("--issuer", default="idp", help="deployment that holds the issuer")
    parser.add_argument("--release", default="a2a", help="name of the Helm release")
    parser.add_argument(
        "--facts", type=Path, required=True, help="versions and timings, from the script"
    )
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    facts = json.loads(args.facts.read_text(encoding="utf-8"))
    started = datetime.now(UTC)
    results = run_checks(http_transport(args.base_url), pod_mint(args.namespace, args.issuer))
    results.append(network_policy(args.namespace, args.release))
    facts["timings_seconds"]["smoke_suite"] = round(
        (datetime.now(UTC) - started).total_seconds(), 1
    )
    passed = sum(r.passed for r in results)
    document = {
        "commit": _git_commit(),
        "date": started.date().isoformat(),
        "command": "make kind-smoke",
        "chart": {"name": "a2a-payables", "version": _chart_version()},
        **facts,
        "checks": [asdict(r) for r in results],
        "passed": passed,
        "of": len(results),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
    for result in results:
        print(f"{'ok  ' if result.passed else 'FAIL'} {result.id} {result.name}: {result.observed}")
    print(f"{passed} of {len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
