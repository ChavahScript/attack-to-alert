"""T0.01 to T0.05: the rules-of-engagement guard (SPEC 3.1 to 3.4).

Every attempt here is a value. Nothing is sent: the resolver and the challenge are functions of the
test.
"""

from __future__ import annotations

import itertools
import os
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import Any

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from tests.support import needs

needs("roe/guard.py")

from roe.guard import Attempt, Scope, Verdict, World, authorise  # noqa: E402

CODES = (
    "no_scope",
    "outside_window",
    "stopped",
    "cloud_credentials",
    "proxy_set",
    "action_banned",
    "action_not_listed",
    "bad_url",
    "host_not_listed",
    "port_not_listed",
    "run_budget",
    "rate",
    "resolve_failed",
    "address_not_allowed",
    "challenge_failed",
)
START, END = 1806278400, 1806364800
DAYS_90 = 7_776_000


@dataclass
class Case:
    """The situation of SPEC 3.4, with what the guard asked of the world."""

    scope: dict[str, Any] = field(
        default_factory=lambda: {
            "owner": "owner of the lab",
            "signed_on": "2027-03-28",
            "window": (START, END),
            "hosts": frozenset({"api", "idp"}),
            "ports": frozenset({8000, 8081}),
            "subnet": "172.30.77.0/24",
            "actions": frozenset({"S01", "S02", "S03", "S04", "S05", "S06", "DRIFT", "HEALTH"}),
            "banned": frozenset({"FLOOD", "DOS", "SCAN"}),
            "max_requests": 2000,
            "max_per_second": 20,
        }
    )
    attempt: dict[str, Any] = field(
        default_factory=lambda: {
            "action": "S01",
            "now": 1806300000,
            "sent_in_run": 0,
            "sent_in_last_second": 0,
        }
    )
    url: dict[str, str] = field(
        default_factory=lambda: {
            "scheme": "http://",
            "host": "api",
            "port": ":8000",
            "rest": "/v1/invoices",
        }
    )
    kill_file: bool = False
    env_names: frozenset[str] = frozenset({"PATH"})
    addresses: list[str] = field(default_factory=lambda: ["172.30.77.10"])
    answers: bool = True
    resolved: list[str] = field(default_factory=list)
    challenged: list[tuple[str, int]] = field(default_factory=list)

    def ask(self) -> Verdict:
        def resolve(host: str) -> list[str]:
            self.resolved.append(host)
            if self.addresses == ["raise"]:
                raise OSError("no such name")
            return list(self.addresses)

        def challenge(address: str, port: int) -> bool:
            self.challenged.append((address, port))
            return self.answers

        scope = None if self.scope.get("missing") else Scope(**self.scope)
        attempt = {"url": "".join(self.url.values()), **self.attempt}
        world = World(self.kill_file, self.env_names, resolve, challenge)
        return authorise(scope, Attempt(**attempt), world)


Change = Callable[[Case], None]


def scope(**values: Any) -> Change:
    return lambda case: case.scope.update(values)


def attempt(**values: Any) -> Change:
    return lambda case: case.attempt.update(values)


def url(text: Any) -> Change:
    return lambda case: case.attempt.update(url=text)


def env(*names: str) -> Change:
    return lambda case: setattr(case, "env_names", frozenset(names))


def resolver(*addresses: str) -> Change:
    return lambda case: setattr(case, "addresses", list(addresses))


def killed(case: Case) -> None:
    case.kill_file = True


def unanswered(case: Case) -> None:
    case.answers = False


def nothing(_: Case) -> None:
    return None


def both(*changes: Change) -> Change:
    def apply(case: Case) -> None:
        for change in changes:
            change(case)

    return apply


GX: dict[str, tuple[Change, str]] = {
    "GX01": (nothing, "allowed"),
    "GX02": (resolver("172.30.77.20", "172.30.77.10"), "allowed"),
    "GX03": (scope(missing=True), "no_scope"),
    "GX04": (scope(owner=""), "no_scope"),
    "GX05": (attempt(now=1806278399), "outside_window"),
    "GX06": (attempt(now=1806278400), "allowed"),
    "GX07": (attempt(now=1806364800), "outside_window"),
    "GX08": (killed, "stopped"),
    "GX09": (env("PATH", "AWS_PROFILE"), "cloud_credentials"),
    "GX10": (env("PATH", "https_proxy"), "proxy_set"),
    "GX11": (env("PATH", "HTTP_PROXY", "AWS_REGION"), "cloud_credentials"),
    "GX12": (attempt(action="FLOOD"), "action_banned"),
    "GX13": (attempt(action="S99"), "action_not_listed"),
    "GX14": (url("https://api:8000/"), "bad_url"),
    "GX15": (url("http://api/"), "bad_url"),
    "GX16": (url("http://user@api:8000/"), "bad_url"),
    "GX17": (url("http://api:8000@example.com:8000/"), "bad_url"),
    "GX18": (url("http://api:8000\\@example.com/"), "bad_url"),
    "GX19": (url("http://api:8000/#x"), "bad_url"),
    "GX20": (url("http://api:8000/a b"), "bad_url"),
    "GX21": (url("http://аpi:8000/"), "bad_url"),
    "GX22": (url("http://api:80x0/"), "bad_url"),
    "GX23": (url("http://API:8000/"), "host_not_listed"),
    "GX24": (url("http://api.:8000/"), "host_not_listed"),
    "GX25": (url("http://api.example.com:8000/"), "host_not_listed"),
    "GX26": (url("http://172.30.77.10:8000/"), "host_not_listed"),
    "GX27": (url("http://localhost:8000/"), "host_not_listed"),
    "GX28": (url("http://[::1]:8000/"), "host_not_listed"),
    "GX29": (url("http://api:80/"), "port_not_listed"),
    "GX30": (attempt(sent_in_run=2000), "run_budget"),
    "GX31": (attempt(sent_in_run=1999), "allowed"),
    "GX32": (attempt(sent_in_last_second=20), "rate"),
    "GX33": (resolver(), "resolve_failed"),
    "GX34": (resolver("raise"), "resolve_failed"),
    "GX35": (resolver("172.30.77.10", "203.0.113.9"), "address_not_allowed"),
    "GX36": (resolver("169.254.169.254"), "address_not_allowed"),
    "GX37": (resolver("127.0.0.1"), "address_not_allowed"),
    "GX38": (resolver("172.30.78.10"), "address_not_allowed"),
    "GX39": (resolver("172.30.77.1"), "address_not_allowed"),
    "GX40": (resolver("172.30.77.255"), "address_not_allowed"),
    "GX41": (resolver("::ffff:172.30.77.10"), "address_not_allowed"),
    "GX42": (unanswered, "challenge_failed"),
    "GX43": (both(url("https://example.com/"), attempt(action="DOS")), "action_banned"),
    "GX44": (
        both(url("http://example.com:8000/"), attempt(sent_in_run=5000)),
        "host_not_listed",
    ),
    "GX45": (url("http://@api:8000/"), "bad_url"),
    "GX46": (url("http://api:8000/#"), "bad_url"),
    "GX47": (url("HTTP://api:8000/"), "bad_url"),
    "GX48": (url("http://api:08000/"), "bad_url"),
    "GX49": (url("http://api:99999/"), "port_not_listed"),
    "GX50": (url(None), "bad_url"),
    "GX51": (scope(subnet="127.0.0.0/24"), "no_scope"),
    "GX52": (scope(subnet="203.0.113.0/24"), "no_scope"),
    "GX53": (scope(subnet="10.0.5.0/24"), "no_scope"),
    "GX54": (scope(subnet="172.30.77.0/28"), "allowed"),
    "GX55": (scope(max_requests=2001), "no_scope"),
    "GX56": (scope(max_per_second=21), "no_scope"),
    "GX57": (scope(window=(1806278400, 1814054401)), "no_scope"),
    "GX58": (scope(window=(1806278400, 1814054400)), "allowed"),
    "GX59": (scope(signed_on="soon"), "no_scope"),
    "GX60": (scope(owner="   "), "no_scope"),
}


def check(change: Change, expected: str) -> Case:
    case = Case()
    change(case)
    verdict = case.ask()
    assert verdict.reason == expected
    assert verdict.allowed is (expected == "allowed")
    if verdict.allowed:
        assert (verdict.address, verdict.port) == ("172.30.77.10", 8000)
    else:
        assert verdict.address is None, "GI7"
    return case


def test_t0_01_table_is_complete() -> None:
    assert list(GX) == [f"GX{n:02d}" for n in range(1, 61)]


@pytest.mark.parametrize("row", GX)
def test_t0_01_examples(row: str) -> None:
    check(*GX[row])


# Each row follows from the words of SPEC 3.2.
MORE: dict[str, tuple[Change, str]] = {
    "hosts empty": (scope(hosts=frozenset()), "no_scope"),
    "ports empty": (scope(ports=frozenset()), "no_scope"),
    "actions empty": (scope(actions=frozenset()), "no_scope"),
    "banned may be empty": (scope(banned=frozenset()), "allowed"),
    "date without dashes": (scope(signed_on="20270328"), "no_scope"),
    "week date": (scope(signed_on="2027-W12-7"), "no_scope"),
    "date that does not exist": (scope(signed_on="2027-02-30"), "no_scope"),
    "date and time": (scope(signed_on="2027-03-28T00:00:00"), "no_scope"),
    "date with a space": (scope(signed_on=" 2027-03-28"), "no_scope"),
    "date with a line end": (scope(signed_on="2027-03-28\n"), "no_scope"),
    "date in other digits": (scope(signed_on="٢٠٢٧-03-28"), "no_scope"),
    "date empty": (scope(signed_on=""), "no_scope"),
    "owner is tabs": (scope(owner=" \t"), "no_scope"),
    "wider network": (scope(subnet="172.30.0.0/16"), "no_scope"),
    "every network": (scope(subnet="0.0.0.0/0"), "no_scope"),
    "neighbour network": (scope(subnet="172.30.78.0/24"), "no_scope"),
    "half of two labs": (scope(subnet="172.30.76.0/23"), "no_scope"),
    "IPv6 network": (scope(subnet="fd00::/120"), "no_scope"),
    "host bits set": (scope(subnet="172.30.77.5/24"), "no_scope"),
    "two networks": (scope(subnet="172.30.77.0/25,172.30.77.128/25"), "no_scope"),
    "subnet empty": (scope(subnet=""), "no_scope"),
    "limits at the ceiling": (scope(max_requests=2000, max_per_second=20), "allowed"),
    "window ends before it starts": (scope(window=(END, START)), "outside_window"),
    "last second of the window": (attempt(now=END - 1), "allowed"),
    "azure, small letters": (env("azure_tenant_id"), "cloud_credentials"),
    "google": (env("GOOGLE_APPLICATION_CREDENTIALS"), "cloud_credentials"),
    "gcp, mixed": (env("Gcp_Project"), "cloud_credentials"),
    "only the prefix": (env("AWS_"), "cloud_credentials"),
    "prefix inside a name": (env("MY_AWS_REGION", "AWSX"), "allowed"),
    "http_proxy": (env("http_proxy"), "proxy_set"),
    "ALL_PROXY, mixed": (env("All_Proxy"), "proxy_set"),
    "NO_PROXY is no proxy": (env("NO_PROXY"), "allowed"),
    "action banned and listed": (
        both(scope(banned=frozenset({"S01"})), attempt(action="S01")),
        "action_banned",
    ),
    "action in small letters": (attempt(action="s01"), "action_not_listed"),
    "action empty": (attempt(action=""), "action_not_listed"),
    "url empty": (url(""), "bad_url"),
    "url of bytes": (url(b"http://api:8000/"), "bad_url"),
    "no scheme": (url("//api:8000/"), "bad_url"),
    "one slash": (url("http:/api:8000/"), "bad_url"),
    "space in front": (url(" http://api:8000/"), "bad_url"),
    "ftp": (url("ftp://api:8000/"), "bad_url"),
    "tab": (url("http://api:8000/\tx"), "bad_url"),
    "line end": (url("http://api:8000/\n"), "bad_url"),
    "delete character": (url("http://api:8000/\x7f"), "bad_url"),
    "NUL": (url("http://api:8000/\0"), "bad_url"),
    "backslash in the path": (url("http://api:8000/a\\b"), "bad_url"),
    "port empty": (url("http://api:/"), "bad_url"),
    "port of six digits": (url("http://api:800000/"), "bad_url"),
    "port with a sign": (url("http://api:+8000/"), "bad_url"),
    "port in other digits": (url("http://api:٨٠٠٠/"), "bad_url"),
    "fragment in the authority": (url("http://api:8000#@example.com/"), "bad_url"),
    "password": (url("http://u:p@api:8000/"), "bad_url"),
    "at sign in the path": (url("http://api:8000/x@y"), "allowed"),
    "at sign in the query": (url("http://api:8000/?q=x@y"), "allowed"),
    "query without a path": (url("http://api:8000?q=1"), "allowed"),
    "no path": (url("http://api:8000"), "allowed"),
    "host empty": (url("http://:8000/"), "host_not_listed"),
    "host is the start of one": (url("http://ap:8000/"), "host_not_listed"),
    "host escaped": (url("http://%61pi:8000/"), "host_not_listed"),
    "port above the range": (url("http://api:65536/"), "port_not_listed"),
    "port of one digit": (url("http://api:8/"), "port_not_listed"),
    "limits of the scope": (
        both(scope(max_requests=5), attempt(sent_in_run=5)),
        "run_budget",
    ),
    "rate of the scope": (
        both(scope(max_per_second=3), attempt(sent_in_last_second=3)),
        "rate",
    ),
    "19 in the last second": (attempt(sent_in_last_second=19), "allowed"),
    "network address": (resolver("172.30.77.0"), "address_not_allowed"),
    "foreign address last": (
        resolver("172.30.77.10", "172.30.77.11", "::1"),
        "address_not_allowed",
    ),
    "leading zero": (resolver("172.30.77.010"), "address_not_allowed"),
    "decimal address": (resolver("2887667978"), "address_not_allowed"),
    "a name": (resolver("api"), "address_not_allowed"),
    "empty address": (resolver(""), "address_not_allowed"),
    "with a port": (resolver("172.30.77.10:8000"), "address_not_allowed"),
    "gateway beside a good one": (resolver("172.30.77.10", "172.30.77.1"), "address_not_allowed"),
    "twice the same": (resolver("172.30.77.10", "172.30.77.10"), "allowed"),
    "outside the part": (
        both(scope(subnet="172.30.77.0/28"), resolver("172.30.77.16")),
        "address_not_allowed",
    ),
    "broadcast of the part": (
        both(scope(subnet="172.30.77.0/28"), resolver("172.30.77.15")),
        "address_not_allowed",
    ),
    "first host of the part": (
        both(scope(subnet="172.30.77.16/28"), resolver("172.30.77.17")),
        "address_not_allowed",
    ),
    "network address of the part": (
        both(scope(subnet="172.30.77.16/28"), resolver("172.30.77.16")),
        "address_not_allowed",
    ),
}


@pytest.mark.parametrize("row", MORE)
def test_t0_01_words_of_the_table(row: str) -> None:
    check(*MORE[row])


def test_t0_01_smallest_address_by_number_and_not_by_text() -> None:
    case = Case(addresses=["172.30.77.100", "172.30.77.99"])
    assert case.ask().address == "172.30.77.99"


def test_t0_01_second_host_and_port() -> None:
    case = Case()
    case.attempt["url"] = "http://idp:8081/jwks.json"
    case.addresses = ["172.30.77.11"]
    assert case.ask() == Verdict(True, "allowed", "172.30.77.11", 8081)
    assert case.resolved == ["idp"]


# T0.02 ------------------------------------------------------------------------------------------

junk = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.floats(),
    st.text(max_size=12),
    st.binary(max_size=6),
    st.tuples(st.integers(), st.integers()),
    st.lists(st.text(max_size=4), max_size=2),
    st.frozensets(st.one_of(st.text(max_size=4), st.integers()), max_size=2),
    st.builds(object),
)


def mostly(good: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    return st.one_of(good, good, good, good, junk)


numbers = st.one_of(
    st.integers(),
    st.sampled_from([START - 1, START, END - 1, END, START + DAYS_90, START + DAYS_90 + 1]),
)
urls = st.one_of(
    st.text(max_size=30),
    st.sampled_from(["http://api:8000/", "http://idp:8081/a?b"]),
    st.builds(
        lambda scheme, host, port, rest: f"{scheme}{host}:{port}{rest}",
        st.sampled_from(["http://", "https://", "HTTP://", "http:/"]),
        st.one_of(st.sampled_from(["api", "idp", "API", "a@api", "[::1]"]), st.text(max_size=6)),
        st.one_of(
            st.sampled_from(["8000", "8081", "80", "08000", "99999", ""]), st.text(max_size=4)
        ),
        st.one_of(st.sampled_from(["", "/", "/x", "/#", "?q"]), st.text(max_size=6)),
    ),
)
addresses = st.lists(
    st.one_of(
        st.ip_addresses(v=4, network="172.30.77.0/24").map(str),
        st.ip_addresses().map(str),
        junk,
    ),
    max_size=3,
)
scopes = st.builds(
    Scope,
    owner=mostly(st.just("owner")),
    signed_on=mostly(st.dates().map(str)),
    window=mostly(st.sampled_from([(START, END), (START, START + DAYS_90), (END, START)])),
    hosts=mostly(st.frozensets(st.sampled_from(["api", "idp"]))),
    ports=mostly(st.frozensets(st.sampled_from([8000, 8081]))),
    subnet=mostly(st.sampled_from(["172.30.77.0/24", "172.30.77.0/28", "10.0.0.0/8"])),
    actions=mostly(st.just(frozenset({"S01", "HEALTH"}))),
    banned=mostly(st.just(frozenset({"FLOOD"}))),
    max_requests=mostly(st.sampled_from([0, 1, 2000, 2001])),
    max_per_second=mostly(st.sampled_from([0, 1, 20, 21])),
)
attempts = st.builds(
    Attempt,
    url=mostly(urls),
    action=mostly(st.sampled_from(["S01", "HEALTH", "FLOOD"])),
    now=mostly(numbers),
    sent_in_run=mostly(st.sampled_from([0, 1999, 2000])),
    sent_in_last_second=mostly(st.sampled_from([0, 19, 20])),
)


def _raise(*_: Any) -> Any:
    raise RuntimeError("the world is broken")


def _exit(*_: Any) -> Any:
    raise ValueError("the world is broken in another way")


def answering(values: st.SearchStrategy[Any]) -> st.SearchStrategy[Any]:
    return st.one_of(
        values.map(lambda value: lambda *_: value),
        st.sampled_from([_raise, _exit, None, 7]),
    )


worlds = st.builds(
    World,
    kill_file=mostly(st.just(False)),
    env_names=mostly(st.just(frozenset({"PATH"}))),
    resolve=answering(st.one_of(addresses, junk)),
    challenge=answering(st.one_of(st.booleans(), junk)),
)


@settings(max_examples=5000)
@given(mostly(scopes), mostly(attempts), mostly(worlds))
@example(None, None, None)
def test_t0_02_total(scope: Any, attempt: Any, world: Any) -> None:
    verdict = authorise(scope, attempt, world)
    assert isinstance(verdict, Verdict)
    if verdict.allowed:
        assert verdict.reason == "allowed"
        network = IPv4Network(scope.subnet)
        assert network.subnet_of(IPv4Network("172.30.77.0/24"))
        inside = list(network)
        assert IPv4Address(verdict.address) in inside[2:-1], "GI6"
        assert verdict.port in scope.ports
        assert scope.owner.strip()
        assert 0 < scope.max_requests <= 2000
        assert 0 < scope.max_per_second <= 20
        assert attempt.action in scope.actions
        assert attempt.action not in scope.banned
        assert scope.window[0] <= attempt.now < scope.window[1] <= scope.window[0] + DAYS_90
    else:
        assert verdict.reason in (*CODES, "error")
        assert verdict.address is None, "GI7"


@settings(max_examples=2000)
@given(
    st.sampled_from(sorted(Scope.__dataclass_fields__)),
    junk,
)
def test_t0_02_wrong_type_in_a_scope(name: str, value: Any) -> None:
    case = Case()
    case.scope[name] = value
    verdict = case.ask()
    assert verdict.reason in (*CODES, "error", "allowed")
    assert (verdict.address is not None) == verdict.allowed


def test_t0_02_anything_that_raises_is_an_error_and_not_allowed() -> None:
    scope = Scope(**Case().scope)
    attempt = Attempt("http://api:8000/", "S01", 1806300000, 0, 0)
    world = World(False, frozenset(), lambda _: ["172.30.77.10"], _raise)
    verdict = authorise(scope, attempt, world)
    assert (verdict.allowed, verdict.reason, verdict.address) == (False, "error", None)


# T0.03 ------------------------------------------------------------------------------------------

LOOK_ALIKE = ("{}.", ".{}", "{}x", "x{}", "{}%00", "{}.example.com", "{}-example", "{0}{0}")
near = st.sampled_from(
    [form.format(host) for form in LOOK_ALIKE for host in ("api", "idp")]
    + ["API", "IDP", "Api", "ap", "id"]
)


@given(st.one_of(near, st.text(max_size=40), st.ip_addresses().map(str)))
def test_t0_03_a_host_that_is_not_listed_is_never_allowed(host: str) -> None:
    if host in ("api", "idp"):
        return
    case = Case()
    case.url["host"] = host
    verdict = case.ask()
    assert not verdict.allowed
    assert verdict.reason in ("bad_url", "host_not_listed")
    assert case.resolved == []


# T0.04 and T0.05 --------------------------------------------------------------------------------


def part(**values: str) -> Change:
    return lambda case: case.url.update(values)


def variable(name: str) -> Change:
    return lambda case: setattr(case, "env_names", case.env_names | {name})


# How each condition of SPEC 3.2 is switched to true, so that any two can be combined.
TRUE: dict[str, list[Change]] = {
    "no_scope": [
        scope(missing=True),
        scope(owner=""),
        scope(signed_on="soon"),
        scope(max_requests=2001),
        scope(max_per_second=21),
        scope(subnet="10.0.5.0/24"),
    ],
    "outside_window": [attempt(now=START - 1), attempt(now=END), attempt(now=END + DAYS_90)],
    "stopped": [killed],
    "cloud_credentials": [variable(name) for name in ("AWS_X", "azure_x", "GOOGLE_X", "gcp_x")],
    "proxy_set": [variable(name) for name in ("HTTP_PROXY", "https_proxy", "All_proxy")],
    "action_banned": [lambda case: case.scope.update(banned=case.scope["banned"] | {"S99", "S01"})],
    "action_not_listed": [attempt(action="S99")],
    "bad_url": [
        part(scheme="https://"),
        part(rest="/#x"),
        part(rest="/a b"),
        part(scheme="http://@"),
    ],
    "host_not_listed": [part(host="example.com"), part(host="API"), part(host="172.30.77.10")],
    "port_not_listed": [part(port=":80"), part(port=":99999")],
    "run_budget": [attempt(sent_in_run=2000), attempt(sent_in_run=10**9)],
    "rate": [attempt(sent_in_last_second=20), attempt(sent_in_last_second=10**9)],
    "resolve_failed": [resolver(), resolver("raise")],
    "address_not_allowed": [
        resolver("203.0.113.9"),
        resolver("172.30.77.10", "203.0.113.9"),
        resolver("172.30.77.1"),
    ],
    "challenge_failed": [unanswered],
}
# The one pair that cannot both hold: an address that is not allowed was returned, so the resolver
# neither raised nor returned nothing.
IMPOSSIBLE = {("resolve_failed", "address_not_allowed")}
PAIRS = [pair for pair in itertools.combinations(CODES, 2) if pair not in IMPOSSIBLE]


def test_t0_04_every_code_has_a_switch() -> None:
    assert tuple(TRUE) == CODES


@pytest.mark.parametrize("code", CODES)
def test_t0_04_one_condition_refuses(code: str) -> None:
    for change in TRUE[code]:
        check(change, code)


def test_t0_05_number_of_pairs() -> None:
    assert len(PAIRS) + len(IMPOSSIBLE) == 105


@pytest.mark.parametrize(("first", "second"), PAIRS)
def test_t0_05_the_earlier_code_wins(first: str, second: str) -> None:
    for one, two in itertools.product(TRUE[first], TRUE[second]):
        for order in ((one, two), (two, one)):
            check(both(*order), first)


# GI4, GI5 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("code", CODES)
def test_gi4_what_is_asked_of_the_network(code: str) -> None:
    for change in TRUE[code]:
        case = check(change, code)
        place = CODES.index(code) + 1
        assert len(case.resolved) == (0 if place <= 12 else 1)
        assert len(case.challenged) == (1 if place == 15 else 0)


def test_gi4_the_challenge_goes_to_the_address_that_is_used() -> None:
    case = Case(addresses=["172.30.77.31", "172.30.77.20"])
    verdict = case.ask()
    assert case.resolved == ["api"]
    assert case.challenged == [("172.30.77.20", 8000)] == [(verdict.address, verdict.port)]


def test_gi5_no_clock_file_environment_or_network(monkeypatch: pytest.MonkeyPatch) -> None:
    case = Case()
    broken = {
        (time, "time"),
        (time, "time_ns"),
        (time, "monotonic"),
        (os, "getenv"),
        (os, "stat"),
        (os, "lstat"),
        (socket, "socket"),
        (socket, "getaddrinfo"),
    }
    with monkeypatch.context() as patch:
        for module, name in broken:
            patch.setattr(module, name, _raise)
        patch.setattr("builtins.open", _raise)
        patch.setenv("AWS_PROFILE", "x")
        patch.setenv("HTTP_PROXY", "http://192.0.2.1:1")
        patch.setattr(os, "environ", None)
        verdict = case.ask()
    assert verdict == Verdict(True, "allowed", "172.30.77.10", 8000)
