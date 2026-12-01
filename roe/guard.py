# The rules-of-engagement guard (SPEC 3). Pure: everything it must look up arrives in World.
# It knows one network, the lab's, and answers "may this attempt be made, and to which address".
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from ipaddress import IPv4Network

LAB = IPv4Network("172.30.77.0/24")
MAX_WINDOW, MAX_REQUESTS, MAX_PER_SECOND = 7_776_000, 2_000, 20
CLOUD = ("AWS_", "AZURE_", "GOOGLE_", "GCP_")
PROXIES = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"})
DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
VISIBLE = re.compile(r'[!"$-\[\]-~]*')  # 0x21 to 0x7E without "#" and the backslash
URL = re.compile(r"http://([^/?@]*):([1-9][0-9]{0,4})(?:[/?].*)?")


@dataclass(frozen=True)
class Scope:
    owner: str
    signed_on: str
    window: tuple[int, int]
    hosts: frozenset[str]
    ports: frozenset[int]
    subnet: str
    actions: frozenset[str]
    banned: frozenset[str]
    max_requests: int
    max_per_second: int


@dataclass(frozen=True)
class Attempt:
    url: str
    action: str
    now: int
    sent_in_run: int
    sent_in_last_second: int


@dataclass(frozen=True)
class World:
    kill_file: bool
    env_names: frozenset[str]
    resolve: Callable[[str], list[str]]
    challenge: Callable[[str, int], bool]


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    reason: str
    address: str | None = None
    port: int | None = None


def authorise(scope: Scope | None, attempt: Attempt, world: World) -> Verdict:
    try:
        return _decide(scope, attempt, world)
    except Exception:
        return Verdict(False, "error")


def split_url(url: object) -> tuple[str, int] | None:
    # A text match and no URL library: libraries repair what must be refused here.
    if type(url) is not str or not VISIBLE.fullmatch(url) or not (m := URL.fullmatch(url)):
        return None
    return m[1], int(m[2])


def _decide(scope: Scope | None, attempt: Attempt, world: World) -> Verdict:
    if scope is None or not _signed(scope):
        return Verdict(False, "no_scope")
    host, port = split_url(attempt.url) or ("", 0)
    # SPEC 3.2, rows 2 to 12, in order. A limit must be known to hold ("not inside", never
    # "outside"), so that a value of another type is refused.
    checks: tuple[tuple[str, Callable[[], bool]], ...] = (
        ("outside_window", lambda: not _within(attempt.now, *scope.window)),
        ("stopped", lambda: world.kill_file is not False),
        ("cloud_credentials", lambda: any(name.startswith(CLOUD) for name in _upper(world))),
        ("proxy_set", lambda: not PROXIES.isdisjoint(_upper(world))),
        ("action_banned", lambda: attempt.action in scope.banned),
        ("action_not_listed", lambda: attempt.action not in scope.actions),
        ("bad_url", lambda: port == 0),
        ("host_not_listed", lambda: host not in scope.hosts),
        ("port_not_listed", lambda: port not in scope.ports),
        ("run_budget", lambda: not _within(attempt.sent_in_run, 0, scope.max_requests)),
        ("rate", lambda: not _within(attempt.sent_in_last_second, 0, scope.max_per_second)),
    )
    for code, refuse in checks:
        if refuse():
            return Verdict(False, code)
    try:
        found = world.resolve(host)
    except Exception:
        found = []
    if not found:
        return Verdict(False, "resolve_failed")
    # In numeric order, without the network address, the first host and the broadcast address.
    usable = [str(address) for address in IPv4Network(scope.subnet)][2:-1]
    if not isinstance(found, list | tuple) or any(address not in usable for address in found):
        return Verdict(False, "address_not_allowed")
    address = usable[min(usable.index(address) for address in found)]
    if world.challenge(address, port) is not True:
        return Verdict(False, "challenge_failed")
    return Verdict(True, "allowed", address, port)


def _signed(s: Scope) -> bool:
    try:
        (start, end), net = s.window, IPv4Network(s.subnet)
        return bool(
            s.owner.strip()
            and (DAY.fullmatch(s.signed_on) and date.fromisoformat(s.signed_on))
            and (s.hosts and s.ports and s.actions and _set_of(s.ports, int))
            and all(_set_of(v, str) for v in ({s.owner}, s.hosts, s.actions, s.banned))
            and {type(n) for n in (start, end, s.max_requests, s.max_per_second)} == {int}
            and end - start <= MAX_WINDOW
            and (s.max_requests <= MAX_REQUESTS and s.max_per_second <= MAX_PER_SECOND)
            and (net.subnet_of(LAB) and str(net) == s.subnet)
        )
    except Exception:
        return False


def _upper(world: World) -> set[str]:
    if not _set_of(world.env_names, str):
        raise TypeError("the names of the environment are not known")
    return {name.upper() for name in world.env_names}


def _within(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value < high


def _set_of(values: object, kind: type) -> bool:
    return isinstance(values, set | frozenset) and all(type(value) is kind for value in values)
