# Boot interlock and compose lint (SPEC 4.3 and 4.4). Pure: callers read /proc, the environment
# and the output of `docker compose config`, and pass it in. What cannot be read is refused.
import json
import re
from collections.abc import Iterable, Iterator
from ipaddress import IPv4Address, IPv4Network
from posixpath import normpath
from typing import Any

LAB = IPv4Network("172.30.77.0/24")
CLOUD = ("AWS_", "AZURE_", "GOOGLE_", "GCP_")
CLOUD_FILES = (
    "/root/.aws/credentials",
    "/home/app/.aws/credentials",
    "/root/.config/gcloud",
    "/root/.azure",
)
BUILD = re.compile(r"main|weak:(C[0-9]{2}\.(F[1-5]|H|R)|PAIR[1-9]|W[0-9]{2}|EB[1-9])")
ROUTE4 = re.compile(r"\S+ 004D1EAC 00000000 [0-9A-F]+ \S+ \S+ \S+ 00FFFFFF \S+ \S+ \S+")
ROUTE6 = re.compile(
    r"([0-9a-f]{32}) ([0-9a-f]{2}) [0-9a-f]{32} .. [0-9a-f]{32} \S+ \S+ \S+ \S+ (\S+)"
)
GATEWAY = "com.docker.network.bridge.gateway_mode_"
HOMES = re.compile(
    r"/|/(users|home)(/[^/]+)?|/root|/(private/)?var(/root)?|/private|/system(/volumes)?"
)
SECRET_PARTS = frozenset({".aws", ".azure", ".config", ".docker", ".ssh", "gcloud"})
SOCKET_FOLDERS = frozenset({"/var/run", "/private/var/run", "/run"})
NAMESPACES = ("pid", "ipc", "uts", "userns_mode", "cgroup")
BUILD_KEY = re.compile(r"(?:a2a[._])?build(?:[._]name)?", re.IGNORECASE)
DEV_PORTS = ("8000", "5434")


def boot_reasons(
    env_names: Iterable[str],
    build: str | None,
    has_lab_key: bool,
    route4: str | None,
    route6: str | None,
    files: Iterable[str],
) -> list[str]:
    reasons = []
    if build is None or not BUILD.fullmatch(build):
        reasons.append("not_labelled")
    if has_lab_key is not True:
        reasons.append("no_lab_key")
    lines = (route4 or "").splitlines()
    if not lines or lines[0].split()[:3] != ["Iface", "Destination", "Gateway"]:
        reasons.append("route_unreadable")
    elif not all(ROUTE4.fullmatch(" ".join(line.split())) for line in lines[1:]):
        reasons.append("route_v4")
    if not all(_harmless6(line) for line in (route6 or "").splitlines()):
        reasons.append("route_v6")
    if any(_cloud(name) for name in env_names):
        reasons.append("cloud_variable")
    if any(f"{file}/".startswith(f"{known}/") for file in files for known in CLOUD_FILES):
        reasons.append("cloud_file")
    return reasons


def must_exit(build: str | None, reasons: list[str]) -> bool:
    # Only an image that says it is the fixed build may start all the same, and prints the list.
    return build != "main" and bool(reasons)


def _harmless6(line: str) -> bool:
    match = ROUTE6.fullmatch(" ".join(line.split()))
    if not match:
        return False
    address, length, device = int(match[1], 16), int(match[2], 16), match[3]
    link_local = length >= 10 and address >> 118 == 0xFE80 >> 6
    multicast = length >= 8 and address >> 120 == 0xFF
    return device == "lo" or link_local or multicast


def lint_compose(config: dict[str, Any], profile: str) -> list[str]:
    if profile not in ("lab", "dev"):
        raise ValueError("the profile is lab or dev")
    services = _dict(_dict(config).get("services"))
    if not services or not all(isinstance(service, dict) for service in services.values()):
        # Nothing to look at is not the same as nothing found.
        return ["CL13"] if profile == "dev" else ["CL03"]
    if profile == "dev":
        return ["CL13"] if any(_dev_fault(service) for service in services.values()) else []
    codes = set(_network_codes(_dict(config.get("networks")).get("lab")))
    for name, service in services.items():
        codes.update(_service_codes(name, service))
    addresses = [_fixed_address(service) for service in services.values()]
    if len(set(addresses)) < len(addresses):
        codes.add("CL03")
    for part in ("secrets", "configs", "volumes"):
        for item in _dict(config.get(part)).values():
            source = _dict(item).get("file", _dict(_dict(item).get("driver_opts")).get("device"))
            if _cloud(_dict(item).get("environment")) or _home_or_secret(source):
                codes.add("CL12")
            elif part == "volumes" and (source is not None or _dict(item).get("external")):
                codes.add("CL09")  # a folder of the host, or a volume of another project
    return sorted(codes)


def _network_codes(network: object) -> Iterator[str]:
    net = _dict(network)
    if net.get("internal") is not True:
        yield "CL04"
    options, ipam = _dict(net.get("driver_opts")), _dict(net.get("ipam")).get("config")
    modes = {options.get(GATEWAY + family) for family in ("ipv4", "ipv6")}
    subnets = [_dict(entry).get("subnet") for entry in ipam] if isinstance(ipam, list) else []
    bridge = net.get("driver", "bridge") == "bridge" and not net.get("enable_ipv6")
    if modes != {"isolated"} or subnets != [str(LAB)] or not bridge:
        yield "CL05"


def _service_codes(name: str, s: dict[str, Any]) -> Iterator[str]:
    if s.get("ports"):
        yield "CL01"
    if s.get("network_mode") is not None:
        yield "CL02"
    if set(_dict(s.get("networks"))) != {"lab"} or _fixed_address(s) not in list(LAB)[2:-1]:
        yield "CL03"
    for mount in _list(s.get("volumes")):
        yield from _mount_codes(name, mount)
    if s.get("use_api_socket"):
        yield "CL06"
    host = any(str(s.get(key)).startswith("host") for key in NAMESPACES)
    if (
        s.get("privileged")
        or host
        or any(s.get(k) for k in ("devices", "device_cgroup_rules", "gpus"))
    ):
        yield "CL07"
    if s.get("cap_add") or "ALL" not in _list(s.get("cap_drop")):
        yield "CL08"
    if s.get("read_only") is not True or s.get("volumes_from"):
        yield "CL09"
    policy = _dict(_dict(s.get("deploy")).get("restart_policy"))
    if s.get("restart") != "no" or policy.get("condition", "none") != "none":
        yield "CL10"
    if s.get("extra_hosts") or "docker.internal" in json.dumps(s).lower():
        yield "CL11"
    if any(_cloud(key) for key, _ in _pairs(s.get("environment"))):
        yield "CL12"


def _mount_codes(service: str, mount: object) -> Iterator[str]:
    # One code per mount, the most exact one. An unknown form of a mount is a writable place.
    entry = _dict(mount)
    kind, source = entry.get("type"), entry.get("source")
    if _socket(mount):
        yield "CL06"
    elif kind != "volume" and _home_or_secret(source):
        yield "CL12"
    elif entry.get("read_only") is not True and kind != "tmpfs":
        database = kind == "volume" and service == "db" and bool(source)
        run_folder = kind == "bind" and "/lab/run/" in f"/{normpath(str(source))}/"
        if not (database or run_folder):
            yield "CL09"


def _socket(mount: object) -> bool:
    entry = _dict(mount)
    source = _path(entry.get("source"))
    return "docker.sock" in str(mount).lower() or (
        entry.get("type") != "volume" and (source.endswith(".sock") or source in SOCKET_FOLDERS)
    )


def _home_or_secret(source: object) -> bool:
    path = _path(source)
    if source is None:
        return False
    if not path.startswith("/"):  # below the project folder, or not known
        return path in ("", ".") or path.startswith(("..", "~", "$"))
    return bool(HOMES.fullmatch(path)) or not SECRET_PARTS.isdisjoint(path.split("/"))


def _path(source: object) -> str:
    # The file system of a Mac does not tell capitals apart; Docker Desktop shows it in /host_mnt.
    if not isinstance(source, str) or not source:
        return ""
    path = re.sub(r"^/+", "/", normpath(source)).lower()
    return re.sub(r"^(/host_mnt|/system/volumes/data)+(?=/|$)", "", path) or "/"


def _dev_fault(s: dict[str, Any]) -> bool:
    for port in _list(s.get("ports")):
        entry = _dict(port)
        if entry.get("host_ip") != "127.0.0.1" or str(entry.get("published")) not in DEV_PORTS:
            return True
    args = _pairs(_dict(s.get("build")).get("args"))
    named = [*_pairs(s.get("environment")), *args, *_pairs(s.get("labels"))]
    # What is built here says its build name: a missing one counts as weak (4.3).
    unnamed = "build" in s and not any(BUILD_KEY.fullmatch(key) for key, _ in args)
    return (
        unnamed
        or str(s.get("network_mode")).startswith("host")
        or bool(s.get("use_api_socket"))
        or any(_socket(mount) for mount in _list(s.get("volumes")))
        or any(BUILD_KEY.fullmatch(key) and value != "main" for key, value in named)
        or any(value.startswith("weak:") for _, value in named)
        or any(key == "a2a.weak" and value != "false" for key, value in named)
    )


def _fixed_address(s: dict[str, Any]) -> IPv4Address | None:
    try:
        return IPv4Address(_dict(_dict(s.get("networks")).get("lab"))["ipv4_address"])
    except (KeyError, ValueError):
        return None


def _pairs(values: object) -> list[tuple[str, str]]:
    # Compose writes names and values as a map or as a list of NAME=value.
    if isinstance(values, dict):
        return [(str(key), str(value)) for key, value in values.items()]
    return [(key, value) for key, _, value in (str(item).partition("=") for item in _list(values))]


def _cloud(name: object) -> bool:
    return str(name).upper().startswith(CLOUD)


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    # A value of another form is kept as one unreadable item and not as nothing.
    if isinstance(value, list):
        return value
    return [value] if value else []
