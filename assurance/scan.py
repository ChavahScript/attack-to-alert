"""Running the scanners of docs/TESTING.md section 7: one job, one document of findings.

    python -m assurance.scan fetch gitleaks syft     pinned binaries into $A2A_SCANNERS
    python -m assurance.scan self-test secrets       planted finding found, empty target refused
    python -m assurance.scan run secrets             findings/secrets.json
    python -m assurance.scan none FILE               fails if the document holds a finding

Static scanners only. Nothing here starts anything, talks to the lab or sends code anywhere: the
tools that ask a service send package names and versions, the Semgrep registry only gets pack names.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from assurance import findings, inventory
from assurance.findings import Document, NothingScanned
from assurance.gov import ROOT

PACKS = ("p/python", "p/security-audit", "p/owasp-top-ten", "p/sql-injection", "p/jwt")
ADDRESS = re.compile(r"[^@\s]+@users\.noreply\.github\.com|noreply@github\.com")


def scanners() -> Path:
    return Path(os.environ.get("A2A_SCANNERS", "scratch/scanners")).resolve()


def tool(name: str) -> str:
    """The binary, from the folder of the pinned ones or from PATH. Missing is an error."""
    own = scanners() / name
    found = str(own) if own.exists() else shutil.which(name)
    if not found:
        raise FileNotFoundError(f"{name} is not installed (assurance.scan fetch, or its venv)")
    return found


def execute(
    command: Sequence[str], cwd: Path, codes: Sequence[int] = (0,)
) -> subprocess.CompletedProcess[str]:
    environment = {
        **os.environ,
        "SEMGREP_SEND_METRICS": "off",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
    }
    environment["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
    done = subprocess.run(
        command, cwd=cwd, capture_output=True, text=True, check=False, env=environment
    )
    if done.returncode not in codes:
        text = (done.stderr or done.stdout)[-400:]
        raise RuntimeError(f"{Path(command[0]).name} ended with {done.returncode}: {text}")
    return done


def version_of(name: str) -> str:
    argument = "version" if name in ("gitleaks", "syft", "grype") else "--version"
    done = execute([tool(name), argument], Path.cwd())
    found = re.search(r"\d+\.\d+\.\d+", done.stdout + done.stderr)
    return found[0] if found else "unknown"


# --- semgrep -------------------------------------------------------------------------------------


def semgrep(name: str, root: Path, configs: Sequence[str], targets: Sequence[str]) -> Document:
    command = [tool("semgrep"), "scan", "--json", "--quiet", "--metrics", "off"]
    command += ["--disable-version-check", *(a for c in configs for a in ("--config", c)), *targets]
    raw = json.loads(execute(command, root, (0, 1)).stdout)
    return findings.semgrep(name, raw)


def own_rules(root: Path, code: Path) -> Document:
    """The six own rules over a tree. `root` is where the rules are, `code` what is scanned."""
    return semgrep("semgrep-own", code, [str(root / "rules" / "semgrep" / "SG.yml")], ["."])


def rule_cases(root: Path, kind: str) -> dict[str, set[str]]:
    """For each file SGn_<kind>.py the rules that were found in it. Copied to where rules look."""
    with tempfile.TemporaryDirectory() as folder:
        code = Path(folder) / "payables"
        code.mkdir()
        for path in sorted((root / "rules" / "semgrep" / "tests").glob(f"SG?_{kind}.py")):
            shutil.copy(path, code / path.name)
        out: dict[str, set[str]] = {p.name: set() for p in sorted(code.iterdir())}
        for found in own_rules(root, Path(folder)).findings:
            out[Path(found.place).name].add(found.id.rsplit(".", 1)[-1])
        return out


def semgrep_own_test(root: Path) -> None:
    bad, good = rule_cases(root, "bad"), rule_cases(root, "good")
    for number in range(1, 7):
        if f"SG{number}" not in bad[f"SG{number}_bad.py"]:
            raise AssertionError(f"SG{number} does not find its bad file")
        if good[f"SG{number}_good.py"]:
            raise AssertionError(f"SG{number}_good.py: {sorted(good[f'SG{number}_good.py'])}")


def semgrep_stock_test(_: Path) -> None:
    with tempfile.TemporaryDirectory() as folder:
        # The line of W14, spelled out: a search text in an SQL string.
        (Path(folder) / "planted.py").write_text(
            "import subprocess, hashlib\n\n\ndef run(q, conn):\n"
            "    subprocess.run(q, shell=True)\n    hashlib.md5(q)\n"
            '    conn.cursor().execute("SELECT * FROM invoice WHERE memo = \'" + q + "\'")\n'
        )
        doc = semgrep("semgrep-stock", Path(folder), PACKS, ["."])
        if not doc.findings:
            raise AssertionError("the stock packs find nothing in the planted file")


# --- dependencies --------------------------------------------------------------------------------


def exported(root: Path) -> str:
    """Every locked third-party package, hashes kept, markers dropped: nothing is installed."""
    command = [
        "uv", "export", "--locked", "--all-groups", "--no-emit-project", "--no-header",
        "--no-annotate", "--format", "requirements-txt",
    ]  # fmt: skip
    text = execute(command, root).stdout
    return re.sub(r" ; [^\\\n]*?(?=\s*\\?\n)", "", text)


def pip_audit(root: Path, requirements: str, expected: int) -> Document:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "requirements.txt"
        path.write_text(requirements)
        command = [
            tool("pip-audit"), "--require-hashes", "--disable-pip", "--format", "json",
            "--progress-spinner", "off", "--requirement", str(path),
        ]  # fmt: skip
        raw = json.loads(execute(command, root, (0, 1)).stdout)
    return findings.pip_audit(raw, expected, datetime.now(UTC), version_of("pip-audit"))


def run_pip_audit(root: Path) -> Document:
    return pip_audit(root, exported(root), len(inventory.locked_packages(root)))


def pip_audit_test(root: Path) -> None:
    fixture = f"pyjwt==2.11.0 --hash=sha256:{'0' * 64}\n"
    doc = pip_audit(root, fixture, 1)
    if not any(f.place == "pyjwt" for f in doc.findings):
        raise AssertionError("pyjwt 2.11.0 has no finding")
    must_refuse(lambda: pip_audit(root, "# nothing\n", 1))


def osv(lock: Path, expected: int) -> Document:
    command = [
        tool("osv-scanner"), "scan", "source", "--format", "json", "--all-packages",
        "--lockfile", str(lock),
    ]  # fmt: skip
    done = execute(command, lock.parent, (0, 1, 128))
    raw = json.loads(done.stdout) if done.stdout.strip().startswith("{") else {}
    return findings.osv(raw, expected, datetime.now(UTC), version_of("osv-scanner"))


def run_osv(root: Path) -> Document:
    return osv(root / "uv.lock", len(inventory.locked_packages(root)))


LOCK = """version = 1
revision = 3
requires-python = ">=3.13"

[[package]]
name = "fixture"
version = "0"
source = { virtual = "." }
dependencies = [{ name = "pyjwt" }]

[[package]]
name = "pyjwt"
version = "2.11.0"
source = { registry = "https://pypi.org/simple" }
"""


def osv_test(_: Path) -> None:
    with tempfile.TemporaryDirectory() as folder:
        lock = Path(folder) / "uv.lock"
        lock.write_text(LOCK)
        if not any(f.place == "pyjwt" for f in osv(lock, 1).findings):
            raise AssertionError("pyjwt 2.11.0 has no finding")
        lock.write_text(LOCK.partition("[[package]]")[0])
        must_refuse(lambda: osv(lock, 1))


# --- images --------------------------------------------------------------------------------------


def sbom(source: str, target: Path) -> dict[str, Any]:
    """The CycloneDX document of an image or a file, kept beside the findings."""
    execute([tool("syft"), "scan", source, "-q", "-o", f"cyclonedx-json={target}"], Path.cwd())
    made: dict[str, Any] = json.loads(target.read_text(encoding="utf-8"))
    return made


def grype(name: str, target: str, path: Path, expected: int) -> Document:
    command = [tool("grype"), f"sbom:{path}", "-q", "-o", "json"]
    raw = json.loads(execute(command, Path.cwd()).stdout)
    return findings.grype(name, target, raw, json.loads(path.read_text("utf-8")), expected)


def runtime_packages(root: Path) -> list[str]:
    command = [
        "uv", "export", "--locked", "--no-dev", "--no-emit-project", "--no-header", "--no-annotate",
        "--no-hashes", "--format", "requirements-txt",
    ]  # fmt: skip
    lines = execute(command, root).stdout.splitlines()
    here = [line for line in lines if line and not re.search(r"; .*(win32|Windows)", line)]
    return [re.split(r"[=\[ ;]", line, maxsplit=1)[0] for line in here]


def slug(target: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", target.lower()).strip("-")


def run_image(root: Path, target: str, source: str, out: Path) -> Document:
    path = out / "sbom" / f"{slug(target)}.cdx.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    made = sbom(source, path)
    packages = runtime_packages(root) if target.startswith("a2a-app") else []
    missing = findings.missing_packages(made, packages)
    if missing:
        raise NothingScanned(f"{target}: the SBOM lacks {', '.join(missing)}")
    return grype(f"image-{slug(target)}", target, path, max(1, len(packages)))


def run_lock_sbom(root: Path, out: Path) -> Document:
    """T5.06: the SBOM of the lock file lists every package of it."""
    path = out / "sbom" / "uv-lock.cdx.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    made = sbom(f"file:{root / 'uv.lock'}", path)
    locked = inventory.locked_packages(root)
    missing = findings.missing_packages(made, locked)
    if missing:
        raise NothingScanned(f"uv.lock: the SBOM lacks {', '.join(missing)}")
    return grype("sbom-uv-lock", "uv.lock", path, len(locked))


def image_test(_: Path) -> None:
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "sbom.json"
        component = {
            "type": "library", "name": "pyjwt", "version": "2.11.0",
            "purl": "pkg:pypi/pyjwt@2.11.0",
        }  # fmt: skip
        base = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}
        path.write_text(json.dumps({**base, "components": [component]}))
        if not any(f.place == "pyjwt" for f in grype("image", "fixture", path, 1).findings):
            raise AssertionError("pyjwt 2.11.0 in an SBOM has no finding")
        path.write_text(json.dumps({**base, "components": []}))
        must_refuse(lambda: grype("image", "fixture", path, 1))


# --- secrets, workflows --------------------------------------------------------------------------


def commits(root: Path) -> int:
    done = execute(["git", "rev-list", "--all", "--no-merges", "--count"], root)
    return int(done.stdout.strip())


def gitleaks(root: Path, expected: int) -> Document:
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.json"
        command = [
            tool("gitleaks"), "git", "--no-banner", "--redact", "--report-format", "json",
            "--report-path", str(report), "--log-opts=--all", ".",
        ]  # fmt: skip
        done = execute(command, root, (0, 1))
        raw = json.loads(report.read_text(encoding="utf-8")) if report.exists() else []
    return findings.gitleaks(raw, done.stderr, expected, version_of("gitleaks"))


def run_gitleaks(root: Path) -> Document:
    if (root / ".git" / "shallow").exists():
        raise NothingScanned("the checkout is shallow: fetch-depth 0 is needed")
    strangers = addresses(root)
    if strangers:
        raise ValueError(f"{len(strangers)} commits with an address that is not a noreply one")
    # gitleaks does not count commits that change nothing.
    return gitleaks(root, max(1, commits(root) * 9 // 10))


def addresses(root: Path) -> list[str]:
    """T5.07: commits whose author or committer address is not a noreply address. Hashes only."""
    done = execute(["git", "log", "--all", "--format=%H %ae %ce"], root)
    out = []
    for line in done.stdout.splitlines():
        commit, author, committer = line.split(" ")
        if not (ADDRESS.fullmatch(author) and ADDRESS.fullmatch(committer)):
            out.append(commit)
    return out


def gitleaks_test(_: Path) -> None:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        execute(["git", "init", "-q", "."], root)
        must_refuse(lambda: gitleaks(root, 1))
        # Random at run time, so that no file of this repository holds anything that looks like one.
        key = "ghp_" + "".join(
            secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(36)
        )
        (root / "settings.py").write_text(f'TOKEN = "{key}"\n')
        execute(["git", "add", "."], root)
        identity = ["-c", "user.name=fixture", "-c", "user.email=fixture@example.com"]
        execute(["git", *identity, "commit", "-q", "-m", "fixture"], root)
        if not gitleaks(root, 1).findings:
            raise AssertionError("the planted key was not found")


def zizmor(root: Path, expected: int) -> Document:
    folder = root / ".github" / "workflows"
    files = [p for p in folder.glob("*.y*ml") if p.is_file()] if folder.is_dir() else []
    command = [tool("zizmor"), "--offline", "--no-progress", "--format", "json", str(folder)]
    done = execute(command, root, (0, 3, 10, 11, 12, 13, 14))
    raw = json.loads(done.stdout) if done.stdout.strip() else []
    return findings.zizmor(raw, len(files), expected, version_of("zizmor"))


def run_zizmor(root: Path) -> Document:
    return zizmor(root, len(list((root / ".github" / "workflows").glob("*.y*ml"))))


def zizmor_test(_: Path) -> None:
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        must_refuse(lambda: zizmor(root, 1))
        target = root / ".github" / "workflows"
        target.mkdir(parents=True)
        (target / "x.yml").write_text(
            "name: x\non: push\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
        )
        if not any(f.id == "unpinned-uses" for f in zizmor(root, 1).findings):
            raise AssertionError("a tag pin was not found")


# --- command -------------------------------------------------------------------------------------


def must_refuse(scan: Callable[[], Document]) -> None:
    """An empty target makes the job fail; a document about nothing is not handed out."""
    try:
        scan()
    except (NothingScanned, RuntimeError):
        return
    raise AssertionError("an empty target was accepted")


def empty_semgrep_test(root: Path) -> None:
    with tempfile.TemporaryDirectory() as folder:
        must_refuse(lambda: own_rules(root, Path(folder)))


@dataclass(frozen=True)
class Job:
    run: Callable[[Path, Path], list[Document]]
    tests: tuple[Callable[[Path], None], ...]


def _images(root: Path, out: Path) -> list[Document]:
    import yaml

    raw = yaml.safe_load((root / "gov" / "scan-list.yaml").read_text(encoding="utf-8"))
    named = [t["name"] for t in raw["targets"] if t["kind"] == "image"]
    pinned = (root / "lab" / "compose.yaml").read_text(encoding="utf-8")
    docs = []
    for target in named:
        digest = re.search(rf"{re.escape(target)}@sha256:[0-9a-f]{{64}}", pinned)
        source = f"registry:{digest[0]}" if digest else f"docker:{target}"
        docs.append(run_image(root, target, source, out))
    return docs


JOBS: dict[str, Job] = {
    "semgrep-own": Job(lambda r, _: [own_rules(r, r)], (semgrep_own_test, empty_semgrep_test)),
    "semgrep-stock": Job(
        lambda r, _: [semgrep("semgrep-stock", r, PACKS, ["."])],
        (semgrep_stock_test, empty_semgrep_test),
    ),
    "deps-pip-audit": Job(lambda r, _: [run_pip_audit(r)], (pip_audit_test,)),
    "deps-osv": Job(lambda r, _: [run_osv(r)], (osv_test,)),
    "image": Job(lambda r, o: [*_images(r, o), run_lock_sbom(r, o)], (image_test,)),
    "secrets": Job(lambda r, _: [run_gitleaks(r)], (gitleaks_test,)),
    "workflows": Job(lambda r, _: [run_zizmor(r)], (zizmor_test,)),
}


def fetch(names: Sequence[str], root: Path = ROOT) -> None:
    import httpx

    with (root / "gov" / "scanners.toml").open("rb") as file:
        known = {b["name"]: b for b in tomllib.load(file)["binary"]}
    scanners().mkdir(parents=True, exist_ok=True)
    for name in names:
        pin = known[name]
        answer = httpx.get(pin["url"], follow_redirects=True, timeout=120)
        answer.raise_for_status()
        digest = hashlib.sha256(answer.content).hexdigest()
        if digest != pin["sha256"]:
            raise ValueError(f"{name}: the download has another hash")
        target = scanners() / name
        if pin["url"].endswith(".tar.gz"):
            with tempfile.TemporaryDirectory() as folder:
                archive = Path(folder) / "archive.tar.gz"
                archive.write_bytes(answer.content)
                with tarfile.open(archive) as tar:
                    member = tar.extractfile(name)
                    if member is None:
                        raise ValueError(f"{name}: not in the archive")
                    target.write_bytes(member.read())
        else:
            target.write_bytes(answer.content)
        target.chmod(0o755)
        print(f"{name} {pin['version']} {digest}")


def none(paths: Sequence[Path]) -> int:
    """For the own rules, which block at once: 0 only if the documents hold no finding."""
    found = [f for p in paths for f in findings.parse(p.read_text(encoding="utf-8")).findings]
    for item in found:
        print(f"{item.key} line {item.line}")
    print(f"{len(found)} findings")
    return 1 if found else 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m assurance.scan")
    parser.add_argument("what", choices=("fetch", "self-test", "run", "none"))
    parser.add_argument("names", nargs="+")
    parser.add_argument("--out", type=Path, default=Path("findings"))
    args = parser.parse_args(argv)
    try:
        if args.what == "fetch":
            fetch(args.names)
            return 0
        if args.what == "none":
            return none([Path(name) for name in args.names])
        for name in args.names:
            job = JOBS[name]
            if args.what == "self-test":
                for test in job.tests:
                    test(ROOT)
                print(f"{name}: planted finding found, empty target refused")
                continue
            for doc in job.run(ROOT, args.out):
                args.out.mkdir(parents=True, exist_ok=True)
                (args.out / f"{doc.name}.json").write_text(findings.dump(doc), encoding="utf-8")
                print(f"{doc.name}: {doc.tool}, {doc.scanned} {doc.unit}, {doc.written} findings")
    except (NothingScanned, AssertionError, RuntimeError, ValueError, FileNotFoundError) as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
