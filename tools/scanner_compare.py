"""What static scanners find of the planted weaknesses W01 to W15 (EVALUATION section 10).

    python -m tools.scanner_compare [--stock] [--only W01,W03] [--out results]

For each patch: a copy of the committed tree in a temporary folder, the patch, the scanner over the
copy, and the copy is deleted. Nothing of a copy is imported, run or started. What is also found on
the clean tree does not count as found. Without `--stock` only the six own rules run, offline; the
stock packs are fetched by the scanner from its registry and belong to CI.

A finding is there for the right reason if it is on a file the patch changes and names the weakness:
an own rule whose sentence (TESTING section 7) is this mistake, a stock rule with the CWE number of
weak/meta.yaml. The own rules were fitted to this code; the columns are not a ranking of tools.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from assurance import scan

ROOT = Path(__file__).resolve().parents[1]
IDS = tuple(f"W{n:02d}" for n in range(1, 16))
# Which own rule says the mistake of a patch. Written from the sentences, before the first run.
SENTENCE = {
    "W01": {"SG1"}, "W03": {"SG2", "SG4"}, "W05": {"SG5"}, "W06": {"SG3"}, "W09": {"SG6"},
}  # fmt: skip
RIGHT, OTHER, MISSED, NOT_RUN = "right reason", "another reason", "missed", "[X]"
COLUMNS = (
    "weakness", "cwe", "own_tests", "semgrep_stock", "semgrep_own", "codeql", "schemathesis",
    "commit",
)  # fmt: skip


@dataclass(frozen=True)
class Hit:
    rule: str
    path: str
    line: int
    cwe: frozenset[str]


Scanner = Callable[[Path], list[Hit]]


def hits(raw: Mapping[str, Any]) -> list[Hit]:
    """Findings of a Semgrep document, with the CWE numbers the rule names."""
    if not raw["paths"]["scanned"]:
        raise ValueError("nothing was scanned")
    out = []
    for r in raw["results"]:
        named = (r.get("extra") or {}).get("metadata", {}).get("cwe", [])
        texts = [named] if isinstance(named, str) else named
        numbers = frozenset(n for t in texts for n in re.findall(r"CWE-(\d+)", t))
        out.append(
            Hit(r["check_id"].rsplit(".", 1)[-1], r["path"], int(r["start"]["line"]), numbers)
        )
    return out


def semgrep(configs: Sequence[str]) -> Scanner:
    def run(tree: Path) -> list[Hit]:
        command = [scan.tool("semgrep"), "scan", "--json", "--quiet", "--metrics", "off"]
        command += ["--disable-version-check", "--no-git-ignore"]
        command += [a for c in configs for a in ("--config", c)]
        return hits(json.loads(scan.execute([*command, "."], tree, (0, 1)).stdout))

    return run


def fresh(found: Sequence[Hit], clean: Sequence[Hit]) -> list[Hit]:
    """What is not on the clean tree. Lines move when a patch is applied, so they are not compared;
    a rule that finds more places in a file than before has found something new there."""

    def count(every: Sequence[Hit]) -> dict[tuple[str, str], int]:
        out: dict[tuple[str, str], int] = {}
        for hit in every:
            out[hit.rule, hit.path] = out.get((hit.rule, hit.path), 0) + 1
        return out

    before, now = count(clean), count(found)
    more = {key for key, n in now.items() if n > before.get(key, 0)}
    return [h for h in found if (h.rule, h.path) in more]


def verdict(new: Sequence[Hit], changed: Sequence[str], cwe: str, own: frozenset[str]) -> str:
    if any(h.path in changed and (h.rule in own or cwe in h.cwe) for h in new):
        return RIGHT
    return OTHER if new else MISSED


def changed_files(patch: str) -> list[str]:
    return re.findall(r"^\+\+\+ b/(\S+)", patch, re.MULTILINE)


def tree_at(root: Path, target: Path, patch: Path | None) -> None:
    """The committed tree, patched. Never the working tree: nothing uncommitted is measured."""
    data = subprocess.run(
        ["git", "-C", str(root), "archive", "--format=tar", "HEAD"], check=True, capture_output=True
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(target, filter="data")
    if patch is not None:
        command = ["git", "apply", "--whitespace=nowarn", str(patch)]
        # Outside a repository, so that git applies to the files as they are.
        subprocess.run(command, cwd=target, check=True, capture_output=True, env=_no_git(target))


def _no_git(target: Path) -> dict[str, str]:
    import os

    return {**os.environ, "GIT_CEILING_DIRECTORIES": str(target.parent)}


def killed(root: Path) -> dict[str, str]:
    """`make kill-matrix` said which named tests died."""
    path = root / "results" / "kill-matrix.csv"
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    with path.open(encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            if row["named"] in ("yes", "True", "true", "1") and row["result"] == "died":
                out[row["patch"]] = RIGHT
            else:
                out.setdefault(row["patch"], MISSED)
    return out


def compare(
    root: Path, ids: Sequence[str], scanners: Mapping[str, Scanner]
) -> tuple[list[dict[str, str]], dict[str, int]]:
    """One line for each weakness, and what each scanner says about the clean tree."""
    meta = yaml.safe_load((root / "weak" / "meta.yaml").read_text(encoding="utf-8"))["patches"]
    tests, rows = killed(root), []
    commit = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()
    clean: dict[str, list[Hit]] = {}
    with tempfile.TemporaryDirectory(prefix="a2a-scan-") as folder:
        tree_at(root, Path(folder), None)
        clean = {name: run(Path(folder)) for name, run in scanners.items()}
    for ident in ids:
        patch = root / "weak" / f"{ident}.patch"
        cwe = str(meta[ident]["cwe"])
        row = dict.fromkeys(COLUMNS, NOT_RUN) | {"weakness": ident, "cwe": cwe, "commit": commit}
        row["own_tests"] = tests.get(ident, NOT_RUN)
        with tempfile.TemporaryDirectory(prefix="a2a-scan-") as folder:
            tree_at(root, Path(folder), patch)
            changed = changed_files(patch.read_text(encoding="utf-8"))
            for name, run in scanners.items():
                new = fresh(run(Path(folder)), clean[name])
                own = frozenset(SENTENCE.get(ident, ())) if name == "semgrep_own" else frozenset()
                row[name] = verdict(new, changed, cwe, own)
        rows.append(row)
        print(" ".join(f"{k}={row[k]!r}" for k in ("weakness", *scanners)), flush=True)
    return rows, {name: len(found) for name, found in clean.items()}


def write(folder: Path, rows: Sequence[Mapping[str, str]], alarms: Mapping[str, int]) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "scanners.csv"
    last = dict.fromkeys(COLUMNS, NOT_RUN) | {"weakness": "findings on clean main", "cwe": ""}
    last |= {name: str(number) for name, number in alarms.items()}
    last |= {"own_tests": "", "commit": rows[0]["commit"] if rows else ""}
    with path.open("w", encoding="utf-8", newline="") as file:
        out = csv.DictWriter(file, COLUMNS, lineterminator="\n")
        out.writeheader()
        out.writerows([*rows, last])
    return path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tools.scanner_compare")
    parser.add_argument("--stock", action="store_true", help="also the stock packs (network)")
    parser.add_argument("--only", default="")
    parser.add_argument("--out", type=Path, default=ROOT / "results")
    args = parser.parse_args(argv)
    ids = [i for i in args.only.split(",") if i] or list(IDS)
    if unknown := sorted(set(ids) - set(IDS)):
        print(f"no such weakness: {', '.join(unknown)}", file=sys.stderr)
        return 2
    scanners = {"semgrep_own": semgrep([str(ROOT / "rules" / "semgrep" / "SG.yml")])}
    if args.stock:
        scanners["semgrep_stock"] = semgrep(scan.PACKS)
    try:
        rows, alarms = compare(ROOT, ids, scanners)
    except (FileNotFoundError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"{type(error).__name__}: {error}", file=sys.stderr)
        return 1
    path = write(args.out, rows, alarms)
    for name in scanners:
        counted = {v: sum(r[name] == v for r in rows) for v in (RIGHT, OTHER, MISSED)}
        print(f"{name}: {counted} of {len(rows)}; {alarms[name]} findings on the clean tree")
    print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
