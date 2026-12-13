#!/usr/bin/env python3
"""Check the U-Boot advisory register against the pinned U-Boot and P2's builds.

For each row of data/uboot-advisories.csv the status is:
  fixed         the row's fix commit is an ancestor of the pin commit in
                cc/uboot/pin.txt (git merge-base --is-ancestor, in a U-Boot clone);
otherwise, for each build's .config:
  exposed       some alternative in kconfig_symbols is fully set (CONFIG_X=...);
  compiled-out  none is. "# CONFIG_X is not set" does not count as set.

    python3 tools/uboot_exposure.py --uboot-git ../u-boot \\
        --config qemu=build/exposure/qemu.config --config imx8mp=build/exposure/imx8mp.config

The gate fails (exit 1) when a row is exposed in some build and has no
disposition, when a disposition of fixed or compiled-out does not match what
was found, when an accepted or proposed row has no rationale, or when the
register is malformed. A proposed row passes with a warning: it awaits the
owner's decision. The status table goes to stdout, or to $GITHUB_STEP_SUMMARY
when that is set, and also to --summary if given.

Git runs with lazy fetching off, so a fix commit missing from a partial clone
is reported rather than fetched. In a shallow clone a "not an ancestor" answer
is reported as indeterminate, since the history between the two commits may be
missing. The register must contain at least one advisory. Each --config must
include settings from both the boot and host tools sections of P2's generated
U-Boot configuration. Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cc" / "uboot"))
from check_config import settings  # noqa: E402

REGISTER = ROOT / "data" / "uboot-advisories.csv"
PIN = ROOT / "cc" / "uboot" / "pin.txt"

COLUMNS = ["cve_id", "title", "fix_commit", "first_release", "affected_files", "kconfig_symbols",
           "disposition", "rationale", "p2_test", "sources"]
DISPOSITIONS = ("", "fixed", "compiled-out", "accepted", "proposed")
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
SHA = re.compile(r"^[0-9a-f]{40}$")
SYMBOL = re.compile(r"^CONFIG_[A-Za-z0-9_]+$")
BUILD_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


@dataclass
class Report:
    pin: str
    builds: list[str]
    rows: list[dict] = field(default_factory=list)       # one entry per register row, see assess()
    errors: list[str] = field(default_factory=list)      # gate failures
    warnings: list[str] = field(default_factory=list)
    awaiting: list[str] = field(default_factory=list)    # proposed rows

    @property
    def ok(self) -> bool:
        return not self.errors


# --- inputs ---------------------------------------------------------------------

def read_pin(path: Path) -> str:
    """The `commit:` of a pin file, as a full lowercase SHA."""
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "commit:":
            if not SHA.match(parts[1]):
                raise ValueError(f"{path}: commit {parts[1]!r} is not a full 40-hex SHA")
            return parts[1]
    raise ValueError(f"{path}: no commit: line")


def alternatives(cell: str) -> list[list[str]]:
    """Parse kconfig_symbols: ';' separates alternatives, '+' joins symbols that must all be set.

    An empty cell means the affected code is built unconditionally: [[]], which
    every .config satisfies.
    """
    if not cell.strip():
        return [[]]
    alts = []
    for alt in cell.split(";"):
        symbols = [s.strip() for s in alt.split("+")]
        bad = [s for s in symbols if not SYMBOL.match(s)]
        if bad:
            raise ValueError(f"kconfig_symbols {cell!r}: {bad[0]!r} is not a CONFIG_ symbol")
        alts.append(symbols)
    return alts


def read_register(path: Path) -> tuple[list[dict], list[str]]:
    """The register's rows, with every schema error found."""
    errors = []
    with path.open(newline="", encoding="utf-8-sig") as f:
        # strict: an unterminated quote is an error, not a field that swallows the rows after it.
        reader = csv.DictReader(f, strict=True)
        if reader.fieldnames != COLUMNS:
            return [], [f"{path.name}: columns are {reader.fieldnames}, expected {COLUMNS}"]
        rows = list(reader)
    if not rows:
        return [], [f"{path.name}: no advisory rows"]
    seen = set()
    for n, row in enumerate(rows, start=2):
        where = f"{path.name}:{n}"
        if None in row or any(v is None for v in row.values()):
            errors.append(f"{where}: wrong number of fields")
            continue
        if any("\r" in value or "\n" in value for value in row.values()):
            errors.append(f"{where}: advisory fields must fit on one physical line")
            continue
        cve = row["cve_id"]
        if not CVE.match(cve):
            errors.append(f"{where}: cve_id {cve!r} is not CVE-YYYY-NNNN")
        elif cve in seen:
            errors.append(f"{where}: {cve} is listed twice")
        seen.add(cve)
        if row["disposition"] not in DISPOSITIONS:
            errors.append(f"{where}: {cve}: unknown disposition {row['disposition']!r} "
                          f"(one of: empty, {', '.join(DISPOSITIONS[1:])})")
        if row["fix_commit"] and not SHA.match(row["fix_commit"]):
            errors.append(f"{where}: {cve}: fix_commit {row['fix_commit']!r} is not a full 40-hex SHA")
        try:
            alternatives(row["kconfig_symbols"])
        except ValueError as e:
            errors.append(f"{where}: {cve}: {e}")
    return rows, errors


def read_configs(specs: list[str]) -> dict[str, dict[str, str]]:
    """--config NAME=PATH arguments, as {name: settings}."""
    builds: dict[str, dict[str, str]] = {}
    for spec in specs:
        name, sep, path = spec.partition("=")
        if not sep or not BUILD_NAME.match(name) or not path:
            raise ValueError(f"--config {spec!r}: expected NAME=PATH")
        if name in builds:
            raise ValueError(f"--config {name}: given twice")
        if not Path(path).is_file():
            raise ValueError(f"--config {name}: {path} not found")
        have = settings(Path(path))
        if not have:
            # Kconfig always writes CONFIG_X= lines; without any, every row would read as compiled-out.
            raise ValueError(f"--config {name}: {path} sets no CONFIG_ symbol, so it is not a Kconfig .config")
        # Both P2 configs have a boot delay and reach tools/Kconfig near the end
        # of U-Boot's output. Check these independently of the advisory symbols,
        # which Kconfig can omit entirely when their dependencies are off.
        if not re.fullmatch(r"-?[0-9]+", have.get("CONFIG_BOOTDELAY", "")):
            raise ValueError(f"--config {name}: {path} is incomplete: expected an integer CONFIG_BOOTDELAY")
        if not any(key.startswith("CONFIG_TOOLS_") and value for key, value in have.items()):
            raise ValueError(f"--config {name}: {path} is incomplete: missing CONFIG_TOOLS_ settings")
        builds[name] = have
    return builds


# --- git ------------------------------------------------------------------------

class Indeterminate(RuntimeError):
    """Git cannot answer the ancestry question in this clone."""


class Git:
    """The few queries made of the U-Boot clone. Arguments are validated SHAs only."""

    def __init__(self, repo: Path):
        self.repo = repo
        # No lazy fetch: in a blobless clone a missing commit must be an error, not a download.
        self.env = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
        if self._run("rev-parse", "--git-dir").returncode != 0:
            raise ValueError(f"--uboot-git {repo}: not a git repository")
        self.shallow = self._run("rev-parse", "--is-shallow-repository").stdout.strip() == "true"

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "-C", str(self.repo), *args], env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def has_commit(self, sha: str) -> bool:
        return self._run("cat-file", "-e", f"{sha}^{{commit}}").returncode == 0

    def is_ancestor(self, sha: str, of: str) -> bool:
        r = self._run("merge-base", "--is-ancestor", sha, of)
        if r.returncode not in (0, 1):
            raise RuntimeError(f"git merge-base --is-ancestor {sha} {of}: {r.stderr.strip()}")
        if r.returncode == 1 and self.shallow:
            # History stops at the shallow boundary, so "not an ancestor" may only mean "not fetched".
            raise Indeterminate(f"the U-Boot clone is shallow, so git cannot tell whether {sha} is an "
                                f"ancestor of {of}; use a clone with complete history (a blobless clone is fine)")
        return r.returncode == 0


# --- the check ------------------------------------------------------------------

def exposure(alts: list[list[str]], have: dict[str, str]) -> list[str] | None:
    """The first alternative whose symbols are all set, or None."""
    for alt in alts:
        if all(s in have for s in alt):
            return alt
    return None


def assess(rows: list[dict], pin: str, git: Git, builds: dict[str, dict[str, str]]) -> Report:
    report = Report(pin=pin, builds=list(builds))
    if not git.has_commit(pin):
        report.errors.append(f"pin commit {pin} not found in the U-Boot clone")
        return report
    for row in rows:
        cve, disposition, fix = row["cve_id"], row["disposition"], row["fix_commit"]
        entry = {"row": row, "status": {}, "ok": True}
        report.rows.append(entry)

        def fail(message: str) -> None:
            report.errors.append(f"{cve}: {message}")
            entry["ok"] = False

        if disposition in ("accepted", "proposed") and not row["rationale"].strip():
            fail(f"disposition {disposition} needs a rationale")
        if fix and not git.has_commit(fix):
            fail(f"fix commit {fix} not found in the U-Boot clone")
            entry["status"] = {b: "unknown" for b in builds}
            continue
        try:
            fixed = bool(fix) and git.is_ancestor(fix, pin)
        except Indeterminate as e:
            fail(str(e))
            entry["status"] = {b: "unknown" for b in builds}
            continue
        if fixed:
            entry["status"] = {b: "fixed" for b in builds}
        else:
            alts = alternatives(row["kconfig_symbols"])
            for name, have in builds.items():
                hit = exposure(alts, have)
                entry["status"][name] = "compiled-out" if hit is None else \
                    "exposed" + (f" ({'+'.join(hit)})" if hit else " (not config-gated)")
        exposed = [b for b, s in entry["status"].items() if s.startswith("exposed")]

        if disposition == "" and exposed:
            fail(f"exposed in {', '.join(exposed)} with no disposition")
        elif disposition == "fixed" and not fixed:
            fail(f"disposition says fixed, but {fix or 'no fix commit'} is not an ancestor of the pin {pin[:12]}")
        elif disposition == "compiled-out" and exposed:
            fail(f"disposition says compiled-out, but it is exposed in {', '.join(exposed)}: the claim is stale")
        if disposition == "proposed":
            report.warnings.append(f"{cve}: disposition proposed, awaiting the owner's decision")
            report.awaiting.append(cve)
    return report


# --- output ---------------------------------------------------------------------

def cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(report: Report) -> str:
    lines = ["## U-Boot advisories against the pin", "",
             f"Pin `{report.pin or 'not read'}` (`cc/uboot/pin.txt`). Builds: "
             + (", ".join(f"`{b}`" for b in report.builds) or "none") + ".", ""]
    if report.rows:
        head = ["CVE", "Title", "Fix commit", "Disposition", *report.builds, "Gate"]
        lines += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
        for entry in report.rows:
            row = entry["row"]
            gate = "ok" if entry["ok"] else "**fail**"
            if entry["ok"] and row["disposition"] == "proposed":
                gate = "proposed"
            cells = [row["cve_id"], cell(row["title"]), f"`{row['fix_commit'][:12]}`" if row["fix_commit"] else "–",
                     row["disposition"] or "–", *(entry["status"][b] for b in report.builds), gate]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    if report.awaiting:
        by_id = {e["row"]["cve_id"]: e["row"] for e in report.rows}
        lines += ["### Awaiting the owner's decision", ""]
        lines += [f"- {cve}: {cell(by_id[cve]['rationale'])}" for cve in report.awaiting]
        lines.append("")
    if report.errors:
        lines += ["### Failures", ""] + [f"- {cell(e)}" for e in report.errors] + [""]
    lines.append("Result: " + ("**fail**" if report.errors else "pass"))
    return "\n".join(lines) + "\n"


def check(register: Path, pin_file: Path, uboot_git: Path, configs: list[str]) -> Report:
    """Everything main() does except printing. Input errors come back as report errors."""
    try:
        pin = read_pin(pin_file)
        builds = read_configs(configs)
        if not builds:
            raise ValueError("no --config given")
        git = Git(uboot_git)
    except (OSError, ValueError) as e:
        return Report(pin="", builds=[], errors=[str(e)])
    try:
        rows, errors = read_register(register)
    except (OSError, ValueError, csv.Error) as e:
        rows, errors = [], [f"{register}: {e}"]
    if errors:
        return Report(pin=pin, builds=list(builds), errors=errors)
    try:
        return assess(rows, pin, git, builds)
    except RuntimeError as e:   # git failed in a way other than "not an ancestor"
        return Report(pin=pin, builds=list(builds), errors=[str(e)])


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--uboot-git", type=Path, required=True, help="a U-Boot git clone holding the pin and fix commits")
    ap.add_argument("--config", action="append", default=[], metavar="NAME=PATH", help="a build's .config (repeatable)")
    ap.add_argument("--csv", type=Path, default=REGISTER, help="the register (default: data/uboot-advisories.csv)")
    ap.add_argument("--pin", type=Path, default=PIN, help="the U-Boot pin file (default: cc/uboot/pin.txt)")
    ap.add_argument("--summary", type=Path, help="also write the markdown table to this file")
    args = ap.parse_args(argv)

    report = check(args.csv, args.pin, args.uboot_git, args.config)
    for w in report.warnings:
        print(f"::warning::{w}")
    for e in report.errors:
        print(f"::error::{e}", file=sys.stderr)
    markdown = render(report)
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as f:
            f.write(markdown)
    else:
        sys.stdout.write(markdown)
    if args.summary:
        args.summary.write_text(markdown, encoding="utf-8")
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
