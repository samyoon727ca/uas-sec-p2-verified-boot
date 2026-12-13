"""Unit tests for tools/uboot_exposure.py.

A throwaway git repository in a temp dir stands in for the U-Boot clone, so the
real `git merge-base --is-ancestor` runs and no network is needed:

    base -- fix -- pin        (main; branch fixtip is at fix)
       \\
        side                  (a fix that is not an ancestor of the pin)

The two .config fixtures under tests/fixtures/uboot_exposure/ differ in the
symbols the rows below gate on: qemu sets CONFIG_FIT_SIGNATURE and only
CONFIG_CMD_WGET of the WGET+LWIP pair; board sets both of the pair and has
"# CONFIG_FIT_SIGNATURE is not set".
"""
from __future__ import annotations

import contextlib
import csv
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import uboot_exposure as ue  # noqa: E402

FIXTURES = REPO / "tests" / "fixtures" / "uboot_exposure"
CONFIGS = [f"qemu={FIXTURES / 'qemu.config'}", f"board={FIXTURES / 'board.config'}"]
MISSING = "0123456789abcdef0123456789abcdef01234567"

# Git with no user or system config, so a local signing or hook setting cannot interfere.
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], env=GIT_ENV, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.strip()


class ExposureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.uboot = Path(cls._tmp.name) / "u-boot"
        cls.uboot.mkdir()
        git(cls.uboot, "init", "-q", "-b", "main")
        commits = {}
        for name in ("base", "fix", "pin"):
            git(cls.uboot, "commit", "-q", "--allow-empty", "-m", name)
            commits[name] = git(cls.uboot, "rev-parse", "HEAD")
        git(cls.uboot, "checkout", "-q", "-b", "side", commits["base"])
        git(cls.uboot, "commit", "-q", "--allow-empty", "-m", "side")
        commits["side"] = git(cls.uboot, "rev-parse", "HEAD")
        git(cls.uboot, "branch", "-q", "fixtip", commits["fix"])   # a tip for the shallow clone to take
        cls.commits = commits

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.pin = self.dir / "pin.txt"
        self.pin.write_text(f"version: 2026.07\ncommit: {self.commits['pin']}\n", encoding="utf-8")
        self.csv = self.dir / "uboot-advisories.csv"

    def row(self, **fields) -> dict:
        row = {c: "" for c in ue.COLUMNS}
        row.update(cve_id="CVE-2026-0001", title="test advisory", kconfig_symbols="CONFIG_FIT_SIGNATURE",
                   sources="https://example.invalid/advisory")
        row.update(fields)
        return row

    def run_check(self, *rows: dict, configs=CONFIGS) -> ue.Report:
        with self.csv.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=ue.COLUMNS, lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
        return ue.check(self.csv, self.pin, self.uboot, list(configs))

    def status(self, report: ue.Report, index: int = 0) -> dict:
        return report.rows[index]["status"]

    def assertFails(self, report: ue.Report, fragment: str) -> None:
        self.assertFalse(report.ok)
        self.assertTrue(any(fragment in e for e in report.errors), f"expected {fragment!r} in {report.errors}")

    # --- statuses ------------------------------------------------------------

    def test_fixed_when_the_fix_is_an_ancestor_of_the_pin(self):
        report = self.run_check(self.row(fix_commit=self.commits["fix"], disposition="fixed"))
        self.assertEqual(self.status(report), {"qemu": "fixed", "board": "fixed"})
        self.assertEqual(report.errors, [])

    def test_the_pin_itself_counts_as_its_own_ancestor(self):
        report = self.run_check(self.row(fix_commit=self.commits["pin"], disposition="fixed"))
        self.assertEqual(self.status(report), {"qemu": "fixed", "board": "fixed"})

    def test_exposed_where_the_symbol_is_set_and_not_where_it_is_not_set(self):
        # board has "# CONFIG_FIT_SIGNATURE is not set", which is not set.
        report = self.run_check(self.row(fix_commit=self.commits["side"], disposition="accepted", rationale="r"))
        self.assertEqual(self.status(report), {"qemu": "exposed (CONFIG_FIT_SIGNATURE)", "board": "compiled-out"})
        self.assertTrue(report.ok)

    def test_compiled_out_when_no_build_sets_the_symbol(self):
        report = self.run_check(self.row(fix_commit=self.commits["side"], kconfig_symbols="CONFIG_FIT_CIPHER",
                                         disposition="compiled-out"))
        self.assertEqual(self.status(report), {"qemu": "compiled-out", "board": "compiled-out"})
        self.assertEqual(report.errors, [])

    def test_conjunction_needs_every_symbol(self):
        # qemu sets CONFIG_CMD_WGET only; board sets both.
        report = self.run_check(self.row(kconfig_symbols="CONFIG_CMD_WGET+CONFIG_NET_LWIP",
                                         disposition="accepted", rationale="r"))
        self.assertEqual(self.status(report), {"qemu": "compiled-out", "board": "exposed (CONFIG_CMD_WGET+CONFIG_NET_LWIP)"})

    def test_any_alternative_exposes(self):
        report = self.run_check(self.row(kconfig_symbols="CONFIG_FIT_CIPHER; CONFIG_CMD_WGET+CONFIG_NET_LWIP",
                                         disposition="accepted", rationale="r"))
        self.assertEqual(self.status(report), {"qemu": "compiled-out", "board": "exposed (CONFIG_CMD_WGET+CONFIG_NET_LWIP)"})

    def test_no_fix_commit_and_no_symbols_is_exposed_everywhere(self):
        report = self.run_check(self.row(kconfig_symbols="", disposition="accepted", rationale="r"))
        self.assertEqual(self.status(report), {"qemu": "exposed (not config-gated)", "board": "exposed (not config-gated)"})

    # --- the gate --------------------------------------------------------------

    def test_exposed_with_no_disposition_fails(self):
        report = self.run_check(self.row(fix_commit=self.commits["side"]))
        self.assertFails(report, "CVE-2026-0001: exposed in qemu with no disposition")

    def test_compiled_out_or_fixed_with_no_disposition_passes(self):
        report = self.run_check(self.row(cve_id="CVE-2026-0001", fix_commit=self.commits["fix"]),
                                self.row(cve_id="CVE-2026-0002", kconfig_symbols="CONFIG_FIT_CIPHER"))
        self.assertEqual(report.errors, [])

    def test_proposed_with_rationale_passes_with_a_warning(self):
        report = self.run_check(self.row(disposition="proposed", rationale="needs CONFIG_FIT_SIGNATURE; owner to accept"))
        self.assertTrue(report.ok, report.errors)
        self.assertEqual(report.awaiting, ["CVE-2026-0001"])
        self.assertEqual(report.warnings, ["CVE-2026-0001: disposition proposed, awaiting the owner's decision"])
        self.assertIn("### Awaiting the owner's decision", ue.render(report))

    def test_proposed_or_accepted_without_rationale_fails(self):
        for disposition in ("proposed", "accepted"):
            with self.subTest(disposition=disposition):
                report = self.run_check(self.row(disposition=disposition, rationale="  "))
                self.assertFails(report, f"disposition {disposition} needs a rationale")

    def test_stale_fixed_claim_fails(self):
        for fix in (self.commits["side"], ""):
            with self.subTest(fix=fix):
                report = self.run_check(self.row(fix_commit=fix, kconfig_symbols="CONFIG_FIT_CIPHER", disposition="fixed"))
                self.assertFails(report, "disposition says fixed, but")

    def test_stale_compiled_out_claim_fails(self):
        report = self.run_check(self.row(fix_commit=self.commits["side"], disposition="compiled-out"))
        self.assertFails(report, "disposition says compiled-out, but it is exposed in qemu")

    def test_missing_fix_commit_fails(self):
        report = self.run_check(self.row(fix_commit=MISSING, disposition="fixed"))
        self.assertFails(report, f"fix commit {MISSING} not found in the U-Boot clone")
        self.assertEqual(self.status(report), {"qemu": "unknown", "board": "unknown"})

    def test_shallow_clone_cannot_say_not_an_ancestor(self):
        # Every branch tip at depth 1: the pin and the fix are both present, but
        # the pin is a shallow boundary, so git sees no path from it to the fix.
        shallow = self.dir / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--no-single-branch",
                        self.uboot.as_uri(), str(shallow)], env=GIT_ENV, check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(git(shallow, "rev-parse", "--is-shallow-repository"), "true")
        for name in ("fix", "pin"):
            git(shallow, "cat-file", "-e", f"{self.commits[name]}^{{commit}}")
        ancestry = subprocess.run(["git", "-C", str(shallow), "merge-base", "--is-ancestor",
                                   self.commits["fix"], self.commits["pin"]], env=GIT_ENV)
        self.assertEqual(ancestry.returncode, 1)   # git's own answer here is wrong

        # Neither a stale-fixed failure nor a compiled-out pass may stand in for "unknown".
        for disposition, symbols in (("fixed", "CONFIG_FIT_SIGNATURE"), ("", "CONFIG_FIT_CIPHER")):
            with self.subTest(disposition=disposition):
                self.run_check(self.row(fix_commit=self.commits["fix"], kconfig_symbols=symbols,
                                        disposition=disposition))
                report = ue.check(self.csv, self.pin, shallow, CONFIGS)
                self.assertFails(report, "the U-Boot clone is shallow, so git cannot tell whether")
                self.assertEqual(self.status(report), {"qemu": "unknown", "board": "unknown"})

        # A positive answer is still sound in a shallow clone.
        self.run_check(self.row(fix_commit=self.commits["pin"], disposition="fixed"))
        report = ue.check(self.csv, self.pin, shallow, CONFIGS)
        self.assertEqual(report.errors, [])
        self.assertEqual(self.status(report), {"qemu": "fixed", "board": "fixed"})

    def test_missing_pin_commit_fails(self):
        self.pin.write_text(f"commit: {MISSING}\n", encoding="utf-8")
        self.assertFails(self.run_check(self.row(disposition="accepted", rationale="r")), "pin commit")

    # --- malformed input ------------------------------------------------------------

    def test_malformed_register_fails(self):
        cases = {
            "no advisory rows": [],
            "listed twice": [self.row(disposition="accepted", rationale="r")] * 2,
            "unknown disposition 'wontfix'": [self.row(disposition="wontfix")],
            "is not a full 40-hex SHA": [self.row(fix_commit=self.commits["fix"][:12], disposition="fixed")],
            "is not a full 40-hex SHA ": [self.row(fix_commit="--upload-pack=x" + "0" * 25, disposition="fixed")],
            "is not CVE-YYYY-NNNN": [self.row(cve_id="GHSA-xxxx")],
            "is not a CONFIG_ symbol": [self.row(kconfig_symbols="CONFIG_A+FIT")],
        }
        for fragment, rows in cases.items():
            with self.subTest(fragment=fragment):
                report = self.run_check(*rows)
                self.assertFails(report, fragment.strip())
                self.assertEqual(report.rows, [])

    def test_unterminated_quote_cannot_hide_the_rows_after_it(self):
        # A fixed row whose sources field opens a quote it never closes, then an
        # exposed row with no disposition. Read loosely, the second row would
        # become part of the first row's sources and the gate would pass.
        header = ",".join(ue.COLUMNS)
        fixed = f'CVE-2026-0001,fixed one,{self.commits["fix"]},,,CONFIG_FIT_SIGNATURE,fixed,,,"https://example.invalid/a'
        exposed = f'CVE-2026-0002,exposed one,{self.commits["side"]},,,CONFIG_FIT_SIGNATURE,,,,https://example.invalid/b'
        self.csv.write_text("\n".join([header, fixed.replace(',"https', ',https'), exposed, ""]), encoding="utf-8")
        self.assertFails(ue.check(self.csv, self.pin, self.uboot, CONFIGS), "CVE-2026-0002: exposed in qemu")
        self.csv.write_text("\n".join([header, fixed, exposed, ""]), encoding="utf-8")
        report = ue.check(self.csv, self.pin, self.uboot, CONFIGS)
        self.assertFails(report, "unexpected end of data")
        self.assertEqual(report.rows, [])

    def test_quote_closed_on_next_row_cannot_hide_exposure(self):
        fixed = self.row(fix_commit=self.commits["fix"], disposition="fixed", sources='"https://a')
        exposed = self.row(cve_id="CVE-2026-0002", sources='https://b"')
        lines = [",".join(ue.COLUMNS), ",".join(fixed.values()), ",".join(exposed.values())]
        for newline in ("\n", "\r\n", "\r"):
            with self.subTest(newline=newline):
                self.csv.write_bytes(newline.join(lines).encode("utf-8"))
                report = ue.check(self.csv, self.pin, self.uboot, CONFIGS)
                self.assertFails(report, "advisory fields must fit on one physical line")
                self.assertEqual(report.rows, [])

    def test_wrong_columns_fail(self):
        self.csv.write_text("cve_id,title\nCVE-2026-0001,x\n", encoding="utf-8")
        report = ue.check(self.csv, self.pin, self.uboot, CONFIGS)
        self.assertFails(report, "columns are")

    def test_bad_config_arguments_fail(self):
        for configs, fragment in (([], "no --config"), (["qemu"], "expected NAME=PATH"),
                                  ([CONFIGS[0], CONFIGS[0]], "given twice"),
                                  ([f"x={self.dir / 'none.config'}"], "not found")):
            with self.subTest(configs=configs):
                self.assertFails(self.run_check(self.row(), configs=configs), fragment)

    def test_truncated_config_cannot_support_a_compiled_out_claim(self):
        row = self.row(fix_commit=self.commits["side"], disposition="compiled-out")
        self.assertFails(self.run_check(row, configs=[CONFIGS[0]]), "it is exposed in qemu")
        lines = (FIXTURES / "qemu.config").read_text(encoding="utf-8").splitlines(keepends=True)
        path = self.dir / "qemu.config"
        for length, missing in ((5, "CONFIG_BOOTDELAY"), (len(lines) - 1, "CONFIG_TOOLS_")):
            with self.subTest(length=length):
                path.write_text("".join(lines[:length]), encoding="utf-8")
                report = self.run_check(row, configs=[CONFIGS[1], f"qemu={path}"])
                self.assertFails(report, f"--config qemu: {path} is incomplete")
                self.assertIn(missing, report.errors[0])
                self.assertEqual(report.rows, [])

    def test_a_config_that_sets_nothing_is_rejected(self):
        # The board fixture is a valid .config with "# CONFIG_FIT_SIGNATURE is not set": compiled-out holds.
        row = self.row(fix_commit=self.commits["side"], disposition="compiled-out")
        board = f"board={FIXTURES / 'board.config'}"
        self.assertEqual(self.run_check(row, configs=[board]).errors, [])
        # Files that set no CONFIG_ symbol would read as compiled-out for every row.
        for name, text in (("empty", ""), ("license", "Permission is hereby granted, free of charge\n"),
                           ("unset-only", "#\n# Automatically generated file; DO NOT EDIT.\n#\n"
                                          "# CONFIG_FIT_SIGNATURE is not set\n")):
            with self.subTest(config=name):
                path = self.dir / f"{name}.config"
                path.write_text(text, encoding="utf-8")
                report = self.run_check(row, configs=[board, f"{name}={path}"])
                self.assertFails(report, f"--config {name}: {path} sets no CONFIG_ symbol")
                self.assertEqual(report.rows, [])

    def test_not_a_git_repository_fails(self):
        report = ue.check(self.csv, self.pin, self.dir, CONFIGS)
        self.assertFails(report, "not a git repository")

    # --- output and the real register -------------------------------------------------

    def test_table_has_a_column_per_build(self):
        report = self.run_check(self.row(fix_commit=self.commits["fix"], disposition="fixed"))
        table = ue.render(report)
        self.assertIn("| CVE | Title | Fix commit | Disposition | qemu | board | Gate |", table)
        self.assertIn(f"| CVE-2026-0001 | test advisory | `{self.commits['fix'][:12]}` | fixed | fixed | fixed | ok |", table)
        self.assertTrue(table.rstrip().endswith("Result: pass"))

    def test_main_writes_to_the_step_summary_and_exits_by_the_gate(self):
        summary = self.dir / "step-summary.md"
        copy = self.dir / "summary.md"
        self.run_check(self.row(fix_commit=self.commits["side"]))   # writes the register: exposed, no disposition
        args = ["--csv", str(self.csv), "--pin", str(self.pin), "--uboot-git", str(self.uboot),
                "--summary", str(copy)] + [a for c in CONFIGS for a in ("--config", c)]
        out, err = io.StringIO(), io.StringIO()
        old = os.environ.get("GITHUB_STEP_SUMMARY")
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = ue.main(args)
        finally:
            if old is None:
                del os.environ["GITHUB_STEP_SUMMARY"]
            else:
                os.environ["GITHUB_STEP_SUMMARY"] = old
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("::error::CVE-2026-0001: exposed in qemu with no disposition", err.getvalue())
        self.assertEqual(summary.read_text(encoding="utf-8"), copy.read_text(encoding="utf-8"))
        self.assertIn("Result: **fail**", copy.read_text(encoding="utf-8"))

    def test_pin_file_parses(self):
        self.assertEqual(ue.read_pin(FIXTURES / "pin.txt"), "ece349ade2973e220f524ce59e59711cc919263f")
        for text, fragment in (("version: 2026.07\n", "no commit: line"),
                               ("commit: ece349ade297\n", "is not a full 40-hex SHA")):
            with self.subTest(text=text):
                self.pin.write_text(text, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, fragment):
                    ue.read_pin(self.pin)

    def test_real_pin_and_register_parse(self):
        # The live pin moves with U-Boot updates; the workflow checks its ancestry against a real clone.
        self.assertRegex(ue.read_pin(ue.PIN), r"^[0-9a-f]{40}$")
        rows, errors = ue.read_register(ue.REGISTER)
        self.assertEqual(errors, [])
        row = next(r for r in rows if r["cve_id"] == "CVE-2026-46728")
        self.assertEqual((row["fix_commit"], row["affected_files"], row["kconfig_symbols"], row["disposition"]),
                         ("2092322b31cc8b1f8c9e2e238d1043ae0637b241", "boot/image-fit-sig.c",
                          "CONFIG_FIT_SIGNATURE", "fixed"))


if __name__ == "__main__":
    unittest.main()
