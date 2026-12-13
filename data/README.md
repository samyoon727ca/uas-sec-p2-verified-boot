# Traceability data

These CSVs are the single source of truth for P2's child requirements, their trace to P1 threats, and the test cases that produce evidence for P1's verification events. `tools/validate_trace.py` enforces every rule below on each push. Multi-value cells are semicolon-separated (`SR-005; SR-005.1`).

## `p1/`: pinned P1 snapshot

Byte-for-byte copies of P1's `requirements.csv`, `threats.csv`, `trace.csv` and `verification.csv` at the commit in [`p1/pin.txt`](p1/pin.txt). `tools/check_p1_snapshot.py` compares them with P1 at that commit in CI. To move the pin, copy the four files from the new P1 commit and update `pin.txt` in the same change.

## `requirements.csv`: child requirements

| Column | Rule |
|---|---|
| `req_id` | Unique. `SR-###.#`, numbered under its parent (`SR-010.2` refines `SR-010`) |
| `parent_req` | A P1 requirement whose evidence repo is P2 |
| `statement` | Exactly one "shall" |
| `rationale` | Required |
| `allocated_to` | Same component as the parent |
| `verification` | Same method as the parent (`I`, `A`, `D`, `T`) |

## `trace.csv`

| Column | Rule |
|---|---|
| `req_id` | A child requirement |
| `threat_id` | A P1 threat that P1 traces to the child's parent. A threat outside that set is proposed to P1, not added here |

Every child needs at least one row. Duplicate pairs are rejected.

## `testcases.csv`

| Column | Rule |
|---|---|
| `tc_id` | Unique, `TC-##` |
| `ve_id` | A P1 verification event whose evidence repo is P2 |
| `title`, `procedure`, `pass_criteria` | Required |
| `verifies` | Child requirements or P1 requirements. A P1 requirement must be one the event verifies in P1; a child's parent must be |
| `ci_status`, `hw_status` | `planned`, `passed`, `failed` or `n/a` (does not run there). Not both `n/a` |
| `ci_evidence`, `hw_evidence` | Required when the status is `passed` or `failed`, empty otherwise. A path under `evidence/` that exists |

**Coverage rules:**
- every child requirement and every P1 requirement with evidence repo P2 is verified by at least one test case;
- every P2 verification event has at least one hardware test case.

## `uboot-advisories.csv`: U-Boot advisory register

One row per U-Boot advisory, with P2's recorded disposition against the pinned U-Boot ([`cc/uboot/pin.txt`](../cc/uboot/pin.txt)). [`tools/uboot_exposure.py`](../tools/uboot_exposure.py) enforces these rules, not `validate_trace.py`. The `uboot-advisories` workflow runs it against a U-Boot clone and the `.config` of each build made by [`cc/uboot/exposure_configs.sh`](../cc/uboot/exposure_configs.sh): `qemu` (the hardened QEMU build) and `imx8mp` (the DEBIX defconfig with `p2.config`, an approximation until P2 builds a DEBIX boot loader).

| Column | Rule |
|---|---|
| `cve_id` | Unique, `CVE-YYYY-NNNN` |
| `title` | Short description of the bug |
| `fix_commit` | Full 40-hex SHA of the upstream fix in `u-boot/u-boot`, which must exist in the clone. Empty if there is no fix |
| `first_release` | First upstream tag that contains the fix (`v2026.04-rc4`) |
| `affected_files` | Source files the bug is in, `;`-separated |
| `kconfig_symbols` | What builds the affected code. `;` separates alternatives; `+` joins symbols that must all be set (`CONFIG_CMD_WGET+CONFIG_NET_LWIP`). Empty means the code is built unconditionally |
| `disposition` | Empty, `fixed`, `compiled-out`, `accepted` or `proposed` (below) |
| `rationale` | Why the disposition holds. Required for `accepted` and `proposed` |
| `p2_test` | The P2 test that exercises the advisory, empty until one exists |
| `sources` | Primary-source URLs (fix commit, patch thread, CVE record), `;`-separated |

The register must contain at least one advisory. Each advisory occupies one physical CSV line. This rule applies to quoted fields as well.

For each row the tool finds a status:
- `fixed` when `fix_commit` is an ancestor of the pin commit (`git merge-base --is-ancestor`);
- otherwise, per build, `exposed` when every symbol of some alternative is set in its `.config` (`CONFIG_X=<value>`; `# CONFIG_X is not set` is not set), and `compiled-out` when none is.

The gate fails when:
- a row is exposed in any build and `disposition` is empty;
- `disposition` is `fixed` but the fix is not an ancestor of the pin;
- `disposition` is `compiled-out` but some build is exposed (the claim is stale);
- `disposition` is `accepted` or `proposed` and `rationale` is empty;
- the file is malformed: wrong columns, an unterminated quoted field, a duplicate CVE, an unknown disposition, a malformed SHA or `CONFIG_` symbol, or a fix commit not found in the clone;
- a `.config` lacks an integer `CONFIG_BOOTDELAY` or any `CONFIG_TOOLS_*` assignment. Both P2 builds have these settings. The tools section appears near the end of U-Boot's Kconfig output, so this check catches truncated files before missing symbols can count as disabled.
- git reports a fix as not an ancestor in a shallow clone. The history between the fix and the pin may be missing. Use a full or blobless clone.

`accepted` records the owner's decision to carry an exposed advisory. `proposed` is a disposition awaiting that decision: it passes with a warning and is listed in the job summary.

## Running locally

```sh
python -m unittest discover -s tests   # tool self-tests
python tools/validate_trace.py         # validate data/
python tools/render_views.py           # regenerate views (--check in CI)
python tools/check_no_secrets.py       # no private keys in the tree
python tools/check_p1_snapshot.py      # data/p1 matches P1 (network)
```
