# uas-sec-p2-verified-boot: guide

This repo is P2 of a notional, unclassified small-drone security program, built only from public sources. It produces the evidence for three security requirements: the drone's companion computer boots only a signed software chain, its keys are released only to that measured boot, and its flight controller boots only signed firmware. Today that evidence comes from emulated and host runs in CI; the hardware runs are planned. The owner and the program's architecture repo (P1) use the results to mark P1's verification events as passed.

## How it fits

- **Upstream: P1, the architecture repo** ([samyoon727ca/uas-sec-p1-architecture](https://github.com/samyoon727ca/uas-sec-p1-architecture)). P1 assigns P2 three requirements: SR-005 (verified boot on the companion computer, "CC"), SR-010 (CC keys sealed to its TPM) and SR-018 (signed firmware on the flight controller, "FC"). It also defines the threats and the two verification events P2 produces evidence for, VE-07 (CC) and VE-08 (FC). P2 keeps a byte-for-byte copy of P1's CSVs in `data/p1/`, pinned to commit `e539aa6` in `data/p1/pin.txt`. P2 corrects P1 through pull requests to P1 rather than diverging from it ([docs/01 §1.4](01-scope-and-trace.md#14-changes-proposed-to-p1)).
- **Downstream: P1 again.** When every case of an event passes, a pull request to P1 sets that event to `passed` and links this repo's evidence ([docs/06 §6.5](06-verification.md#65-reporting-to-p1)). Neither event has been reported yet.
- **Sibling items it hands work to:** P3 (key custody, HSM signing, update signing), P4 (root filesystem integrity, SR-006) and P5 (physical attacks) ([docs/01 §1.5](01-scope-and-trace.md#15-out-of-scope), [docs/05 §5.3](05-key-management.md#53-hand-off-to-p3)).
- **External tools, all pinned** (full list with SHA-256 values in [docs/references.md](references.md)):

| Tool | Pin | Where |
|---|---|---|
| U-Boot | `v2026.07` tarball by SHA-256, with fixed `SOURCE_DATE_EPOCH` | `cc/uboot/pin.txt` |
| Ubuntu 24.04 host packages (QEMU 8.2.2, swtpm 0.7.3, tpm2-tools 5.6, cross compilers) | archive snapshot `20261002T000000Z` | `cc/emu/host-packages.txt`, `fc/host-packages.txt` |
| Guest kernel 6.8.0-146, busybox, tpm2-tss 4.0.1 (arm64) | per-file SHA-256 | `cc/emu/guest.lock` |
| PX4 | tag `v1.18.0-rc1`, commit `fca3df8…`, built in `px4-dev` by digest | `fc/px4/pin.txt` |
| TLC (TLA+ model checker) | nightly jar by SHA-256 | `model/tla2tools.pin` |
| NXP SPSDK (test only) | `spsdk==3.13.0`, hash-pinned | `requirements-spsdk.txt` |
| GitHub Actions | full commit SHAs | `.github/workflows/*.yml` |

The target hardware is a DEBIX Model A (NXP i.MX 8M Plus) with an SPI TPM 2.0 module for the CC, and a Pixhawk 6X for the FC ([docs/02 §2.1](02-cc-boot-chain.md#21-hardware-target), [docs/04 §4.5](04-fc-secure-boot.md#45-design-decisions)).

## How it works

The repo has five parts: the traceability data, the emulated CC chain (VE-07), the FC host check (VE-08), a formal model of the sealing design, and tools for the hardware runs.

**1. Traceability.** P2's child requirements, their trace to P1 threats and its 14 test cases live in `data/requirements.csv`, `data/trace.csv` and `data/testcases.csv` ([data/README.md](../data/README.md)). `tools/validate_trace.py` checks them against the P1 snapshot and checks that every `passed` or `failed` result cites a run folder of the same event and kind (CI or hardware) whose `summary.json` records that result. `tools/render_views.py` writes the VE status table into `README.md` and `docs/06-verification.md`, the child-requirements table into `docs/01-scope-and-trace.md`, and the test-case table into `docs/06-verification.md`, each between `BEGIN GENERATED` markers (`tools/render_views.py:123`, `tools/render_views.py:133`).

**2. VE-07, the CC chain under emulation.** The design is a hardware root of trust (the i.MX boot ROM, "HAB", checking U-Boot against a fused key hash), then U-Boot accepting only a signed FIT configuration (the kernel, initramfs and devicetree under one signature). U-Boot measures what it boots into TPM PCRs 0, 1, 8 and 9, and the TPM releases the CC's keys only under a policy the mission support system ("MSS") signed for those values ([docs/02](02-cc-boot-chain.md), [docs/03](03-measured-boot-sealing.md)). In CI, QEMU's `virt` machine and swtpm stand in for the board and the TPM; QEMU loading U-Boot replaces the root of trust (assumption A2-03).

```text
cc/build.sh ── six U-Boot builds, kernel, five initramfs builds ──► build/
                                                                      │
tests/ve07/boot_cases.py                                              ▼
  sign FIT with a per-run K-CC-OS ─► tools/predict_pcrs.py (expected PCRs)
  provision swtpm (tests/ve07/provision.py) ─► tools/approve_policy.py (MSS-signed policy)
  boot each case on QEMU virt + swtpm:
     U-Boot verifies FIT ─► measures PCR 0,1,8,9 ─► kernel ─► initramfs
                                                    cc/initramfs/init ─► p2-unseal: unseal, then cap PCRs
  ─► one console log per case + summary.json/summary.md ─► CI artifact ─► evidence/ve07-ci/<date>-<commit>/
```

- `cc/build.sh` downloads U-Boot by pinned SHA-256 (`cc/build.sh:29`), builds the hardened variant from `qemu_arm64_defconfig` plus `cc/uboot/p2.config` and `cc/uboot/qemu.config`, and also stock, control and TC-06 test variants (`cc/build.sh:56`). Each build's `.config` is checked against its fragments, and the hardened and TC-06 builds against a fixed boot-loader policy (`cc/build.sh:79`; rules at `cc/uboot/check_config.py:67`). It cross-compiles the unseal agent `cc/initramfs/p2-unseal.c` in five builds: the real one and four test or control builds (`cc/build.sh:107`).
- `tests/ve07/boot_cases.py` generates per-run keys, signs the FIT, builds every tampered variant after signing, predicts the PCRs, provisions the TPM, approves the release, boots each case and writes the evidence ([tests/ve07/README.md](../tests/ve07/README.md)). A negative case counts only if its positive control passed in the same run.
- `p2-unseal` runs `PolicyPCR`, `PolicyNV` (the anti-rollback epoch) and `PolicyAuthorize` in a salted, response-encrypted session, unseals, then extends each policy PCR with a fixed event (the "cap", `cc/initramfs/p2-unseal.c:82`) so nothing later in the same boot can unseal again.

**3. VE-08, the FC check on the host.** `fc/clone-px4.sh` clones PX4 at the pinned commit; `fc/build.sh`, in the pinned PX4 container, builds the secure boot loader with a per-run Ed25519 key in slot 0 and the firmware signed with it, then deletes the private key. `tests/ve08/image_cases.py` builds `tests/ve08/host/check_image.c` against PX4's own `find_toc()` and `verify_app()` for a 32-bit host and asks whether each image would start (TC-11a to TC-11d plus a control) ([tests/ve08/README.md](../tests/ve08/README.md)).

**4. The model.** `model/Epoch.tla` and `model/Boot.tla` describe the epoch and the boot stages as generic TPM 2.0 commands. `model/ci.py` runs TLC on every entry of `model/configs.json` and fails unless each result is the expected one, then runs `tests/model/`. `model/trace_to_tpm2.py` turns a TLC counterexample into tpm2-tools commands, which `tests/model/test_replay_a01.py` and `test_replay_a02.py` replay on swtpm ([model/README.md](../model/README.md)). [docs/model-fix-options.md](model-fix-options.md) uses the model to compare candidate fixes for the open sealing findings.

**5. Hardware preparation.** `tools/fuse_preflight.py` checks a planned HAB fuse burn against the SRK key table and the signed images before anything is burned. It reads files only and writes a burn record ([docs/02 §2.8](02-cc-boot-chain.md#28-fuse-preflight)). [bench/README.md](../bench/README.md) is the step-by-step bench manual and [bench/log.md](../bench/log.md) the session log.

## Code map

| Path | What's there |
|---|---|
| `README.md` | Requirements, design summary, generated status table, local commands |
| `docs/01-scope-and-trace.md` to `docs/06-verification.md` | The design, in six parts: scope and trace, CC boot chain, measured boot and sealing, FC secure boot, key management, verification. Design decisions are numbered `DD2-##` and open items `OI2-##` |
| `docs/model-fix-options.md` | Candidate fixes for audit findings A-01 and A-02, as TLC checks them; owner decision pending |
| `docs/references.md` | Every external source and tool, with the version pinned |
| `data/` | Child requirements, trace and test cases (CSV); `data/p1/` is the pinned P1 snapshot |
| `cc/build.sh` | Builds everything the emulated chain needs into `build/` |
| `cc/uboot/` | U-Boot pin, P2 config fragments, control and TC-06 variants, `check_config.py` |
| `cc/fit/cc.its` | FIT source: kernel, initramfs, devicetree under one signed configuration |
| `cc/initramfs/` | `init` script and the `p2-unseal.c` unseal agent |
| `cc/emu/` | Host and guest package pins and their installer |
| `fc/` | PX4 pin, clone script and build script for the secure-boot pair |
| `tests/ve07/` | VE-07 emulated harness (`boot_cases.py`) and TPM provisioning (`provision.py`) |
| `tests/ve08/` | VE-08 host harness (`image_cases.py`) and the C checker in `host/` |
| `tests/test_*.py` | Unit tests for the tools and harness helpers |
| `tests/model/` | Replays of the model's counterexamples on swtpm |
| `tools/` | Trace validator, view renderer, evidence and secret checks, P1 snapshot check, PCR predictor, policy signer, fuse preflight |
| `model/` | TLA+ specs, TLC configs, the runner and the trace translator |
| `evidence/` | One folder per CI run, `SHA256SUMS`, and a provenance table ([evidence/README.md](../evidence/README.md)) |
| `bench/` | Bench manual, wiring images and bench log |
| `.github/workflows/` | `validate`, `ve07-emu`, `ve08-host`, `model` |

## Run it and test it

Python 3.11 or later, standard library only. These are the README's local checks, which the `validate` workflow runs in the same order on Python 3.12:

```sh
python -m unittest discover -s tests
python tools/validate_trace.py
python tools/render_views.py --check
python tools/check_evidence.py
python tools/check_no_secrets.py
python tools/check_p1_snapshot.py   # needs network
```

After editing `data/*.csv`, run `python tools/render_views.py` (no `--check`) to regenerate the tables. A new CI run folder is added to the manifest with `python tools/check_evidence.py --add <event>-ci/<run>`.

**VE-07 emulated run** (Ubuntu 24.04, needs sudo for the packages; the `ve07-emu` workflow does the same):

```sh
cc/emu/install-host-packages.sh
cc/build.sh
python3 tests/ve07/boot_cases.py --build build --out /tmp/ve07
```

**VE-08 host run** (Ubuntu 24.04 and Docker; the `ve08-host` workflow does the same with `$RUNNER_TEMP`):

```sh
cc/emu/install-host-packages.sh fc/host-packages.txt
fc/clone-px4.sh /tmp/px4
docker run --rm -v "$PWD:/p2:ro" -v /tmp:/work -e PX4=/work/px4 -e KEYS=/work/keys -e OUT=/work/fc \
  "$(awk '$1 == "container:" {print $2}' fc/px4/pin.txt)" bash /p2/fc/build.sh
python3 tests/ve08/image_cases.py --px4 /tmp/px4 --fc /tmp/fc --out /tmp/ve08
```

The VE-07 and VE-08 host packages cannot share one machine: `gcc-multilib` removes the arm64 cross compiler. Re-run `cc/emu/install-host-packages.sh` with no argument before going back to VE-07. CI uses separate runners.

**Model** (Java 11 or later; fetches the pinned TLC jar to `.cache/tla/`; the `model` workflow runs it with JDK 17):

```sh
python3 model/ci.py                       # every config in model/configs.json, then tests/model
python3 model/run_tlc.py SPEC CFG TRACE   # one config
```

**What needs something special, and how CI handles it:**

- `tools/check_p1_snapshot.py` needs network; CI runs it in `validate`.
- The SPSDK cross-check (`tests/test_fuse_preflight_spsdk.py`) skips without SPSDK. CI's `srk-reference` job installs `requirements-spsdk.txt` with hashes and sets `P2_REQUIRE_SPSDK=1`, so a missing SPSDK fails there instead of skipping.
- `tests/model/` replays skip without swtpm and tpm2-tools, and skip the TLC-trace check without `P2_MODEL_TRACES`. Under `model/ci.py`, which the `model` workflow runs after installing the pinned host packages, they cannot skip.
- `tests/test_approve_policy.py` skips its signing tests without `openssl` on the PATH.
- The VE-07 and VE-08 harnesses need Ubuntu 24.04 (and Docker for VE-08). `ve07-emu`, `ve08-host` and `model` run only when their path filters match, or by hand (`workflow_dispatch`).
- A run outside GitHub Actions is marked `local` (`tests/ve07/boot_cases.py:1176`) and is not CI evidence; don't write it into `evidence/`.
- The hardware runs need the DEBIX board, a TPM module and a Pixhawk 6X; none has run yet.

## What's verified

**On every push (`validate`):**

| Claim | Behind it |
|---|---|
| The trace data obeys P2's rules, and every cited result matches a run summary | `tools/validate_trace.py`; tested by `tests/test_validate_trace.py` |
| Generated tables in the README and docs match the CSVs | `tools/render_views.py --check`; `tests/test_render_views.py` |
| No committed evidence file has changed since its run was added | `tools/check_evidence.py` against `evidence/SHA256SUMS`; `tests/test_check_evidence.py` |
| No PEM, OpenSSH, TSS, PX4 or WireGuard private key is in the tree | `tools/check_no_secrets.py` (patterns at `tools/check_no_secrets.py:28`); `tests/test_check_no_secrets.py` |
| `data/p1/` equals P1 at the pinned commit | `tools/check_p1_snapshot.py` (no unit test of its own) |
| PCR prediction and the offline policy digests are computed as U-Boot and the TPM compute them | `tests/test_predict_pcrs.py`, `tests/test_approve_policy.py` (digests checked against values tpm2-tools 5.6 produced) |
| Harness helpers, including the boot-loader policy rules | `tests/test_boot_cases.py`, `tests/test_image_cases.py` |
| The fuse preflight computes and checks SRK fuse words and refuses unsafe plans | `tests/test_fuse_preflight*.py`; `srk-reference` checks the hash and words against SPSDK |
| The model tools and the fix-options table match `model/configs.json` | `tests/test_model_tools.py`, `tests/test_model_fix_options.py` |

**Emulated and host evidence (path-filtered workflows).** The newest committed runs are `evidence/ve07-ci/20261110-5e7233a/` (VE-07: TC-01, TC-03 to TC-10, 37 of 37 runs including 7 controls) and `evidence/ve08-ci/20261110-5e7233a/` (VE-08: TC-11, 5 of 5 runs and 4 static checks). Together they show:

- U-Boot boots only the signed configuration and refuses tampered images, unsigned or rogue-signed FITs, legacy images, injected environments and console keystrokes, with control runs showing each attack works on a weaker build (TC-01, TC-03, TC-04);
- the measured PCRs and the event log equal the prediction from the release artifacts (TC-10);
- the keys unseal in the approved boot once, and are refused to a changed boot state, another TPM, an older epoch and a rogue-signed policy (TC-05 to TC-08);
- unsealed keys cross the TPM interface only encrypted, on swtpm's own log (TC-09);
- PX4's verification code accepts only the image signed with the run key (TC-11).

**Model** (`model` workflow): each TLC result in `model/configs.json` holds as expected, and the A-01 and A-02 counterexamples replay on swtpm (`tests/model/`).

**Not tested, or only documented:**

- Every hardware run: 0 of 9 for VE-07 and 0 of 3 for VE-08 (status table in [docs/06 §6.1](06-verification.md#61-status)). TC-02 (the boot ROM refusing a modified boot loader) and TC-12 to TC-14 (PX4 enforcing at reset, recovery) run only on hardware.
- The hardware root of trust itself; under QEMU it is assumed (A2-03).
- Sealing on a real TPM rather than swtpm (A2-04), and U-Boot reaching the SPI TPM on the DEBIX (OI2-01).
- `cc/build.sh`, `fc/build.sh` and the harnesses have no unit tests of their own; they are exercised only by their workflows.
- `tools/fuse_preflight.py` is tested on synthetic images only, because NXP's signing tool needs an account (`tests/test_fuse_preflight_images.py:1`).
- The limits of the CI evidence that an audit on 2026-10-13 found are in [docs/06 §6.6](06-verification.md#66-limits-of-the-ci-evidence); see Open edges.
- Physical attacks are out of scope (P5).

## Decisions and constraints

- **Hardware choice.** The CC moved from the Raspberry Pi 4 to the DEBIX Model A on 2026-10-12, before any hardware was bought: native SPI to the TPM and 128-bit RSA-4096 root keys, where the Pi 4 offered soft SPI only and RSA-2048 (DD2-01, [docs/02 §2.6](02-cc-boot-chain.md#26-design-decisions)).
- **Two verification stages**, HAB then a signed FIT configuration covering every image, so images from different releases cannot be mixed (DD2-02, DD2-04).
- **U-Boot takes no configuration from storage or the console** and reads the FIT from a fixed raw slot, so no filesystem parser runs before the signature check (DD2-03, DD2-05). The rules are enforced by `cc/uboot/check_config.py`, independently of the fragments.
- **Anti-rollback at key release, not at boot.** U-Boot `v2026.07` has no FIT anti-rollback, and a U-Boot patch was rejected; an older chain may boot but cannot unseal (DD2-07, [docs/02 §2.5](02-cc-boot-chain.md#25-anti-rollback)).
- **Sealing design:** PCRs 0, 1, 8 and 9; `PolicyAuthorize` with an MSS-signed policy, so updates need no re-sealing; a bit-field NV epoch; K-CC-POL is ECDSA P-256 because swtpm 0.7.3 rejected RSA-3072; salted, encrypted unseal sessions; a PCR cap after unseal (DD2-08 to DD2-12, DD2-18, [docs/03 §3.8](03-measured-boot-sealing.md#38-design-decisions)).
- **TPM reset pin left on its pull-up**, so software cannot reset the TPM alone (DD2-17).
- **Every input is pinned and re-checked by hash**, and the U-Boot build time is fixed so the version string measured into PCR 0 is the same on every build (`cc/uboot/pin.txt`). A URL is only a carrier; the SHA-256 decides (`cc/build.sh:29`).
- **Dev keys only, never committed.** CI generates keys per run and deletes them; evidence records only public-key hashes. Hardware-run keys live in a git-ignored `keys/` folder on the owner's machine (`.gitignore`, [docs/05 §5.2](05-key-management.md#52-dev-key-rules)). PX4's public test key is used only as the wrong key.
- **No fuse is burned without the owner's go-ahead at that moment**, after `tools/fuse_preflight.py` passes for that step ([docs/05](05-key-management.md) rule 5, OI2-02).
- **Evidence rules.** A `ci` folder is the unchanged artifact of a GitHub Actions run and is never edited after it is committed; a negative case counts only if its positive control passed in the same run ([docs/06 §6.4](06-verification.md#64-evidence-rules)).
- **Standard library only** for the Python tools; SPSDK is test-only, used as an independent check of the fuse words.
- **Out of scope by design:** update signing and PKI (P3), root filesystem integrity (P4), physical attacks (P5), Zynq bitstream authentication ([docs/01 §1.5](01-scope-and-trace.md#15-out-of-scope)).

## Open edges

- **Epoch reset (audit A-01).** The epoch index is defined under the TPM's empty owner authorization (`tests/ve07/provision.py:97`, `tests/ve07/provision.py:150`), and [docs/06 §6.6](06-verification.md#66-limits-of-the-ci-evidence) records how that lets anti-rollback be undone. The model reproduces it (`model/Epoch.cfg`), and no fix is chosen: options 1, 2 and 4 in [docs/model-fix-options.md](model-fix-options.md) are marked "Owner decision: pending".
- **Keys after the initramfs (rest of A-02).** The cap stops a second release by root in the same boot, but an attacker who can reset the TPM alone and replay the measurements still gets the keys in the model (`model/Boot.cfg`, expected to fail). That rests on A2-02, which is not yet checked on the module. Keys already handed on depend on the root filesystem being verified (P4's SR-006); proposed P1 change 7 is not yet opened ([docs/01 §1.4](01-scope-and-trace.md#14-changes-proposed-to-p1)).
- **Other CI-evidence limits** in [docs/06 §6.6](06-verification.md#66-limits-of-the-ci-evidence): TC-09 holds only on swtpm's log, not the SPI bus (A-10); the TPM's own policy binding is not exercised separately from the agent's check; TC-11's harness re-implements the boot loader's loop around PX4's calls (A-11).
- **Open items:** OI2-01 (U-Boot driving the SPI TPM on the DEBIX), OI2-02 (fuse steps), OI2-07 (DEBIX recovery), OI2-08 (header pin disagreement) in [docs/02 §2.7](02-cc-boot-chain.md#27-open-items); OI2-05 (epoch commit needs an MSS-signed authorization) in [docs/03 §3.9](03-measured-boot-sealing.md#39-open-items); OI2-04 (HSM signing for PX4) and OI2-06 (PX4 `v1.18.0` not released) in [docs/04 §4.6](04-fc-secure-boot.md#46-open-items).
- **Hardware not started.** No hardware run has happened. The bench manual has Step 1 only; Steps 2 to 5 are still to be written (`bench/README.md:196`). The 2026-10-24 entry of [bench/log.md](../bench/log.md) records the TPM module as on pre-order.
- **DEBIX build not in the repo yet.** [docs/02 §2.4](02-cc-boot-chain.md#24-emulated-chain) names a DEBIX config fragment and an SD-card partition for the CC data ("layout not yet defined"); `cc/uboot/` holds only the QEMU fragment.
- **Lasting evidence provenance.** Once GitHub deletes an artifact (90 days), only `evidence/README.md` and `SHA256SUMS` vouch for it; build-time attestation is not set up ([evidence/README.md](../evidence/README.md), last paragraph).
- **Doc drift the guide found:**
  - The README's repository map and local commands do not mention `model/`, `docs/model-fix-options.md`, `tools/fuse_preflight.py` or the `model` workflow.
  - The emulated-chain table in docs/02 §2.4 has two "Control runs" rows (`docs/02-cc-boot-chain.md:77`, `docs/02-cc-boot-chain.md:79`) that overlap but differ: the first omits TC-05's second-unseal builds, and the second names only one of TC-09's two control builds.
