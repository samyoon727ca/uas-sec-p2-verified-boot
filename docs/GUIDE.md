# uas-sec-p2-verified-boot: guide

This repo is the verified boot part of a notional small-drone security program. It tests signature checks on the companion computer's boot chain and the flight controller's firmware, as well as whether the companion computer releases its keys only in an approved boot state. The program owner uses the results to track verification in the architecture repo. Automated tests have passed in emulation and on a host computer, while board tests are still planned.

## How it fits

- The P1 architecture assigns P2 SR-005 (verified boot on the companion computer, or CC), SR-010 (CC keys sealed to a Trusted Platform Module, or TPM) and SR-018 (signed firmware on the flight controller, or FC). It defines the threats and verification events VE-07 for the CC and VE-08 for the FC. P2 keeps byte-for-byte copies of four P1 CSVs in `data/p1/` at commit `e539aa6`, recorded in `data/p1/pin.txt`. [P1 architecture](https://github.com/samyoon727ca/uas-sec-p1-architecture) · [Scope and traceability](01-scope-and-trace.md#11-p1-parents)
- P1 takes the results back through a pull request once all applicable continuous integration (CI) and hardware cases for an event pass. Both events still show as planned in the pinned P1 snapshot. [Verification status](06-verification.md#61-status) · [Reporting to P1](06-verification.md#65-reporting-to-p1)
- P3 takes over key custody and update signing. P4 owns root filesystem integrity (SR-006), which protects the next stage after key release. P5 deals with physical attacks. [Scope and traceability](01-scope-and-trace.md#15-out-of-scope) · [Key hand-off](05-key-management.md#53-hand-off-to-p3)

The build and test pins below identify the versions used for evidence. [Full source and tool references](references.md)

| Tool | Pin | Where |
|---|---|---|
| U-Boot | `v2026.07` tarball by SHA-256, with fixed `SOURCE_DATE_EPOCH` | `cc/uboot/pin.txt` |
| Ubuntu 24.04 host packages (QEMU 8.2.2, swtpm 0.7.3, tpm2-tools 5.6, cross compilers) | archive snapshot `20261002T000000Z` | `cc/emu/host-packages.txt`, `fc/host-packages.txt` |
| Guest kernel 6.8.0-146, BusyBox 1.36.1, tpm2-tss 4.0.1 (Arm64) | per-file SHA-256 | `cc/emu/guest.lock` |
| PX4 | `v1.18.0-rc1` at commit `fca3df8`, built with the `px4-dev` image from `v1.17.0-rc2` pinned by digest | `fc/px4/pin.txt` |
| TLC (model checker for the TLA+ specification language) | Nightly jar for commit `1a92ec7`, pinned by SHA-256 | `model/tla2tools.pin` |
| NXP Secure Provisioning SDK (SPSDK, test only) | `spsdk==3.13.0`, hash-pinned | `requirements-spsdk.txt` |
| GitHub Actions | Action versions fixed by full commit hashes | `.github/workflows/` |

The target hardware is a DEBIX Model A (NXP i.MX 8M Plus) with an SPI TPM 2.0 module for the CC, and a Pixhawk 6X for the FC ([docs/02 §2.1](02-cc-boot-chain.md#21-hardware-target), [docs/04 §4.5](04-fc-secure-boot.md#45-design-decisions)).

## How it works

**1. Traceability.** P2's child requirements, their links to P1 threats and its 14 test cases live in `data/requirements.csv`, `data/trace.csv` and `data/testcases.csv`. `tools/validate_trace.py` checks them against the P1 snapshot and checks that every `passed` or `failed` result cites a run folder of the same event and kind (CI or hardware) whose `summary.json` records that result. `tools/render_views.py` generates the status, child-requirements and test-case tables in the README and design docs from the CSVs. [Data layout](../data/README.md) · `tools/render_views.py:123`

**2. VE-07, the CC chain under emulation.** On the target board, the i.MX boot ROM uses High Assurance Boot (HAB) to verify U-Boot against a key table whose hash is fused into the chip. U-Boot verifies the signed configuration in the Flattened Image Tree (FIT), a bundle containing the kernel, the initramfs (the initial filesystem in memory) and the devicetree (a description of the hardware). U-Boot records boot measurements in the TPM's platform configuration registers (PCRs) 0, 1, 8 and 9. The mission support system (MSS) signs the policy that approves these measurements for key release. In CI, QEMU's `virt` machine stands in for the board, loads U-Boot directly and uses swtpm as the software TPM. [Boot chain](02-cc-boot-chain.md#24-emulated-chain) · [Measured boot and sealing](03-measured-boot-sealing.md)

```text
cc/build.sh ── six U-Boot builds, kernel, five initramfs builds ──► build/
                                                                      │
tests/ve07/boot_cases.py                                              ▼
  sign FIT with a per-run key ─► tools/predict_pcrs.py (expected PCRs)
  provision swtpm (tests/ve07/provision.py) ─► tools/approve_policy.py (MSS-signed policy)
  boot each case on QEMU virt + swtpm:
     U-Boot verifies FIT ─► measures PCR 0,1,8,9 ─► kernel ─► initramfs
                                                    cc/initramfs/init ─► p2-unseal: unseal, then cap PCRs
  ─► console logs + summary.json/summary.md ─► CI artifact ─► evidence/ve07-ci/
```

- `cc/build.sh` checks the U-Boot and guest downloads against their pinned SHA-256 hashes. It builds six U-Boot variants and five versions of the unseal agent, including test and control builds. It checks configurations against their fragments where supplied and applies a fixed boot-loader policy to the hardened and TC-06 builds. `cc/fetch.sh:7`, `cc/build.sh:43`, `cc/build.sh:58`, `cc/build.sh:68`, `cc/build.sh:86`, `cc/uboot/check_config.py:92`
- `tests/ve07/boot_cases.py` generates per-run signing keys and signs the FIT. It predicts the PCRs with `tools/predict_pcrs.py`, sets up the TPM and seals the test keys through `tests/ve07/provision.py`, and signs the release policy through `tools/approve_policy.py`. It boots each case and writes the evidence. [VE-07 harness](../tests/ve07/README.md) · [VE-07 workflow](../.github/workflows/ve07-emu.yml)
- `cc/initramfs/init` prints the measurements and calls `p2-unseal` when the CC data disk is present. The agent checks the measurements, the minimum release epoch stored in the TPM, and the signed policy before unsealing in a session that protects the response with encryption. It then adds a fixed event to each policy PCR (the *cap*) so the approved measurements are no longer present. If the cap fails, it removes any released key files it wrote. `cc/initramfs/init:12`, `cc/initramfs/init:20`, `cc/initramfs/p2-unseal.c:165`, `cc/initramfs/p2-unseal.c:297`, `cc/initramfs/p2-unseal.c:398`

**3. VE-08, the FC check on the host.** `fc/clone-px4.sh` clones PX4 at the pinned commit. In the pinned container, `fc/build.sh` builds the secure boot loader with a per-run Ed25519 key in slot 0 and signs the firmware with it, then deletes the private key. `tests/ve08/image_cases.py` compiles `tests/ve08/host/check_image.c` with PX4's image lookup and signature verification code for a 32-bit host. It checks each image, then writes logs and summaries for the CI artifact. [VE-08 harness](../tests/ve08/README.md) · [VE-08 workflow](../.github/workflows/ve08-host.yml)

**4. The model.** `model/Epoch.tla` and `model/Boot.tla` describe the epoch and boot stages using TPM 2.0 operations. `model/ci.py` checks the expected outcome of each entry in `model/configs.json` with TLC and runs the replay tests in `tests/model/`. A counterexample is a sequence of modeled states that violates a stated property. `model/trace_to_tpm2.py` translates traces for the tests. [Model notes](../model/README.md) · [Candidate changes](model-fix-options.md)

**5. Hardware preparation.** `tools/fuse_preflight.py` checks a planned HAB fuse burn against the super root key (SRK) table, signed images and supporting evidence. It reads files and writes Markdown and JSON records if the checks pass. [Fuse preflight](02-cc-boot-chain.md#28-fuse-preflight) · [Bench manual](../bench/README.md) · [Bench log](../bench/log.md)

## Code map

| Path | What's there |
|---|---|
| `README.md` | Requirements, design summary, generated status table, local commands |
| `docs/01-scope-and-trace.md` to `docs/06-verification.md` | The design, in six parts: scope and trace, CC boot chain, measured boot and sealing, FC secure boot, key management, verification. Design decisions are numbered `DD2-##` and open items `OI2-##` |
| `docs/model-fix-options.md` | Candidate fixes for audit findings A-01 and A-02, as TLC checks them; owner decision pending |
| `docs/references.md` | Every external source and tool, with the version pinned |
| `data/` | Child requirements, trace and test cases (CSV); `data/p1/` is the pinned P1 snapshot; `data/uboot-advisories.csv` is the U-Boot advisory register |
| `cc/build.sh` | Builds everything the emulated chain needs into `build/` |
| `cc/uboot/` | U-Boot pin, P2 config fragments, control and TC-06 variants, the configuration checker, and the Kconfig-only `.config` script for the advisory check |
| `cc/fit/cc.its` | FIT source: kernel, initramfs, devicetree under one signed configuration |
| `cc/initramfs/` | Initial boot script and the C unseal agent |
| `cc/emu/` | Host and guest package pins and their installer |
| `fc/` | PX4 pin, clone script and build script for the secure-boot pair |
| `tests/ve07/` | VE-07 emulated harness and TPM provisioning |
| `tests/ve08/` | VE-08 host harness and the C checker in `tests/ve08/host/` |
| `tests/` | Unit tests for the tools and harness helpers, alongside integration harnesses |
| `tests/model/` | Replays of the model's counterexamples on swtpm |
| `tools/` | Trace validator, view renderer, evidence and secret checks, P1 snapshot check, PCR predictor, policy signer, fuse preflight, U-Boot advisory check |
| `model/` | TLA+ specs, TLC configs, the runner and the trace translator |
| `evidence/` | One folder per CI run, `evidence/SHA256SUMS`, and a provenance table ([evidence/README.md](../evidence/README.md)) |
| `bench/` | Bench manual, wiring images and bench log |
| `.github/workflows/` | `validate`, `ve07-emu`, `ve08-host`, `model`, `uboot-advisories` |

## Run it and test it

Run the README's checks from the repo root with Python 3.11 or later. The Python tools use the standard library. CI uses Python 3.12 on Ubuntu 24.04 and adds `-v` to the unittest command. [README commands](../README.md#run-the-checks-locally) · [Validate workflow](../.github/workflows/validate.yml)

```sh
python -m unittest discover -s tests
python tools/validate_trace.py
python tools/render_views.py --check
python tools/check_evidence.py
python tools/check_no_secrets.py
python tools/check_p1_snapshot.py   # needs network
```

Some `tests/test_approve_policy.py` tests need `openssl` on `PATH` and skip without it. The independent SPSDK test skips if the package cannot be imported. CI runs it in the `srk-reference` job with `P2_REQUIRE_SPSDK=1`, which makes import failures an error. To run that job's commands locally, use a virtual environment. [Validate workflow](../.github/workflows/validate.yml) · `tests/test_approve_policy.py`, `tests/test_fuse_preflight_spsdk.py`

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r requirements-spsdk.txt
P2_REQUIRE_SPSDK=1 python -m unittest discover -s tests -p test_fuse_preflight_spsdk.py -v
```

**VE-07 emulated run.** Use Ubuntu 24.04 on a 64-bit x86 host, with network access and `sudo` for the pinned package installer. The harness uses QEMU and swtpm and generates its signing keys for the run. CI uses the same commands with `$RUNNER_TEMP/ve07-ci` as the output directory, scans it for private key material and uploads it. `cc/emu/install-host-packages.sh:23` · [VE-07 instructions](../tests/ve07/README.md#run) · [VE-07 workflow](../.github/workflows/ve07-emu.yml)

```sh
cc/emu/install-host-packages.sh
cc/build.sh
python3 tests/ve07/boot_cases.py --build build --out /tmp/ve07
```

**VE-08 host run.** Use the same host platform with Docker and network access for the packages, PX4 checkout and container. The build creates its signing key for the run. CI uses `$RUNNER_TEMP` in place of `/tmp` and writes the results to `$RUNNER_TEMP/ve08-ci`, checks for leftover private key material and uploads the output. [VE-08 instructions](../tests/ve08/README.md#run) · [VE-08 workflow](../.github/workflows/ve08-host.yml)

```sh
cc/emu/install-host-packages.sh fc/host-packages.txt
fc/clone-px4.sh /tmp/px4
docker pull "$(awk '$1 == "container:" {print $2}' fc/px4/pin.txt)"
docker run --rm -v "$PWD:/p2:ro" -v /tmp:/work -e PX4=/work/px4 -e KEYS=/work/keys -e OUT=/work/fc \
  "$(awk '$1 == "container:" {print $2}' fc/px4/pin.txt)" bash /p2/fc/build.sh
python3 tests/ve08/image_cases.py --px4 /tmp/px4 --fc /tmp/fc --out /tmp/ve08
```

The VE-08 package list installs `gcc-multilib`, which removes the Arm64 cross compiler that VE-07 needs. CI uses separate runners. On one host, run `cc/emu/install-host-packages.sh` with no argument when switching back to VE-07. [Tool pins](references.md#tool-pins)

**Model.** Use Java 11 or later, plus swtpm and `tpm2-tools` from the VE-07 host package list. The first run fetches the pinned TLC jar into `.cache/tla/`. Run the following on the VE-07 host platform. CI uses `JAVA_HOME="$JAVA_HOME_17_X64" python3 model/ci.py --out "$RUNNER_TEMP/model"`. [Model instructions](../model/README.md) · [Model workflow](../.github/workflows/model.yml)

```sh
cc/emu/install-host-packages.sh
python3 model/ci.py
```

During ordinary unittest discovery, the replay tests skip without swtpm and `tpm2-tools`, and tests that compare fresh TLC traces skip without `P2_MODEL_TRACES`. The model runner sets that variable, making the tools and fresh traces required. `model/ci.py:37`, `tests/model/test_replay_a01.py:84`, `tests/model/test_replay_a02.py:61`

The VE-07, VE-08 and model workflows have path filters for pushes and pull requests and can also be started manually. Both boot harnesses mark local runs `local`. Keep local output outside the committed evidence folders, which hold GitHub Actions artifacts and hardware results. `tests/ve07/boot_cases.py:1176`, `tests/ve08/image_cases.py:243` · [Evidence rules](06-verification.md#64-evidence-rules)

The hardware cases need a DEBIX board and a TPM module for VE-07 or a Pixhawk 6X for VE-08. They are bench runs. [Hardware cases](06-verification.md#63-test-cases) · [Bench manual](../bench/README.md)

## What's verified

**Repository checks on pushes and pull requests.** [Validate workflow](../.github/workflows/validate.yml)

| Claim | Behind it |
|---|---|
| The trace data obeys P2's rules, and every cited result matches a run summary | `tools/validate_trace.py`, `tests/test_validate_trace.py` |
| Generated tables in the README and docs match the CSVs | `tools/render_views.py --check`, `tests/test_render_views.py` |
| Run folders match the evidence manifest, including its list of files and each file's hash | `tools/check_evidence.py`, `evidence/SHA256SUMS`, `tests/test_check_evidence.py` |
| Tracked and non-ignored files are scanned for known PEM (including OpenSSH and TSS), PX4 and WireGuard private-key patterns. The scanner has no pattern for arbitrary raw keys | `tools/check_no_secrets.py:28`, `tests/test_check_no_secrets.py`, [Dev-key rules](05-key-management.md#52-dev-key-rules) |
| The four CSVs in `data/p1/` match P1 at the pinned commit | The network check in `tools/check_p1_snapshot.py` runs directly in CI |
| PCR prediction and event-log comparison work on fixtures. Offline policy digests match reference values produced by tpm2-tools 5.6 | `tests/test_predict_pcrs.py`, `tests/test_approve_policy.py:46` |
| Harness helpers check the boot-loader configuration policy and parse and evaluate test artifacts | `tests/test_boot_cases.py`, `tests/test_image_cases.py` |
| Fuse preflight covers plan parsing, fuse word ordering, synthetic signed-image checks, evidence gates and record writing. The independent SPSDK test compares the SRK fuse hash and words | `tests/test_fuse_preflight.py`, `tests/test_fuse_preflight_images.py`, `tests/test_fuse_preflight_gates.py`, `tests/test_fuse_preflight_cli.py`, `tests/test_fuse_preflight_spsdk.py` |
| Model tooling checks the pin, result parsing and trace translation. A test checks the documented fix-options table against the configurations | `tests/test_model_tools.py`, `tests/test_model_fix_options.py` |

**VE-07 and VE-08 evidence.** The newest committed summaries record 37 passing checks for VE-07, including seven controls, and five passing runs and four static checks for VE-08. These summaries record the commits and environments used for those runs. [VE-07 result](../evidence/ve07-ci/20261110-5e7233a/summary.md) · [VE-08 result](../evidence/ve08-ci/20261110-5e7233a/summary.md)

| Cases | What the passing run showed | Test files |
|---|---|---|
| TC-01, TC-03, TC-04 | The signed chain reaches the initramfs. The harness checks the hardened configuration and exercises refusal of changed images, unsigned or wrong-key FITs and legacy images. It checks that a stored environment is ignored and console input reaches no prompt. Selected controls confirm that the tests detect relaxed settings. | `tests/ve07/boot_cases.py` |
| TC-10 | Predicted PCRs match the measured values and the values obtained by replaying the event log. The harness also checks the whole kernel and initramfs digests independently of the predictor. | `tests/ve07/boot_cases.py:1110`, `tools/predict_pcrs.py` |
| TC-05 to TC-08 | Both keys unseal in the approved boot. The harness sees a second attempt refused after the cap, as well as refusal under the tested changes to measured boot, TPM identity, release epoch and policy signatures. For the older release case, the committed epoch stays in place. | `tests/ve07/boot_cases.py`, `tests/ve07/provision.py` |
| TC-09 | In the recorded swtpm traffic, each unseal session uses a salt to protect the encryption key. The harness finds neither clear key bytes nor keys recoverable from the recording alone. | `tests/ve07/boot_cases.py:376` |
| TC-11 | With the run key configured, PX4's verification code accepts the signed image and refuses the unsigned, modified and wrong-key images tested. Static checks cover the embedded run key and signed image packaging. | `tests/ve08/image_cases.py`, `tests/ve08/host/check_image.c` |

**Model workflow.** TLC must produce the configured outcome for every entry in `model/configs.json`, including expected property violations and checks that legitimate key release remains reachable. The replay tests compare fresh and saved traces against expected steps and check the modeled outcomes on swtpm. `model/ci.py:37`, `tests/model/test_replay_a01.py`, `tests/model/test_replay_a02.py`

**Coverage limits.**

- Board evidence is still at 0 of 9 runs for VE-07 and 0 of 3 for VE-08. TC-02 covers boot ROM enforcement on a closed chip. TC-12 through TC-14 cover PX4 signature enforcement at reset, upload and recovery. U-Boot measurements and sealing on a physical TPM remain unverified, and TC-09 records emulator traffic only. [Status](06-verification.md#61-status) · [Hardware coverage](06-verification.md#62-what-emulation-can-prove-and-what-only-hardware-can-prove) · [Evidence limits](06-verification.md#66-limits-of-the-ci-evidence)
- The fuse preflight image tests use synthetic images. Testing with images from NXP's Code Signing Tool (CST) is pending, and using CST requires an NXP account. `tests/test_fuse_preflight_images.py:1` · [Fuse preflight](02-cc-boot-chain.md#28-fuse-preflight)
- The policy tests exercise refusal in the full unseal path. They leave the TPM's independent binding to the intended policy use untested for the wrong-use cases. TC-11 uses a host wrapper around PX4 verification, leaving the board's full boot decision to the hardware runs. [Evidence limits](06-verification.md#66-limits-of-the-ci-evidence)

## Decisions and constraints

- The DEBIX was chosen for native SPI support (the TPM's hardware interface) and revocable RSA-4096 root keys. The Pixhawk 6X is the board with upstream secure-boot build variants at the pinned PX4 release candidate. The FC design reserves a second key slot for offline recovery. [CC decisions](02-cc-boot-chain.md#26-design-decisions) · [FC decisions](04-fc-secure-boot.md#45-design-decisions)
- The hardware and FIT signatures use separate keys, so a FIT key can rotate with a new U-Boot image. Signing the configuration ties all images to a release. The verified U-Boot configuration uses a fixed raw storage slot for the FIT to avoid parsing a filesystem before checking its signature. An independent policy check covers required and forbidden U-Boot settings. [CC decisions](02-cc-boot-chain.md#26-design-decisions) · `cc/uboot/check_config.py:92`
- The TPM release policy checks the release epoch because the pinned U-Boot lacks FIT anti-rollback. Older signed software can still boot. An MSS-approved policy lets a new release use the same sealed objects. The TPM stores the epoch as a bit field so the same policy can apply across devices. ECDSA P-256 is used for the policy signature because the pinned swtpm rejected RSA-3072. [Anti-rollback](02-cc-boot-chain.md#25-anti-rollback) · [Sealing decisions](03-measured-boot-sealing.md#38-design-decisions)
- The design leaves the physical TPM reset pin on the module's pull-up to keep it out of software control. This makes a power cycle part of restoring approved measurements after a warm reboot. [CC decisions, DD2-17](02-cc-boot-chain.md#26-design-decisions)
- `cc/build.sh` checks cached and fresh downloads against their pins and fixes the U-Boot build timestamp, which affects the version string measured into PCR 0. TLC is pinned to a nightly build that supports JSON traces at a stable URL. `cc/fetch.sh:7`, `cc/build.sh:32`, `cc/uboot/pin.txt` · [Measurements](03-measured-boot-sealing.md#31-measurements-sr-0101) · [TLC pin rationale](../model/README.md)
- CI generates development signing keys for each run and discards them. Hardware-run keys go in the ignored `keys/` directory. Evidence records hashes for generated key material. Each permanent fuse step requires the owner's go-ahead after preflight checks. `.gitignore` · [Dev-key rules](05-key-management.md#52-dev-key-rules) · [CC open items, OI2-02](02-cc-boot-chain.md#27-open-items)
- Committed `ci` run folders are unchanged GitHub Actions artifacts. A negative case counts only if the positive control passed in the same run. [Evidence rules](06-verification.md#64-evidence-rules)

## Open edges

- Protecting the committed epoch remains open (A-01). Candidate changes have model results and are pending a decision. P3 also owns the open item for authorizing an epoch advance with an MSS signature (OI2-05). [Evidence limits](06-verification.md#66-limits-of-the-ci-evidence) · [Candidate changes](model-fix-options.md) · [Sealing open items](03-measured-boot-sealing.md#39-open-items)
- Keys handed off after the initramfs depend on root filesystem verification in P4. P1 change 7, which would record the dependency, is still marked as proposed. The assumption about independent TPM reset remains a hardware question. [Proposed P1 changes](01-scope-and-trace.md#14-changes-proposed-to-p1) · [Project assumptions](01-scope-and-trace.md#13-assumptions)
- The bring-up checklist writes Steps 1 to 4, and the bench log records preparation. None has been run beyond Step 1's preparation, and Step 5 remains to be written. Open CC board items include TPM communication over SPI, the two fuse steps, recovery and the header pin mapping (OI2-01, OI2-02, OI2-07 and OI2-08). The DEBIX config fragment and CC data partition layout described in the design are still pending. `bench/bringup-checklist.md`, `cc/uboot/` · [Bench log](../bench/log.md) · [CC open items](02-cc-boot-chain.md#27-open-items) · [Emulated and board configurations](02-cc-boot-chain.md#24-emulated-chain)
- PX4 signing inside a hardware security module (HSM) is a P3 item, and the stable PX4 re-pin is pending in the design (OI2-04 and OI2-06). [FC open items](04-fc-secure-boot.md#46-open-items)
- GitHub retains the original run artifact for 90 days. After that the recorded artifact digest and committed file manifest provide the repo's record. Lasting independent provenance through build-time attestation or release attachments is still open. [Evidence provenance](../evidence/README.md#provenance)
- The README still lists the CC board as on order, while the bench log records a review of photos of the board and gives the state of the setup. The CC design's emulation table has two overlapping control-run rows. The build script and harness instructions list the current variants. `README.md:14`, `bench/log.md:5`, `docs/02-cc-boot-chain.md:77`, `docs/02-cc-boot-chain.md:79`, `cc/build.sh` · [VE-07 harness](../tests/ve07/README.md)
