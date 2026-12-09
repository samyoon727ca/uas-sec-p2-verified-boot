# P2: Verified boot chain for a notional small UAS

[![validate](https://github.com/samyoon727ca/uas-sec-p2-verified-boot/actions/workflows/validate.yml/badge.svg)](https://github.com/samyoon727ca/uas-sec-p2-verified-boot/actions/workflows/validate.yml)

This repo produces the verification evidence for three requirements that the [P1 security architecture](https://github.com/samyoon727ca/uas-sec-p1-architecture) assigns to P2:
- the companion computer (CC) boots only a signed chain, verified from a hardware root of trust (SR-005);
- the CC's keys are sealed to its TPM and released only to the measured boot state (SR-010);
- the PX4 flight controller (FC) boots only signed firmware (SR-018).

Each step traces back to P1's threats and verification events.

> **Notional and unclassified.** Built only from public sources: U-Boot, NXP, PX4, Raspberry Pi, TCG, tpm2-software and NIST documentation and source. It is not based on any real program or system. Assumptions are labeled as assumptions. All keys are dev/test keys; no private key is committed.

**Status: design baselined; every case that CI can prove passes.** VE-07's verified-boot cases TC-01, TC-03 and TC-04, its measured-boot case TC-10 and its sealing cases TC-05 to TC-09 pass under QEMU emulation with swtpm ([evidence](evidence/ve07-ci/20261110-5e7233a/summary.md)). TC-10 shows that the PCRs U-Boot measures equal those predicted from the release artifacts. TC-05 shows that the CC's keys unseal in that boot under the MSS-signed policy, TC-06 to TC-08 that the TPM refuses them to a changed boot state, another TPM, an older epoch and a rogue-signed policy, and TC-09 that they cross the TPM interface only encrypted. For the FC, TC-11 shows on the host that the pinned PX4 build, with a per-run key, yields a boot loader whose own verification code starts only the image signed with that key ([evidence](evidence/ve08-ci/20261110-5e7233a/summary.md)). All hardware runs are planned: nine for VE-07 and three for VE-08; the CC board is on order. Nothing is called working until its test case passes; the evidence table at the end is generated from the data.

## Threat

P2's three parent requirements answer nine P1 threats, eight of them rated MI-1 (P1 snapshot at `e539aa6`):

| Threat | Impact | Answered by |
|---|---|---|
| THR-010 Code execution on the CC yields full vehicle C2 | MI-1 | SR-005 (with P3 and P4 controls) |
| THR-008 Persistent modification of CC software; THR-032 CC storage rewritten offline | MI-1 | SR-005 |
| THR-034 Keys extracted from a captured CC; THR-035 CC trust anchors replaced | MI-1 | SR-010 |
| THR-007 Vehicle impersonated with a stolen CC WireGuard key | MI-2 | SR-010 |
| THR-030 FC firmware or parameters modified through the boot loader or debug port; THR-041 release artifacts tampered before loading; THR-058 unsigned firmware loaded over USB | MI-1 | SR-018, for firmware only (P5's SR-024 covers the debug port) |

## Requirements

| P1 requirement | P2 refinement | Verified by |
|---|---|---|
| **SR-005** CC boots only boot-chain components signed with the project boot key, verified from a hardware root of trust | SR-005.1: boot-loader configuration comes only from the verified image and signed FIT configurations | VE-07 |
| **SR-010** CC seals its WireGuard key and signing key to its TPM, bound to the measured boot state | SR-010.1: PCRs 0, 1, 8, 9 · SR-010.2: MSS-signed policy · SR-010.3: anti-rollback epoch · SR-010.4: encrypted unseal | VE-07 |
| **SR-018** FC boots only firmware signed with the project firmware key (PX4 Bootloader Secure Boot) | None needed; two P1 gaps proposed instead | VE-08 |

Child requirements keep their parent's component and method, and trace only to their parent's P1 threats. Anything new goes to P1 as a proposed change ([§1](docs/01-scope-and-trace.md)).

## Design

```mermaid
flowchart LR
  subgraph CC["Companion computer: DEBIX Model A (NXP i.MX 8M Plus) + SPI TPM 2.0"]
    ROM["Boot ROM + fused key hash<br/>(hardware root of trust)"] -->|"K-CC-ROOT"| UB["U-Boot<br/>no stored env, no console"]
    UB -->|"K-CC-OS<br/>signed FIT config"| K["kernel + initramfs + DTB"]
    UB -.->|"measure PCR 0,1,8,9"| TPM[("TPM 2.0")]
    TPM -.->|"policy signed with K-CC-POL<br/>+ epoch"| K
  end
  subgraph FC["Flight controller: Pixhawk 6X"]
    BL["PX4 secure boot loader"] -->|"K-FC-FW, Ed25519"| PX4["PX4 firmware"]
  end
```

- **Verified boot (SR-005).** Two stages ([§2](docs/02-cc-boot-chain.md)). The i.MX 8M Plus boot ROM (NXP HAB) checks the boot loader against a table of RSA-4096 keys whose hash is burned into fuses. So U-Boot itself is verified from hardware, with no vendor-signed stage before the project's key. HAB enforces this only once the chip is closed, a separate permanent step. U-Boot then accepts only a FIT configuration signed with K-CC-OS that covers the kernel, initramfs and devicetree. It reads no environment from storage, offers no console and boots no legacy images.
- **Measured boot and sealing (SR-010).** U-Boot is built to extend PCRs 0, 1, 8 and 9 before running anything ([§3](docs/03-measured-boot-sealing.md)). The keys are sealed once to `TPM2_PolicyAuthorize`. Each release ships an MSS-signed policy for its predicted PCRs, so updates need no re-sealing.
- **Anti-rollback.** Neither U-Boot nor the boot ROM provides it in P2, so it is enforced at key release: an NV bit-field epoch in the policy denies keys to an older signed chain.
- **FC (SR-018).** PX4 Bootloader Secure Boot at `v1.18.0-rc1`: Ed25519 via monocypher, with an offline recovery key in a second slot ([§4](docs/04-fc-secure-boot.md)). PX4 has no firmware anti-rollback; P1 records that as THR-066 and closes it with a firmware-version check at the GCS (SR-045, P3).
- **Keys.** Five signing keys, all dev keys in P2, with a documented hand-off to P3's offline root and HSM tiers ([§5](docs/05-key-management.md)). The root key is RSA-4096 (128-bit). The fuses fix the key table, so the root can rotate only among the four keys fused at provisioning.

## Verification evidence

CI runs QEMU `virt` with U-Boot and swtpm. So far it proves the boot-loader configuration and the tamper cases (TC-01, TC-03, TC-04), that what U-Boot measures can be predicted from the release artifacts (TC-10), that the keys unseal in the approved boot state (TC-05), and that they do not unseal from a changed boot state, on another TPM, after rollback or under a rogue-signed policy (TC-06 to TC-08), and that the unsealed keys cross the TPM interface only encrypted (TC-09). For the FC it builds PX4's secure boot loader and firmware with a per-run key and shows, with PX4's own verification code on the host, that only the image signed with that key would start (TC-11). Only hardware can prove the root of trust, a real TPM, and PX4's check at reset ([§6](docs/06-verification.md)). An event passes only when all its CI and hardware runs pass; then a P1 pull request records it. Some results hold only under conditions the cases do not exercise yet, found by an audit on 2026-10-13: [§6.6](docs/06-verification.md#66-limits-of-the-ci-evidence) lists them.

<!-- BEGIN GENERATED: ve-status -->
| Event | Verifies (P1) | CI runs passed | Hardware runs passed | P2 status | P1 status |
|---|---|---|---|---|---|
| VE-07 CC verified boot and key sealing | SR-005, SR-010 | 9 of 9 | 0 of 9 | in progress | planned |
| VE-08 FC boots only signed firmware | SR-018 | 1 of 1 | 0 of 3 | in progress | planned |
<!-- END GENERATED: ve-status -->

Traceability is checked on every push. [`tools/validate_trace.py`](tools/validate_trace.py) fails the build if any of these hold:
- a child requirement doesn't refine a P2 parent, or changes its component or method;
- a child traces to a threat that P1 doesn't link to its parent;
- a test case cites a requirement its verification event doesn't cover;
- a passed or failed result does not cite the summary of a run of the same event and kind (CI or hardware) that records that result;
- a requirement or event is left without a test case.

[`tools/check_p1_snapshot.py`](tools/check_p1_snapshot.py) confirms the P1 snapshot matches P1 at the pinned commit. [`tools/check_evidence.py`](tools/check_evidence.py) fails if any committed evidence file differs from the SHA-256 recorded for it when its run was added. [`tools/check_no_secrets.py`](tools/check_no_secrets.py) fails on PEM-armored private keys (including OpenSSH and TSS), PX4 key files and WireGuard private keys in the tree.

## Repository map

[docs/GUIDE.md](docs/GUIDE.md) is a guide to the repo for people: how it fits, how it works, what is verified and what is open.

| Path | Contents | Status |
|---|---|---|
| [`docs/01-scope-and-trace.md`](docs/01-scope-and-trace.md) | P1 parents, child requirements, assumptions `A2-##`, changes proposed to P1 | Baselined |
| [`docs/02-cc-boot-chain.md`](docs/02-cc-boot-chain.md) | Hardware choice, stages, boot-loader configuration, emulated chain, anti-rollback | Baselined |
| [`docs/03-measured-boot-sealing.md`](docs/03-measured-boot-sealing.md) | PCRs, sealed objects, signed policies, epoch, update flow, session protection | Baselined |
| [`docs/04-fc-secure-boot.md`](docs/04-fc-secure-boot.md) | PX4 secure boot facts, workflow, recovery, gaps | Baselined |
| [`docs/05-key-management.md`](docs/05-key-management.md) | Key table, dev-key rules, hand-off to P3 | Baselined |
| [`docs/06-verification.md`](docs/06-verification.md) | Test cases, what emulation and hardware each prove, evidence rules | Baselined |
| [`docs/references.md`](docs/references.md) | Sources and tools, with pinned versions | Baselined |
| [`data/`](data/) | Child requirements, trace and test cases (CSV); pinned P1 snapshot | Populated |
| [`cc/`](cc/) | Pinned U-Boot release and P2 configuration, host and guest package pins, build script for the emulated chain, and the initramfs with its unseal agent ([`p2-unseal.c`](cc/initramfs/p2-unseal.c)) | Built |
| [`tests/ve07/`](tests/ve07/) | VE-07 emulated harness: QEMU `virt` + U-Boot + swtpm, with control runs on stock U-Boot and on one-setting variants of the P2 build | TC-01, TC-03 to TC-10 built |
| [`evidence/`](evidence/) | Captured logs and summaries, one folder per run | Populated |
| [`tools/predict_pcrs.py`](tools/predict_pcrs.py) | Predicts PCRs 0, 1, 8 and 9 from the signed FIT and U-Boot binary; checks an event log and measured PCRs against the prediction (TC-10) | Built |
| [`tools/approve_policy.py`](tools/approve_policy.py) | The MSS side of sealing: builds a release's approved policy (PCRs and epoch) and signs it with K-CC-POL | Built |
| [`tools/uboot_exposure.py`](tools/uboot_exposure.py) | Checks the U-Boot advisory register ([`data/uboot-advisories.csv`](data/uboot-advisories.csv)) against the pinned U-Boot commit and the Kconfig output of the QEMU and i.MX 8M Plus configurations; CI fails on an advisory exposed in either build with no recorded disposition, or on a recorded disposition the check contradicts | Built |
| [`fc/`](fc/) | PX4 pin, and the build of the secure boot loader and signed firmware with a per-run key in the pinned PX4 container | Built |
| [`tests/ve08/`](tests/ve08/) | VE-08 host harness: each image checked with PX4's own verification code on a 32-bit host | TC-11 built |
| [`bench/`](bench/) | Bench manual for the hardware runs, step by step with wiring diagrams, and the bench log | Step 1 written |

## Run the checks locally

```sh
python -m unittest discover -s tests
python tools/validate_trace.py
python tools/render_views.py --check
python tools/check_evidence.py
python tools/check_no_secrets.py
python tools/check_p1_snapshot.py   # needs network
```

Python 3.11+. Standard library only.

The emulated VE-07 run needs Ubuntu 24.04 ([`tests/ve07/README.md`](tests/ve07/README.md)):

```sh
cc/emu/install-host-packages.sh   # pinned packages from the Ubuntu snapshot
cc/build.sh                       # about 2 minutes on 4 cores
python3 tests/ve07/boot_cases.py --build build --out /tmp/ve07
```

## License

[Apache-2.0](LICENSE)
