# DEBIX Model A and ANAVI TPM 2.0 bench bring-up

Bring up the P2 companion-computer bench for VE-07 (SR-005 and SR-010) and check USB recovery for OI2-07. Use the 2 GB DEBIX Model A `EMB-iMX8MP-02` with SW1 unfitted, vendor Ubuntu 22.04 V3.14 (`DEBIX-Model-A-B-Infinity_Ubuntu22.04_L6.1.22_V3.14_20260325.img`), NXP `uuu` 1.5.243, and ANAVI TPM 2.0 with the Infineon SLB9672. [Bench manual](README.md) · [Bench log](log.md)

## Prerequisites

| Part | Use |
|---|---|
| DEBIX Model A, 2 GB (OKdo `EMB-iMX8MP-02`) | Companion computer, with SW1 unfitted |
| Raspberry Pi Debug Probe (Adafruit #5699) | Use its USB cable and JST-to-male UART lead |
| 2.54 to 2.0 mm F/F jumpers (Adafruit #1919) | Five two-wire housings, A–E |
| Raspberry Pi 5.1 V 3 A USB-C supply (Adafruit #4298) | DEBIX PWR port |
| 2 × 32 GB microSD cards, marked A and B | Mark each card with a fine pen so it fits the slot |
| USB-A to USB-C cable (Adafruit #4474) | PC to the DEBIX OTG port |
| Breadboard (Adafruit #3314) | Regulator and power rails |
| M/M jumpers (Adafruit #1957) | Breadboard connections |
| LD1117-3.3 (Adafruit #2165) | TO-220 regulator |
| 2 × 10 µF electrolytic capacitors | Regulator input and output |
| Multimeter | Measure the 3.3 V rail |
| ANAVI TPM 2.0 (Infineon SLB9672) and its module pinout | SPI TPM on ECSPI2 |
| Masking tape and pen | Flag wires with J2 pin numbers and cover the spare socket |
| Phone camera | Wiring and measurement evidence |

- Windows PC with a microSD reader, PowerShell, [PuTTY](https://www.chiark.greenend.org.uk/~sgtatham/putty/) and [balenaEtcher](https://etcher.balena.io/).
- NXP [`uuu` 1.5.243](https://github.com/nxp-imx/mfgtools/releases/tag/uuu_1.5.243) on the PC's `PATH`.
- Keep the bench login in the owner's password manager. This run uses no signing keys. Keep all credentials out of `evidence/` and git.

## Safety

- **Never write or override a fuse.** `fuse prog` and `fuse override` are forbidden. Burning the HAB SRK hash and closing the i.MX 8M Plus chip are irreversible and outside this run.
- **Unplug power before connecting, moving or removing any wire.** Disconnect PWR, OTG and the Debug Probe's USB cable before changing the J2, breadboard or TPM wiring.
- **J2 pins 6 and 8 carry 5 V.** Only pin 6 feeds the LD1117-3.3 input, starting in Step 3. Pins 8, 10 (power-key) and 12 (reset) stay bare. Never wire J10 (LVDS) or J6 (second Ethernet) beside J2.
- Keep the vendor boot image on card A. Step 1's flash overwrites the selected card, so verify the target before clicking **Flash**. Keep P2 custom builds on card B for later work.
- Touch grounded metal before handling the DEBIX or TPM.
- Review logs and frame photos before uploading. Keep passwords, private keys, tokens, Wi-Fi SSIDs and personal desk items out of the public repo. Strip EXIF from photos. Foreman strips JPEG EXIF automatically on upload.

## Board, J2 header, and jumper reference

Lay the board flat with Ethernet and USB toward you. On the left edge, PWR is above OTG. On the right edge, J2 is the outer pair of columns, marked `39` and `40` at the far end. Pin 1 has a square pad on the underside at the Ethernet end. The odd pins run along the board edge. J2 uses 2.0 mm pitch, with 3.3 V UART and SPI signals. It has no 3.3 V supply pin.

![Board orientation and the PWR, OTG, SW1 and J2 locations](img/board-top.svg)
![Photo showing J2 at the board edge and J10 and J6 beside it](img/j2-photo.jpg)
![J2 signal map and housing positions](img/j2-map.svg)

**Caption: the map labels housings D and E "Step 3". Step 3 adds only housing C. Seat housings D and E in Step 4, after Step 3's voltage check passes.**

![Adafruit #1919 two-wire housing and individual sockets](img/jumper-1919.svg)

Each #1919 housing connects both pins. Seat it straight down and flag both wires at their 2.54 mm ends. Pull by the housing when removing it.

| Housing | Placement on J2 | Connections |
|---|---|---|
| A | Along the outer column, 9 / 11 | 9 `UART2_RXD` → probe orange (TX), 11 `UART2_TXD` → probe yellow (RX) |
| B | Across the columns, 39 / 40 | 39 GND → probe black, 40 GND → taped spare socket |
| C | Across the columns, 5 / 6 | 5 GND → breadboard ground, 6 `VDD_5V` → regulator VIN |
| D | Along the inner column, 22 / 24 | 22 `ECSPI2_SS0` → TPM CS, 24 `ECSPI2_MOSI` → TPM MOSI |
| E | Along the inner column, 26 / 28 | 26 `ECSPI2_MISO` → TPM MISO, 28 `ECSPI2_SCLK` → TPM CLK |

## Evidence folder convention

`evidence/bench-bringup/<YYYY-MM-DD>/stepN-<name>.<ext>`

Use the date of the run. Keep raw files in the local session folder and upload the reviewed files to the matching Foreman slots. Record the observed results in sign-off, using `pass`, `fail` or `blocked`.

This path is for capture and review only. [`tools/check_evidence.py`](../tools/check_evidence.py) accepts only `<event>-<ci|hw>/<YYYYMMDD>-<commit>` run folders and fails on any file in `evidence/<folder>/<subfolder>/` that `evidence/SHA256SUMS` does not list, so never merge `evidence/bench-bringup/`. Before committing evidence:

1. Review and redact every file. Registered files are never edited ([evidence rules](../docs/06-verification.md#64-evidence-rules)).
2. Copy the reviewed files, unchanged and with the same names, into `evidence/ve07-hw/<YYYYMMDD>-<commit>/`. Use the run date and the short hash of the commit whose checklist you followed (`git rev-parse --short HEAD`).
3. Add a `summary.md` there that names this as a Steps 1–4 bench bring-up, copies the sign-off results and states that it records no test-case result. Omit `summary.json`, which records test-case results.
4. Delete `evidence/bench-bringup/`, then register the hashes and check the manifest:

   ```sh
   python3 -B tools/check_evidence.py --add ve07-hw/<YYYYMMDD>-<commit>
   python3 -B tools/check_evidence.py
   ```

5. Commit the run folder with `evidence/SHA256SUMS`. Leave `hw_status` and `hw_evidence` in `data/testcases.csv` unchanged.

## Step 1: First boot with the serial console

### 1.1 Make card A (on the PC)

1. Download the pinned Ubuntu 22.04 image from the [DEBIX OS images page](https://debix.io/Software/downloadn.html). The 2026-11-09 [desk review](log.md#2026-11-09-desk-review-no-bench-work) confirmed the download was 4,294,967,296 bytes and matched the vendor MD5. It did not establish whether card A had been flashed.
2. Run this in PowerShell. Record the image name and the computed MD5 in the run notes. It must match `16C56AA936BC02503C8AB4CC4DF4B048`.

   ```powershell
   Get-FileHash -Algorithm MD5 .\DEBIX-Model-A-B-Infinity_Ubuntu22.04_L6.1.22_V3.14_20260325.img
   ```

3. Insert card A into the PC's card reader.
4. In balenaEtcher, choose **Flash from file** and select the image.
5. Choose **Select target** and verify that the selected disk is card A by checking its size.
6. Click **Flash** and wait for Etcher's verification to succeed.
7. If Windows offers to format the Linux partitions, click **Cancel**. Eject card A from the PC.

### 1.2 Set up PuTTY (on the PC)

1. Connect the Debug Probe to the PC by USB. In Device Manager, open **Ports (COM & LPT)** and note the COM port for the probe's **USB Serial Device**. The desk review saw `COM3`. If several ports appear, unplug and reconnect the probe to identify its current port.
2. In PuTTY **Session**, set **Connection type** to **Serial**, **Serial line** to that COM port and **Speed** to **115200**.
3. Under **Connection → Serial**, set **Data bits** to **8**, **Stop bits** to **1**, **Parity** to **None** and **Flow control** to **None**.
4. Create a local session folder. Under **Session → Logging**, select **All session output** and set the log path in that folder, for example `C:\Users\<you>\p2-bench\2026-10-24\putty-&Y&M&D-&T.log`. PuTTY expands the date and time in the name.
5. Return to **Session**, enter `debix-console` under **Saved Sessions** and click **Save**.
6. Unplug the probe's USB cable before wiring it to J2.

### 1.3 Look at the board and check SW1 (unpowered)

1. Photograph the top and underside in good light for the local session notes.
2. Identify J2 from its `39`/`40` markings and photograph its square pin 1 pad on the underside. J10 is marked `29`/`30` on the adjacent header.
3. Find SW1's bare footprint beside RST and photograph its legend. The desk review confirmed `01` USB serial download, `10` eMMC and `11` TF (microSD). There is no switch to set on this board. The legend alone does not establish the boot mode with SW1 unfitted.
4. If SW1 is fitted, stop and record **blocked** for the revision mismatch. [Board procedure](README.md#13-look-at-the-board-and-set-sw1-unpowered)

### 1.4 Wire the console (unpowered)

![Step 1 wiring from the Debug Probe UART to J2 housings A and B](img/step1-console.svg)

1. Peel two pairs off the #1919 ribbon.
2. Seat housing A along outer-column pins 9 and 11, the fifth and sixth pins from Ethernet. Label its wires `9` and `11`.
3. Seat housing B across pins 39 and 40, the last pair at the far end from Ethernet. Label its wires `39` and `40`.
4. Plug the JST-to-male lead into the Debug Probe's **U** port. Leave **D** empty.
5. Connect orange (probe TX) to socket 9, yellow (probe RX) to socket 11 and black (GND) to socket 39.
6. Tape over socket 40, the spare GND wire.
7. Verify that both housings are fully seated, the three wire colors match their pin numbers, J2 pins 6, 8, 10 and 12 are bare, and J10 and J6 are empty.
8. Take the wiring photo before connecting power.

### 1.5 Boot and log in

1. Insert card A in the DEBIX microSD slot.
2. Reconnect the Debug Probe to the PC. In PuTTY, select `debix-console`, click **Load**, then **Open**.
3. Plug the 5.1 V 3 A supply into the DEBIX **PWR** port.
4. Watch for the U-Boot banner, Linux boot messages and a `login:` prompt. Press Enter if the screen goes quiet.
5. Log in as `debix` using the vendor default password listed on the DEBIX images page.
6. Before changing anything, confirm Linux booted from card A. With SW1 unfitted, another boot source can show the same kernel and model. Run these read-only checks. PuTTY records them in the session log.

   ```sh
   findmnt -n -o SOURCE /
   lsblk -o NAME,SIZE,TYPE,MOUNTPOINT
   grep . /sys/block/mmcblk*/device/type
   ```

   The root partition from `findmnt` must sit on an `mmcblkN` disk of roughly 28–30 G (card A's 32 GB) in `lsblk`, and that same `mmcblkN` must read `SD` in the last command. If root is on a disk that reads `MMC` (eMMC) or on a non-`mmcblk` disk, or you cannot match the three outputs, do not run `passwd`. Run `sudo poweroff`, unplug PWR and record **fail** with the log. Do not retry.
7. Change the password with `passwd` and save it in the owner's password manager.
8. Run the baseline commands in PuTTY. The `echo` adds a newline after the model string.

   ```sh
   uname -a
   cat /proc/device-tree/model; echo
   ls -l /sys/class/spidev/
   ```

9. Find the `spidev` link containing `30830000.spi` (ECSPI2). Record its name, for example `spidev1.0`, for Step 4.

### 1.6 Shut down

1. Run `sudo poweroff` and wait for `reboot: Power down` or 10 seconds of console silence after shutdown starts.
2. Unplug PWR.
3. Close PuTTY and save the reviewed session output in the log slot below.
4. Leave housings A and B in place for Step 2.

**Expected result:** Etcher verifies card A. PuTTY shows U-Boot and Linux booting to a login prompt, and the boot-source check puts the root filesystem on the `SD` card. `uname -a` reports Linux 6.1.22, the model identifies the DEBIX Model A, and a `spidev` symlink points under `30830000.spi`.

If the hash or flash verification fails, the wiring check fails, the console cannot reach login, or the baseline output differs, stop. Shut down if Linux is running, disconnect power and record **fail** with the available evidence. Do not retry in this run.

- **Photo capture point:** Close-up of J2 housings A and B wiring with pins countable before power-on. Save as `step1-wiring.jpg`.
- **Log capture point:** Full PuTTY session output (U-Boot banner, Linux boot, and the three commands). Save as `step1-console.log`.

## Step 2: USB recovery check (uuu) and read-only fuse read

1. With PWR and OTG unplugged, remove card A. Leave SW1 unfitted.
2. On the PC, run `uuu -lsusb` in PowerShell before connecting OTG. Record the baseline listing and confirm the banner identifies version 1.5.243.
3. Connect the PC to **OTG** (the lower USB-C port) with the #4474 cable. Open `debix-console` in PuTTY to observe any boot messages.
4. Connect the 5.1 V supply to **PWR** for a cold start with the slot empty.
5. Run the same listing again on the PC and save both listings. Note that SW1 is unfitted, card A is out, and whether the UART showed a boot from another source.

   ```powershell
   uuu -lsusb
   ```

6. Look for a new i.MX 8M Plus USB serial-download entry (`SDPS`, `MX8MP`, VID:PID `1fc9:0146`). This checks whether card removal and a cold start reach the ROM's recovery endpoint on this board (OI2-07). Use only the listing command. If the device is absent or the listing fails, save the host output and UART messages. If Linux booted from another source and the console is accessible, shut it down normally. Disconnect PWR and OTG, record **fail** and do not retry.
7. Unplug PWR and OTG after the recovery check.
8. Reinsert card A while the board is unpowered.
9. Close and reopen `debix-console` to start a fresh PuTTY log.
10. Reconnect PWR and press a key during the U-Boot autoboot countdown to reach its `=>` prompt.
11. Run only these fuse reads. Bank 6 words 0–3 and bank 7 words 0–3 hold the eight SRK hash words. Read bank 1 word 3 for the boot-security configuration (`SEC_CONFIG`, close bit mask `0x02000000`). **`fuse prog` and `fuse override` are forbidden.** [Boot-chain §2.8](../docs/02-cc-boot-chain.md#28-fuse-preflight) · [NXP-FUSE entry](../docs/references.md#companion-computer)

    ```text
    fuse read 6 0 4
    fuse read 7 0 4
    fuse read 1 3
    ```

12. Record the returned words as found and whether the `SEC_CONFIG` close bit is set. Use the cold-start USB observation to establish recovery behavior with SW1 unfitted.
13. Unplug PWR at the U-Boot prompt before Linux starts. Close PuTTY and save the fuse-read log. Leave card A and housings A and B installed.

**Expected result:** `uuu -lsusb` lists the i.MX 8M Plus ROM device after the card-out cold start. The card-in boot reaches the U-Boot prompt and the log shows all eight SRK words and bank 1 word 3, without command or read errors. Fuse values are a baseline to record as found.

If U-Boot cannot be interrupted or any read fails, stop and save the available output. Shut down if Linux booted, then unplug power. Record **fail** and do not retry.

- **Log capture point:** Host `uuu -lsusb` / recovery check output. Save as `step2-uuu-recovery.log`.
- **Log capture point:** U-Boot read-only `fuse read` output from PuTTY. Save as `step2-fuse-read.log`.

## Step 3: 3.3 V breadboard regulator for the TPM (measured unattached)

1. Unplug PWR, OTG and the Debug Probe's USB cable. Leave the TPM unattached.
2. Seat housing C across J2 pins 5 (GND) and 6 (`VDD_5V`). Label both wires and plug an M/M jumper into each socket to reach the breadboard.
3. Fit the LD1117-3.3 on breadboard #3314 with its three legs on separate strips. With the marked face toward you and the legs pointing down, verify the TO-220 pinout from left to right: pin 1 GND, pin 2 VOUT (also the metal tab), pin 3 VIN.
4. Connect J2 pin 5 and regulator pin 1 to the breadboard GND rail.
5. Connect J2 pin 6 to regulator pin 3 (VIN).
6. Connect regulator pin 2 (VOUT) to the breadboard 3.3 V rail. Keep the tab clear of ground and other conductors.
7. Connect one 10 µF capacitor from VIN to GND, positive lead to VIN. Connect the other from VOUT to GND, positive lead to VOUT. **Check both negative stripes go to GND.**
8. Trace the wiring before applying power. Check that only pin 6 feeds VIN, VOUT is separate from VIN and GND, the ground rail is common, and pins 8, 10 and 12 and headers J10 and J6 are bare. If any check fails, leave the board unpowered and record **fail** with the wiring photo. Do not retry.
9. Take the regulator-wiring photo. Set the multimeter to DC volts. With the leads in COM and V, place black on the breadboard GND rail and red on the 3.3 V rail.
10. Reconnect the probe to the PC and apply PWR to the DEBIX. Read the voltage with the TPM unattached and take the multimeter photo if the reading is in range.
11. On a pass, use the console to run `sudo poweroff`. Wait for shutdown, then unplug PWR and the probe's USB cable before removing the meter leads. Leave housing C and the regulator wired for Step 4.

**Expected result:** The regulator output is steady at 3.23–3.37 V measured between the breadboard 3.3 V and GND rails. The regulator and capacitors show no abnormal heat.

If outside 3.23–3.37 V, unplug power immediately, record **fail**, and do not connect the TPM. Do the same if the voltage is unstable or any component heats abnormally. Record the reading and any available evidence. Do not retry.

- **Photo capture point:** Close-up of Housing C on J2 pins 5/6 and the breadboard LD1117-3.3 circuit with capacitor stripes visible. Save as `step3-regulator-wiring.jpg`.
- **Photo capture point:** Multimeter reading across the breadboard 3.3 V and GND rails under power. Save as `step3-multimeter.jpg`.

## Step 4: Wire ANAVI TPM 2.0 (SLB9672) to ECSPI2 and verify response

1. Confirm Step 3 passed and PWR, OTG and the probe's USB cable are unplugged. Identify CS, MOSI, MISO, CLK, 3.3 V and GND on the ANAVI module using its pinout and connector orientation.
2. Seat housing D along J2 pins 22 (`ECSPI2_SS0`) and 24 (`ECSPI2_MOSI`). Flag both wires, then connect 22 to TPM CS and 24 to TPM MOSI.
3. Seat housing E along J2 pins 26 (`ECSPI2_MISO`) and 28 (`ECSPI2_SCLK`). Flag both wires, then connect 26 to TPM MISO and 28 to TPM CLK.
4. Connect TPM GND to the common GND rail and TPM 3.3 V to the verified breadboard 3.3 V rail. Leave the TPM reset on its module pull-up (DD2-17). [Boot-chain design decisions](../docs/02-cc-boot-chain.md#26-design-decisions)
5. Check each signal and power connection end to end. Verify that the TPM uses the regulator output, J10 and J6 are bare, and J2 pins 8, 10 and 12 are bare. Take the full wiring photo.
6. Connect the probe to the PC and open a fresh PuTTY log using `debix-console`.
7. Boot card A, log in and repeat the Step 1.5 boot-source check. If root is not on the `SD` card, shut down, record **fail** and do not retry.
8. Run the kernel and device-node checks. Look for a TPM on the ECSPI2 chip select used above and for `/dev/tpm0` and `/dev/tpmrm0`.

   ```sh
   sudo dmesg | grep -i tpm
   ls -l /dev/tpm*
   ```

9. If both TPM nodes exist, confirm the TPM's device path includes `30830000.spi` and ends at chip select 0. Use `tpm2_getcap` to query fixed properties through `/dev/tpmrm0`. Check `TPM2_PT_MANUFACTURER` for `IFX` (hex `0x49465800`, with a trailing NUL). [Kernel resource manager](../docs/03-measured-boot-sealing.md#37-prototype-findings)

   ```sh
   readlink -f /sys/class/tpm/tpm0/device
   sudo env TPM2TOOLS_TCTI=device:/dev/tpmrm0 tpm2_getcap properties-fixed
   ```

10. If `/dev/tpmrm0` is absent, capture the raw `spidev` enumeration below and compare the ECSPI2 link with Step 1. A link under `30830000.spi` for CS0 (the `.0` suffix) records that Linux exposes the bus and chip select. Check the TPM lines for a driver probe error. If CS0 is still assigned to `spidev` and the TPM driver has not probed, record **blocked** pending the DEBIX devicetree overlay. The overlay must replace the CS0 `spidev` child with the SPI TPM child, and the kernel must support `tpm_tis_spi` (`CONFIG_TCG_TIS_SPI`). Once the DEBIX overlay is available under `cc/`, enable it on a card B build and rerun detection. The raw `spidev` listing alone cannot establish a TPM response. [DEBIX build status](../docs/GUIDE.md)

    ```sh
    ls -l /sys/class/spidev/ /dev/spidev*
    ```

11. If the TPM binds on ECSPI2 and `tpm2_getcap` is missing, record **blocked** and save the kernel and device-node output. In either blocked case, keep the vendor boot image on card A as the baseline.
12. Run `sudo poweroff` and wait for shutdown. Unplug PWR and the probe's USB cable before touching any wiring.
13. Close PuTTY and save the detection log.

**Expected result:** The kernel reports a TPM 2.0 on ECSPI2, `/dev/tpm0` and `/dev/tpmrm0` exist, and `tpm2_getcap properties-fixed` returns manufacturer `IFX` through `/dev/tpmrm0`.

If the wiring check fails, leave the board unpowered. If the supply becomes unstable or anything heats abnormally, unplug power immediately. Otherwise, shut down normally on a driver probe error, a missing TPM node with no `spidev` binding to explain it, a different SPI controller or chip select, or a failed or unexpected manufacturer response. Save the available evidence, record **fail** and do not retry. For the blocked cases above, save the diagnostic output and stop with the blocker in Notes.

- **Photo capture point:** Full wired bench showing housings A–E on J2, the 3.3 V breadboard, and ANAVI TPM 2.0 connections before power-on. Save as `step4-tpm-wiring.jpg`.
- **Log capture point:** PuTTY log showing boot, `dmesg` TPM lines, `/dev/tpm*`, and `tpm2_getcap properties-fixed` (or raw `spidev` probe output if overlay is pending). Save as `step4-tpm-detect.log`.

## Sign-off

| Step | Result | Operator | Date | Evidence file | Notes |
|---|---|---|---|---|---|
| 1: First boot with serial console | | | | | |
| 2: USB recovery and fuse read | | | | | |
| 3: Regulator output with TPM unattached | | | | | |
| 4: TPM response on ECSPI2 | | | | | |

## Pass rule

All four steps must pass with the required photos and logs saved and zero fuses modified. This sign-off covers bench bring-up only. VE-07 hardware verification requires its own test runs. [Verification plan](../docs/06-verification.md)
