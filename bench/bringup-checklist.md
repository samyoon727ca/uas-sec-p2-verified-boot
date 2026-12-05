# DEBIX Model A and ST STPM4RasPIV21 bench bring-up

Bring up the P2 companion-computer bench for VE-07 (SR-005 and SR-010) and check USB recovery for OI2-07. Use the 2 GB DEBIX Model A `EMB-iMX8MP-02` with SW1 unfitted, vendor Ubuntu 22.04 V3.14 (`DEBIX-Model-A-B-Infinity_Ubuntu22.04_L6.1.22_V3.14_20260325.img`), NXP `uuu` 1.5.243, and ST STPM4RasPIV21 board SC-KTPM-RASPIKJ1 with an ST33KTPM2X32DKJ1. [Bench manual](README.md) · [Bench log](log.md)

## Prerequisites

| Part | Use |
|---|---|
| DEBIX Model A, 2 GB (OKdo `EMB-iMX8MP-02`) | Companion computer, with SW1 unfitted |
| Raspberry Pi Debug Probe (Adafruit #5699) | Use its USB cable and JST-to-male UART lead |
| 2.54 to 2.0 mm F/F jumpers (Adafruit #1919) | Five two-wire housings, A–E |
| Raspberry Pi 5.1 V 3 A USB-C supply (Adafruit #4298) | DEBIX PWR port |
| 2 × 32 GB microSD cards, marked A and B | Mark each card with a fine pen so it fits the slot |
| 2 × USB-A to USB-C cables (Adafruit #4474) | Use one for PC to DEBIX OTG |
| Breadboard (Adafruit #3314) | Regulator and power rails |
| M/M jumpers (Adafruit #1957) | Breadboard wiring, TPM power and SPI selection |
| LD1117-3.3 (Adafruit #2165) | TO-220 regulator |
| 2 × 10 µF electrolytic capacitors | Regulator input and output |
| Multimeter | Measure the 3.3 V rail and check socket continuity |
| 2 × ST STPM4RasPIV21 boards (SC-KTPM-RASPIKJ1) | Use one on ECSPI2 in Step 4. Reserve the second for TC-07 |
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

Keep the raw files in the local session folder. Review the captures, then upload each to its named Foreman slot for the run date. Preserve the dated files with the bench sign-off. Record `pass`, `fail` or `blocked` for each step attempted and identify its evidence files in the table.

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
4. Connect the 5.1 V supply to **PWR** for a cold start with the slot empty. Start a 60-second timer.
5. Run `uuu -lsusb` immediately and about every five seconds until a new i.MX 8M Plus ROM entry appears (`SDPS`, `MX8MP`, VID:PID `1fc9:0146`). If it has yet to appear when the timer expires, take one final listing. Keep the board powered throughout. Save the baseline and every listing with its elapsed time, including any errors.
6. Record whether the endpoint appeared with SW1 unfitted and card A removed, and any UART evidence of another boot source. If the final listing succeeds and the endpoint was absent throughout the window, record **fail** for this recovery check. If host errors prevent a valid observation through the deadline, record **blocked** with the errors. In either case, shut down Linux if it booted and the console is accessible, disconnect PWR and OTG, and stop. Do not retry in this run.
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

**Expected result:** `uuu -lsusb` lists the i.MX 8M Plus ROM device within the enumeration window after the card-out cold start. The card-in boot reaches the U-Boot prompt and the log shows all eight SRK words and bank 1 word 3, without command or read errors. Fuse values are a baseline to record as found.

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
10. Reconnect the probe to the PC, open `debix-console` and apply PWR to the DEBIX. Read the voltage with the TPM unattached and take the multimeter photo if the reading is in range.
11. On a pass, use the console to run `sudo poweroff`. Wait for shutdown, then unplug PWR and the probe's USB cable before removing the meter leads. Leave housing C and the regulator wired for Step 4.

**Expected result:** The regulator output is steady at 3.23–3.37 V measured between the breadboard 3.3 V and GND rails. The regulator and capacitors show no abnormal heat.

If outside 3.23–3.37 V, unplug power immediately, record **fail**, and do not connect the TPM. Do the same if the voltage is unstable or any component heats abnormally. Record the reading and any available evidence. Do not retry.

- **Photo capture point:** Close-up of Housing C on J2 pins 5/6 and the breadboard LD1117-3.3 circuit with capacitor stripes visible. Save as `step3-regulator-wiring.jpg`.
- **Photo capture point:** Multimeter reading across the breadboard 3.3 V and GND rails under power. Save as `step3-multimeter.jpg`.

## Step 4: Wire the ST TPM board (ST33KTPM) to ECSPI2 and verify response

1. Confirm Step 3 passed and PWR, OTG and the probe's USB cable are unplugged. Identify the labelled top pins and the matching underside socket on one ST board. [TPM board pin map](README.md#the-tpm-board)
2. Seat housing D along J2 pins 22 (`ECSPI2_SS0`) and 24 (`ECSPI2_MOSI`). Flag the #1919 sockets with their J2 numbers. Push socket 22 onto TPM top pin 24 (`CS0`) and socket 24 onto top pin 19 (`MO`).
3. Seat housing E along J2 pins 26 (`ECSPI2_MISO`) and 28 (`ECSPI2_SCLK`). Flag the sockets. Push socket 26 onto TPM top pin 21 (`MI`) and socket 28 onto top pin 23 (`CK`).
4. Before applying power, use the meter in continuity mode to identify the underside holes. Check for a beep from hole 1 to `VPS`, from hole 6 to a `GND` pin, and from holes 15 and 17 to their respective top pins. If any check fails, stop with power unplugged and record **fail**.
5. Join holes 15 and 17 with one #1957 M/M jumper to select SPI. If supplied, a cap across the corresponding top pins can make this connection instead.
6. Run #1957 M/M jumpers from the verified breadboard 3.3 V rail to the hole under pin 1 (`VPS`) and from GND to the hole under pin 6 (`GND`).
7. Leave TPM pin 7 (`RST`, pulled up by R3 per DD2-17) and pins 22 (`IRQ`), 12 (`PP`), 3 (`SDA`) and 5 (`SCL`) open. Do not press the board's reset button during a run.
8. Check each connection against the pin map, including the SPI select link and the supply polarity. Verify J10, J6 and J2 pins 8, 10 and 12 are bare. Take the full wiring photo before applying power.
9. Connect the probe to the PC and open a fresh PuTTY log using `debix-console`.
10. Boot card A, log in and repeat the Step 1.5 boot-source check. If root is not on the `SD` card, shut down, record **fail** and do not retry.
11. Run the kernel and device-node checks. Look for a TPM on the ECSPI2 chip select used above and for `/dev/tpm0` and `/dev/tpmrm0`.

    ```sh
    sudo dmesg | grep -i tpm
    ls -l /dev/tpm*
    ```

12. If both TPM nodes exist, confirm the TPM's device path includes `30830000.spi` and ends at chip select 0. Use `tpm2_getcap` to query fixed properties through `/dev/tpmrm0`. Check `TPM2_PT_MANUFACTURER` for `STM ` (hex `0x53544D20`, with a trailing space). [Kernel resource manager](../docs/03-measured-boot-sealing.md#37-prototype-findings)

    ```sh
    readlink -f /sys/class/tpm/tpm0/device
    sudo env TPM2TOOLS_TCTI=device:/dev/tpmrm0 tpm2_getcap properties-fixed
    ```

13. If `/dev/tpmrm0` is absent, capture the raw `spidev` enumeration below and compare the ECSPI2 link with Step 1. A link under `30830000.spi` for CS0 (the `.0` suffix) records that Linux exposes the bus and chip select. Check the TPM lines for a driver probe error. If CS0 is still assigned to `spidev` and the TPM driver has not probed, record **blocked** pending the DEBIX devicetree overlay. The overlay must replace the CS0 `spidev` child with the SPI TPM child, and the kernel must support `tpm_tis_spi` (`CONFIG_TCG_TIS_SPI`). Once the DEBIX overlay is available under `cc/`, enable it on a card B build and rerun detection. The raw `spidev` listing alone cannot establish a TPM response. [DEBIX build status](../docs/GUIDE.md)

    ```sh
    ls -l /sys/class/spidev/ /dev/spidev*
    ```

14. If the TPM binds on ECSPI2 and `tpm2_getcap` is missing, record **blocked** and save the kernel and device-node output. In either blocked case, keep the vendor boot image on card A as the baseline.
15. Run `sudo poweroff` and wait for shutdown. Unplug PWR and the probe's USB cable before touching any wiring.
16. Close PuTTY and save the detection log.

**Expected result:** The kernel reports a TPM 2.0 on ECSPI2, `/dev/tpm0` and `/dev/tpmrm0` exist, and `tpm2_getcap properties-fixed` returns manufacturer `STM ` (`0x53544D20`) through `/dev/tpmrm0`.

If the wiring check fails, leave the board unpowered. If the supply becomes unstable or anything heats abnormally, unplug power immediately. Otherwise, shut down normally on a driver probe error, a missing TPM node with no `spidev` binding to explain it, a different SPI controller or chip select, or a failed or unexpected manufacturer response. Save the available evidence, record **fail** and do not retry. For the blocked cases above, save the diagnostic output and stop with the blocker in Notes.

- **Photo capture point:** Full wired bench showing housings A–E on J2, the 3.3 V breadboard, and TPM board connections before power-on. Save as `step4-tpm-wiring.jpg`.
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
