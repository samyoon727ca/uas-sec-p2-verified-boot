#!/usr/bin/env bash
# U-Boot .config files for the advisory check (tools/uboot_exposure.py,
# data/uboot-advisories.csv), made with Kconfig only. Nothing is compiled.
#   qemu    qemu_arm64_defconfig + cc/uboot/p2.config + cc/uboot/qemu.config,
#           the same as the hardened build in cc/build.sh
#   imx8mp  imx8mp_debix_model_a_defconfig + cc/uboot/p2.config
# P2 does not build a DEBIX boot loader yet, so the imx8mp config only
# approximates the target: the board defconfig with P2's hardening on top.
# The board's own fragment, when P2 adds one, may enable more symbols (TPM,
# storage, network), and an advisory reported compiled-out here may then apply.
# The source is the pinned tarball, checked against its SHA-256 (cc/fetch.sh).
# The qemu config is checked against its fragments as in cc/build.sh. The imx8mp
# config is not: the defconfig lacks what some p2.config lines depend on, and
# those lines are listed instead.
# Output: $OUT/qemu.config and $OUT/imx8mp.config (default OUT=build/exposure).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$ROOT/build/exposure}
DL=${DL:-$ROOT/.cache/dl}
export CROSS_COMPILE=${CROSS_COMPILE:-aarch64-linux-gnu-}
mkdir -p "$OUT" "$DL"

. "$ROOT/cc/fetch.sh"
fetch_uboot "$OUT"   # sets SRC

kconfig() { # name defconfig fragment...
  local name=$1 defconfig=$2 B=$OUT/kconfig-$1; shift 2
  rm -rf "$B"
  make -s -C "$SRC" O="$B" "$defconfig"
  "$SRC/scripts/kconfig/merge_config.sh" -m -O "$B" "$B/.config" "$@" >/dev/null
  make -s -C "$SRC" O="$B" olddefconfig
  cp "$B/.config" "$OUT/$name.config"
}

kconfig qemu qemu_arm64_defconfig "$ROOT/cc/uboot/p2.config" "$ROOT/cc/uboot/qemu.config"
python3 "$ROOT/cc/uboot/check_config.py" "$OUT/qemu.config" "$ROOT/cc/uboot/p2.config" "$ROOT/cc/uboot/qemu.config"

kconfig imx8mp imx8mp_debix_model_a_defconfig "$ROOT/cc/uboot/p2.config"
python3 "$ROOT/cc/uboot/check_config.py" "$OUT/imx8mp.config" "$ROOT/cc/uboot/p2.config" \
  || echo "imx8mp: the p2.config lines above did not apply over the DEBIX defconfig" >&2

(cd "$OUT" && sha256sum qemu.config imx8mp.config)
