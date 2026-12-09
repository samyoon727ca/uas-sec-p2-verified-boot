# Download helpers shared by cc/build.sh and cc/uboot/exposure_configs.sh.
# Sourced, not run. The caller sets ROOT (the repository root) and DL (the
# download cache) and runs with set -euo pipefail.

pin() { awk -v k="$1:" '$1 == k {print $2}' "$ROOT/cc/uboot/pin.txt"; }

fetch() { # sha256 dest url [mirror...]
  # The SHA-256 decides what is accepted; a URL is only a carrier. The URLs are
  # tried in order, and the first that delivers the pinned bytes is used.
  # Each attempt downloads to its own temporary file next to dest, and only a
  # verified file is renamed into place (atomic within one directory), so runs
  # sharing the cache (cc/build.sh, cc/uboot/exposure_configs.sh) never see or
  # remove each other's partial downloads.
  local sha=$1 dest=$2 url part; shift 2
  if [[ -f $dest ]] && echo "$sha  $dest" | sha256sum -c --status; then return; fi
  for url in "$@"; do
    part=$(mktemp "$dest.part.XXXXXX")
    if ! curl -sSfL --retry 3 --connect-timeout 20 -o "$part" "$url"; then
      echo "download failed: $url" >&2; rm -f "$part"; continue
    fi
    if echo "$sha  $part" | sha256sum -c --status; then
      chmod 644 "$part"; mv -f "$part" "$dest"; echo "fetched $(basename "$dest") from $url"; return
    fi
    echo "SHA-256 mismatch for $url" >&2; rm -f "$part"
  done
  echo "no source delivered $(basename "$dest") with SHA-256 $sha" >&2; exit 1
}

fetch_uboot() { # outdir
  # The pinned U-Boot tarball (cc/uboot/pin.txt), checked against its SHA-256
  # and unpacked fresh into outdir/src. Sets SRC to the unpacked tree.
  local ver tar urls
  ver=$(pin version)
  tar=$DL/u-boot-$ver.tar.bz2
  mapfile -t urls < <(pin url; pin mirror)
  fetch "$(pin sha256)" "$tar" "${urls[@]}"
  SRC=$1/src/u-boot-$ver
  rm -rf "$SRC" && mkdir -p "$1/src" && tar -xjf "$tar" -C "$1/src"
}
