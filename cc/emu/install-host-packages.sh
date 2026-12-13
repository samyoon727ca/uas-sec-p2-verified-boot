#!/usr/bin/env bash
# Install the pinned Ubuntu 24.04 host packages from the Ubuntu archive
# snapshot named in a package list (default: host-packages.txt next to this
# script), then check every installed version.
#   cc/emu/install-host-packages.sh [list]
# Uses only the snapshot source, so the runner's own mirrors are not consulted.
# apt verifies the snapshot's signed Release file and each package's SHA-256.
# The snapshot is pinned above 1000 (and the host's own apt preferences are not
# read), so when the runner image already holds a newer build of a dependency
# that a listed package needs at an exact version (e.g. libssl3t64 for
# libssl-dev, binutils-common for binutils-aarch64-linux-gnu, libuuid1 for
# uuid-dev), apt moves it back to the snapshot's build instead of stopping with
# "held broken packages". apt only changes what this install needs.
# Downloads from the snapshot are retried (see net below); the install is not.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
LIST=${1:-$HERE/host-packages.txt}
TS=$(awk '$1 == "snapshot:" {print $2}' "$LIST")
[[ $TS =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || { echo "bad snapshot timestamp in $LIST" >&2; exit 1; }
mapfile -t PKGS < <(grep -Ev '^(#|snapshot:|$)' "$LIST")

SRC=$(mktemp -d)
trap 'rm -rf "$SRC"' EXIT
cat > "$SRC/p2-snapshot.sources" <<SOURCES
Types: deb
URIs: https://snapshot.ubuntu.com/ubuntu/$TS
Suites: noble noble-updates noble-security
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
mkdir "$SRC/preferences.d"
cat > "$SRC/preferences.d/p2-snapshot.pref" <<PREFS
Package: *
Pin: origin "snapshot.ubuntu.com"
Pin-Priority: 1001
PREFS
APT=(-o "Dir::Etc::SourceList=/dev/null" -o "Dir::Etc::SourceParts=$SRC"
     -o "Dir::Etc::Preferences=/dev/null" -o "Dir::Etc::PreferencesParts=$SRC/preferences.d"
     -o "APT::Get::List-Cleanup=false"
     -o "Acquire::IndexTargets::deb::CNF::DefaultEnabled=false" -o "Acquire::Languages=none")
SUDO=$([[ $(id -u) -eq 0 ]] && echo "" || echo sudo)

# The snapshot service at times answers a share of requests with a 5xx error,
# or drops the connection, for hours. apt 2.8 retries a dropped connection but
# not a 5xx, so each failed file fails the apt-get call. Two things limit this.
# The update fetches only the Release and Packages files (the last two -o
# options above). The runner's command-not-found metadata (CNF) and the
# translations are not fetched: this install does not use them, and each extra
# file is one more that can fail. The steps that only download (the index
# update and fetching the .debs) are tried up to ten times, 30 s apart. apt
# keeps the files that already arrived, so each attempt fetches only what is
# still missing. The install itself runs once, so a dependency conflict fails
# straight away.
net() {
  local n
  for n in 1 2 3 4 5 6 7 8 9 10; do
    "$@" && return 0
    (( n == 10 )) || { echo "snapshot download failed (attempt $n of 10), retrying in 30 s" >&2; sleep 30; }
  done
  return 1
}

# apt keeps a suite's lists only when its Release file and all its Packages
# files arrived in the same attempt, and each attempt asks for every Release
# file again. The update is done once all six Packages lists (three suites, two
# components) are in place, even if this attempt failed to refresh a Release
# file it already holds. The snapshot does not change, so that copy is current.
update() {
  local f n=0
  $SUDO apt-get "${APT[@]}" update -qq --error-on=any && return 0
  while read -r f; do
    if [[ -e $f ]]; then n=$((n + 1)); fi
  done < <(apt-get "${APT[@]}" indextargets --format '$(FILENAME)' 'Identifier: Packages')
  (( n == 6 ))
}

net update
want=()
for line in "${PKGS[@]}"; do read -r name version <<< "$line"; want+=("$name=$version"); done
INSTALL=(install -y -qq --no-install-recommends --allow-downgrades "${want[@]}")
net $SUDO apt-get "${APT[@]}" "${INSTALL[@]}" --download-only
# A downgrade of a shared library (libc6, libssl3t64) must not make
# needrestart restart the runner's own services in the middle of the job.
$SUDO env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get "${APT[@]}" "${INSTALL[@]}"

bad=0
for line in "${PKGS[@]}"; do
  read -r name version <<< "$line"
  got=$(dpkg-query -W -f='${Version}' "$name" 2>/dev/null || echo missing)
  if [[ $got == "$version" ]]; then echo "OK    $name $got"; else echo "DIFF  $name want $version got $got"; bad=1; fi
done
exit $bad
