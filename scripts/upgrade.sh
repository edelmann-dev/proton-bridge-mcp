#!/usr/bin/env bash
# Upgrade a `uv tool` install of proton-bridge-mcp (either build, or both) to the latest release.
#
# Looks up the latest release on GitHub, shows what changed since the installed version, asks, then installs that
# release's tag with `uv tool install`. (`uv tool upgrade` can't do this: the install is pinned to a tag.)
#
# This is a separate script on purpose, not a command of the server: the program that holds the Bridge password only
# ever connects to loopback. It needs a terminal and has no --yes flag, so it can't run as a silent auto-update.

set -euo pipefail

REPO="https://github.com/edelmann-dev/proton-bridge-mcp"
RAW="https://raw.githubusercontent.com/edelmann-dev/proton-bridge-mcp"

die() {
  echo "error: $*" >&2
  exit 1
}

# Everything runs from main, called on the last line, so a partly downloaded script does nothing.
main() {
  local cmd name line version installed latest_url latest oldest changelog answer spec
  local outdated="" versions="" found=""

  for cmd in uv curl; do
    command -v "$cmd" >/dev/null || die "$cmd is not installed or not on PATH"
  done

  latest_url=$(curl -fsS --proto '=https' --max-time 30 -o /dev/null -w '%{redirect_url}' "$REPO/releases/latest") ||
    die "can't look up the latest release at $REPO/releases/latest"
  latest=${latest_url#"$REPO/releases/tag/v"}
  [[ $latest =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "unexpected latest release: '$latest_url'"

  installed=$(uv tool list --show-version-specifiers) || die "'uv tool list' failed"
  for name in proton-bridge-mcp proton-bridge-mcp-readonly; do
    line=$(awk -v name="$name" '$1 == name' <<<"$installed")
    [[ -n $line ]] || continue
    # Unrelated projects use the same name; never replace one of those.
    [[ $line == *"git+$REPO"[]@#]* ]] || die "the installed $name does not come from $REPO; not touching it"
    found=1
    version=$(awk '{ sub(/^v/, "", $2); print $2 }' <<<"$line")
    if [[ $(printf '%s\n' "$version" "$latest" | sort -V | tail -n 1) == "$version" ]]; then
      echo "$name $version is up to date (latest release: $latest)."
    else
      echo "$name $version -> $latest"
      outdated+="$name "
      versions+="$version"$'\n'
    fi
  done
  [[ -n $found ]] || die "no uv tool install found for this user. Homebrew and pipx: see $REPO#install"
  [[ -n $outdated ]] || return 0

  oldest=$(sort -V <<<"${versions%$'\n'}" | head -n 1)
  changelog=$(curl -fsS --proto '=https' --max-time 30 "$RAW/v$latest/CHANGELOG.md") || die "can't download the changelog"
  echo
  # The sections after the oldest installed version, without control characters (terminal escapes).
  awk -v old="v$oldest" '/^## / { if ($2 == old) exit; show = 1 } show' <<<"$changelog" |
    LC_ALL=C tr -d '\000-\010\013-\037\177'
  echo

  [[ -t 0 ]] || die "not a terminal, so nothing was installed: run this yourself and confirm"
  read -r -p "Install $latest? [y/N] " answer || answer=""
  [[ $answer == [yY] || $answer == [yY][eE][sS] ]] || die "cancelled, nothing was installed"

  for name in $outdated; do
    spec="git+$REPO@v$latest"
    [[ $name != *-readonly ]] || spec+="#subdirectory=packages/readonly"
    uv tool install "$spec" || die "installing $name $latest failed"
  done

  echo
  echo "Done. Your config, pinned certificate and password are unchanged. Now:"
  for name in $outdated; do
    echo "  - test the login: $name status --check"
  done
  echo "  - restart what runs the server (a new Claude session, or the service): until then the old version keeps running"
}

main "$@"
