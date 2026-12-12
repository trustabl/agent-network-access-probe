#!/usr/bin/env bash
# Release gate check for the plain install path, run by .github/workflows/release.yml
# against a release that is still a pre-release, BEFORE it is promoted to "latest".
#
#   scripts/release-gate.sh <tag> <fixture-dir>
#
# Downloads every archive from the public release URL (no token, as a user
# would), verifies each against checksums.txt, runs the one that fits this
# machine on the fixture and checks what it found. The GitHub Action and the MCP
# server are gated by their own jobs in release.yml.
set -euo pipefail

TAG="${1:?usage: release-gate.sh <tag> <fixture-dir>}"
FIXTURE="$(cd "${2:?fixture-dir}" && pwd)"
VNUM="${TAG#v}"
URL="https://github.com/trustabl/agent-network-access-probe/releases/download/${TAG}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fail() { echo "::error::release gate ($TAG): $*" >&2; exit 1; }
raw() { curl -fsSL --retry 3 "$1"; }

raw "$URL/checksums.txt" > "$WORK/checksums.txt"
for t in darwin_amd64.tar.gz darwin_arm64.tar.gz linux_amd64.tar.gz linux_arm64.tar.gz windows_amd64.zip; do
  a="autofix_${VNUM}_${t}"
  grep -q "  ${a}\$" "$WORK/checksums.txt" || fail "$a is not listed in checksums.txt"
  raw "$URL/$a" > "$WORK/$a"
  want="$(awk -v a="$a" '$2 == a { print $1 }' "$WORK/checksums.txt")"
  if command -v sha256sum >/dev/null; then got="$(sha256sum "$WORK/$a" | cut -d' ' -f1)"; else got="$(shasum -a 256 "$WORK/$a" | cut -d' ' -f1)"; fi
  [ "$want" = "$got" ] || fail "checksum mismatch for $a"
  echo "checksum verified: $a"
done

case "$(uname -s)" in
  Linux)  os=linux ;;
  Darwin) os=darwin ;;
  *)      os=windows ;;
esac
case "$(uname -m)" in aarch64|arm64) arch=arm64 ;; *) arch=amd64 ;; esac
if [ "$os" = windows ]; then
  exe="$WORK/bin/autofix.exe"
  powershell -NoProfile -Command "Expand-Archive -Force -Path '$(cygpath -w "$WORK/autofix_${VNUM}_windows_amd64.zip")' -DestinationPath '$(cygpath -w "$WORK/bin")'"
else
  exe="$WORK/bin/autofix"
  mkdir -p "$WORK/bin"
  tar -xzf "$WORK/autofix_${VNUM}_${os}_${arch}.tar.gz" -C "$WORK/bin"
fi
"$exe" version | grep -qF "$VNUM" || fail "binary is not $TAG: $("$exe" version | head -1)"

# static scan of the fixture: finds the host in the code and reports findings
mkdir "$WORK/fixture"; cp "$FIXTURE"/*.py "$WORK/fixture/"
cd "$WORK/fixture"
"$exe" fix --source . --no-sign --output json > /dev/null || fail "autofix fix exited $?"
jq -e '(.findings | length) >= 1' probe.findings.json > /dev/null || fail "no findings for the fixture"
jq -e '[.network_calls[] | "\(.host):\(.port)"] | index("api.example.com:443")' autofix-attestation.json > /dev/null \
  || fail "api.example.com:443 is not in the allow list"
echo "release gate passed for $TAG"
