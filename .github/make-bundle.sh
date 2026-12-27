#!/usr/bin/env bash
# Puts the programs from dist into one MCP bundle, dist/image-advisor.mcpb, and writes
# dist/server.json, which lists it in the MCP registry. Run check-downloads.sh first.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "make-bundle: $*" >&2; exit 1; }

version=$(jq -r .version dist/metadata.json)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Windows on Arm runs the amd64 program, so the bundle needs no way to choose there.
mkdir -p "$work/bundle/server"
for name in image-advisor_{darwin,linux}_{amd64,arm64}; do
  tar -xOzf "dist/$name.tar.gz" image-advisor > "$work/bundle/server/$name"
done
unzip -p dist/image-advisor_windows_amd64.zip image-advisor.exe > "$work/bundle/server/image-advisor_windows_amd64.exe"
cp mcpb/launch.sh "$work/bundle/server/"
chmod 755 "$work"/bundle/server/*
cp LICENSE README.md THIRD_PARTY_LICENSES.txt "$work/bundle/"
jq --arg version "$version" '.version = $version' mcpb/manifest.json > "$work/bundle/manifest.json"

# The tool that installs bundles can't read entries for folders, so -D leaves them out.
rm -f dist/image-advisor.mcpb
(cd "$work/bundle" && zip -q -X -D -r "$work/image-advisor.mcpb" .)
if unzip -Z1 "$work/image-advisor.mcpb" | grep '/$'; then fail "the bundle has entries for folders"; fi

# The launcher has to pick the right program on each computer and pass on the arguments.
mkdir "$work/fake" "$work/bin"
cp mcpb/launch.sh "$work/fake/"
for name in image-advisor_{darwin,linux}_{amd64,arm64}; do
  printf '#!/bin/sh\necho %s "$@"\n' "$name" > "$work/fake/$name"
done
# shellcheck disable=SC2016 # the variables are for the script it writes
printf '#!/bin/sh\nif [ "$1" = -s ]; then echo "$SYSTEM"; else echo "$MACHINE"; fi\n' > "$work/bin/uname"
chmod 755 "$work"/fake/* "$work/bin/uname"
while read -r system machine want; do
  got=$(SYSTEM=$system MACHINE=$machine PATH="$work/bin:$PATH" "$work/fake/launch.sh" mcp)
  [ "$got" = "image-advisor_$want mcp" ] || fail "on $system $machine the launcher starts $got"
done <<< "Darwin arm64 darwin_arm64
Darwin x86_64 darwin_amd64
Linux aarch64 linux_arm64
Linux x86_64 linux_amd64"

# Starts the program for this computer from the finished bundle, the way a client does.
unzip -q "$work/image-advisor.mcpb" -d "$work/installed folder"
IMAGE_ADVISOR_PROGRAM="$work/installed folder/server/launch.sh" CGO_ENABLED=0 go test -trimpath -count=1 -run '^TestRealProgram$' .

mv "$work/image-advisor.mcpb" dist/
sum=$(sha256sum dist/image-advisor.mcpb | awk '{ print $1 }')
echo "$sum  image-advisor.mcpb" >> dist/checksums.txt
jq --arg version "$version" --arg sum "$sum" '.version = $version
  | .packages[0].identifier = .repository.url + "/releases/download/v" + $version + "/image-advisor.mcpb"
  | .packages[0].fileSha256 = $sum' mcpb/server.json > dist/server.json
echo "made image-advisor.mcpb $version"
