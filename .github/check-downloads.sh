#!/usr/bin/env bash
# Checks the six downloads that GoReleaser put in dist: their names, checksums and
# contents, what they were built from, and that the one for this computer works.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "check-downloads: $*" >&2; exit 1; }

(cd dist && sha256sum --check --strict checksums.txt)
files=$(printf 'image-advisor_%s\n' {darwin,linux}_{amd64,arm64}.tar.gz windows_{amd64,arm64}.zip)
[ "$(awk '{ print $2 }' dist/checksums.txt | LC_ALL=C sort)" = "$files" ] || fail "checksums.txt does not list exactly the six downloads"
version=$(jq -r .version dist/metadata.json)
# A release sets VERSION to the version that was asked for.
[ -z "${VERSION-}" ] || [ "v$version" = "$VERSION" ] || fail "built version $version instead of $VERSION"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
commit=$(git rev-parse HEAD)
for system in darwin linux windows; do
  for arch in amd64 arm64; do
    name=image-advisor_${system}_${arch}
    mkdir "$work/$name"
    program=image-advisor
    if [ "$system" = windows ]; then
      program=image-advisor.exe
      unzip -q "dist/$name.zip" -d "$work/$name"
    else
      tar -xzf "dist/$name.tar.gz" -C "$work/$name"
    fi
    got=$(cd "$work/$name" && find . -type f | LC_ALL=C sort | tr '\n' ' ')
    [ "$got" = "./LICENSE ./README.md ./THIRD_PARTY_LICENSES.txt ./$program " ] || fail "$name has $got"
    for file in LICENSE README.md THIRD_PARTY_LICENSES.txt; do
      cmp "$file" "$work/$name/$file"
    done
    info=$(go version -m "$work/$name/$program")
    for want in "GOOS=$system" "GOARCH=$arch" "vcs.revision=$commit" "vcs.modified=false"; do
      grep -qF "$want" <<< "$info" || fail "$name was not built with $want"
    done
    # Every module in the program has to be in the list of licences.
    while read -r module at; do
      grep -qF "$module $at (" THIRD_PARTY_LICENSES.txt || fail "$name: no licence for $module $at"
    done < <(awk '$1 == "dep" { print $2, $3 }' <<< "$info")
    echo "$name is good"
  done
done

# The update command has to find the right file for each system, and the program in it.
IMAGE_ADVISOR_DIST="$PWD/dist" CGO_ENABLED=0 go test -trimpath -count=1 -run '^TestRealDownloads$' ./internal/update

IMAGE_ADVISOR_PROGRAM="$work/image-advisor_$(go env GOHOSTOS)_$(go env GOHOSTARCH)/image-advisor"
export IMAGE_ADVISOR_PROGRAM
got=$("$IMAGE_ADVISOR_PROGRAM" version)
[ "$got" = "$version" ] || fail "the program says it is version $got, not $version"
echo "version $got"
# The same settings as in .goreleaser.yaml, so that Go doesn't compile everything again.
CGO_ENABLED=0 go test -trimpath -count=1 -run '^TestRealProgram$' .
