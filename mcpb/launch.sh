#!/bin/sh
# Starts the program for this computer. Windows doesn't use this script.
set -eu
case "$(uname -s)" in
  Darwin) system=darwin ;;
  Linux) system=linux ;;
  *) echo "image-advisor: no program for $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  arm64 | aarch64) arch=arm64 ;;
  x86_64 | amd64) arch=amd64 ;;
  *) echo "image-advisor: no program for $(uname -m)" >&2; exit 1 ;;
esac
exec "$(dirname "$0")/image-advisor_${system}_$arch" "$@"
