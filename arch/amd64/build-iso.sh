#!/bin/sh
# ArmaniOS amd64: wrapper na wieloplatformowy linux/build-iso.sh.
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
exec "$HERE/../../linux/build-iso.sh" amd64
