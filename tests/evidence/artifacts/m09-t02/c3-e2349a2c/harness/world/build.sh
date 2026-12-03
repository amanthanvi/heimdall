#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
archive=${1:?absolute C3 archive path required}
digest=dc81f041d0e6cda5edec97e92f086e773594b67e9bab152cc776580ddc5da26d
tag=hm-m09-eval-c3:e2349a2c
test "$(shasum -a 256 < "$archive" | cut -d' ' -f1)" = "$digest"
if docker image inspect "$tag" >/dev/null 2>&1; then
    echo 'Refusing to replace an existing image tag.' >&2
    exit 1
fi
ctx=$(mktemp -d "$PWD/build-context.XXXXXX")
trap 'rm -rf -- "$ctx"' EXIT
cp Dockerfile "$ctx/"
cp -R container "$ctx/"
cp "$archive" "$ctx/archive.tar.gz"
docker build --platform linux/arm64 --iidfile "$ctx/image.id" -t "$tag" "$ctx"
docker image inspect "$tag" --format '{{.Id}}' >image.id
