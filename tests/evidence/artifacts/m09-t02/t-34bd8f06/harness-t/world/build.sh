#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
archive=${1:?absolute C3 archive path required}
digest=ce463b1530fab8e70dc91a965cfd590824571cadc96e76f81f96058345249219
tag=hm-m09-eval-t:34bd8f06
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
