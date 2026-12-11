#!/bin/sh
# Bazarish project (c) 2026
# Runs inside the static builder: build.sh <source tree> <build dir>; builds and tests.
set -eu

readonly kSource=${1:?usage: build.sh <source tree> <build dir>}
readonly kBuild=${2:?usage: build.sh <source tree> <build dir>}
readonly kJobs=${BAZARISH_JOBS:-4}
readonly kPrefix=/opt/bazarish-static
# musl gives a thread 128 KiB of stack unless the program says otherwise.
readonly kThreadStack=8388608
readonly kTestUser=bazarish-test

git config --global --add safe.directory '*'
here=$(cd "$(dirname "$0")" && pwd)

cmake -S "$kSource" -B "$kBuild" -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PROJECT_INCLUDE="$here/static-only.cmake" \
    -DCMAKE_PREFIX_PATH="$kPrefix" \
    -DSQLCIPHER_LIBRARY="$kPrefix/lib/libsqlcipher.a" \
    -DSQLCIPHER_INCLUDE_DIR="$kPrefix/include" \
    -DOPUS_LIBRARY="$kPrefix/lib/libopus.a" \
    -DCMAKE_EXE_LINKER_FLAGS="-static -Wl,-z,stack-size=$kThreadStack -Wl,--whole-archive /usr/lib/libmimalloc.a -Wl,--no-whole-archive"
cmake --build "$kBuild" -j"$kJobs"
if [ "$(id -u)" != 0 ]; then
    ctest --test-dir "$kBuild" -j"$kJobs" --output-on-failure
    exit 0
fi
# The tests that take a file's permissions away expect them to hold, and root ignores them.
if ! id "$kTestUser" > /dev/null 2>&1; then
    adduser -D -H "$kTestUser"
fi
mkdir -p "$kBuild/Testing/Temporary"
chmod -R a+rwX "$kBuild"
su "$kTestUser" -s /bin/sh -c "cd /tmp && HOME=/tmp ctest --test-dir '$kBuild' -j$kJobs --output-on-failure"
