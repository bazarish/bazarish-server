#!/bin/sh
# Bazarish project (c) 2026
# Builds into /opt/bazarish-static the static libraries Alpine does not ship static, one at a
# time: deps.sh icu|sqlcipher|opus|qrencode.
set -eu

readonly kLibrary=${1:?usage: deps.sh icu|sqlcipher|opus|qrencode}

readonly kJobs=4
readonly kPrefix=/opt/bazarish-static
readonly kWork=/tmp/bazarish-static
readonly kIcu=79.1
readonly kSqlCipher=4.6.1
readonly kOpus=1.5.2
readonly kQrencode=4.1.1

mkdir -p "$kPrefix" "$kWork"

# fetch <url> <file> <sha256>
fetch() {
    wget -q -O "$kWork/$2" "$1"
    echo "$3  $kWork/$2" | sha256sum -c -s
}

case $kLibrary in
    icu)
        fetch "https://github.com/unicode-org/icu/releases/download/release-$kIcu/icu4c-$kIcu-sources.tgz" \
            icu-sources.tgz 06fa63ecb521048f8082f12ad988f6b678d90cbd88aafce24cbc94902b191d99
        fetch "https://github.com/unicode-org/icu/releases/download/release-$kIcu/icu4c-$kIcu-data.zip" \
            icu-data.zip b3a430009bb5fab77b1a4b98fab85cc8f887e26d4e4166121724298ae14d7224
        # A filter applies only to data built from its sources, so those replace the prebuilt archive.
        cd "$kWork" && tar xf icu-sources.tgz
        rm -rf icu/source/data && unzip -q icu-data.zip -d icu/source
        cd icu/source
        ICU_DATA_FILTER_FILE="$kPrefix/icu-filter.json" ./configure --prefix="$kPrefix" \
            --enable-static --disable-shared --with-data-packaging=static \
            --disable-tests --disable-samples --disable-extras --disable-layoutex
        make -j"$kJobs"
        make install
        ;;
    sqlcipher)
        fetch "https://github.com/sqlcipher/sqlcipher/archive/refs/tags/v$kSqlCipher.tar.gz" \
            sqlcipher.tar.gz d8f9afcbc2f4b55e316ca4ada4425daf3d0b4aab25f45e11a802ae422b9f53a3
        cd "$kWork" && tar xf sqlcipher.tar.gz && cd "sqlcipher-$kSqlCipher"
        ./configure --prefix="$kPrefix" --enable-static --disable-shared --disable-tcl \
            --enable-tempstore=yes CFLAGS="-DSQLITE_HAS_CODEC -DSQLITE_ENABLE_FTS5" LIBS="-lcrypto"
        make -j"$kJobs"
        make install
        ;;
    opus)
        fetch "https://downloads.xiph.org/releases/opus/opus-$kOpus.tar.gz" \
            opus.tar.gz 65c1d2f78b9f2fb20082c38cbe47c951ad5839345876e46941612ee87f9a7ce1
        cd "$kWork" && tar xf opus.tar.gz && cd "opus-$kOpus"
        ./configure --prefix="$kPrefix" --enable-static --disable-shared --disable-doc
        make -j"$kJobs"
        make install
        ;;
    qrencode)
        fetch "https://github.com/fukuchi/libqrencode/archive/refs/tags/v$kQrencode.tar.gz" \
            qrencode.tar.gz 5385bc1b8c2f20f3b91d258bf8ccc8cf62023935df2d2676b5b67049f31a049c
        cd "$kWork" && tar xf qrencode.tar.gz && cd "libqrencode-$kQrencode"
        # Its CMakeLists asks for a policy version this CMake no longer accepts.
        cmake -S . -B build -G Ninja -DCMAKE_INSTALL_PREFIX="$kPrefix" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
            -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DWITH_TOOLS=NO -DWITH_TESTS=NO
        cmake --build build -j "$kJobs"
        cmake --install build
        ;;
    *)
        echo "deps.sh: no library named $kLibrary" >&2
        exit 1
        ;;
esac

rm -rf "$kWork"
