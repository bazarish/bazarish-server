#!/bin/bash
# Bazarish project (c) 2026
# Sourced by the pack scripts: one payload, packed as deb and rpm with systemd units and as apk
# with OpenRC scripts. Needs nfpm.

readonly kPackFormats=(deb rpm apk)
readonly kHooks=$(cd "$(dirname "${BASH_SOURCE[0]}")/../hooks" && pwd)
readonly kOpenRcTemplate=$(cd "$(dirname "${BASH_SOURCE[0]}")/../openrc" && pwd)/service.in
readonly kLogRotation=$(cd "$(dirname "${BASH_SOURCE[0]}")/../openrc" && pwd)/logrotate.in

# Sets kVersion from the nearest vX.Y.Z or vX.Y.Z-rc tag, 0.0.0 without one, and kRelease from the
# commits since it.
packVersion() {
    local described
    if described=$(git describe --tags --long --match 'v[0-9]*' 2>/dev/null); then
        local -r tag=${described%-*-g*}
        if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]*)?$ ]]; then
            echo "a release tag is v and three numbers, as in v1.2.3 or v1.2.3-rc: $tag" >&2
            exit 1
        fi
        local since=${described#"$tag"-}
        kVersion=${tag#v}
        kRelease=${since%%-*}
    else
        kVersion=0.0.0
        kRelease=$(git rev-list --count HEAD)
    fi
    readonly kVersion kRelease
}

# versionFor <format>: a candidate is older than its release only as 1.2.3~rc, for apk as 1.2.3_rc.
versionFor() {
    case $1 in
        deb | rpm) echo "$(tr - '~' <<< "$kVersion")-$kRelease" ;;
        apk) echo "$(tr - _ <<< "$kVersion")-r$kRelease" ;;
    esac
}

# dependsOn <format> <package>: this build of another package, in the format's own spelling.
dependsOn() {
    case $1 in
        deb) echo "$2 (= $(versionFor deb))" ;;
        rpm) echo "$2 = $(versionFor rpm)" ;;
        apk) echo "$2=$(versionFor apk)" ;;
    esac
}

# writeHook <file> <apk argument or empty> <sed script> <body>...
writeHook() {
    local -r file=$1 apkArgument=$2 edits=$3
    shift 3
    {
        printf '#!/bin/sh\nset -e\n'
        if [ -n "$apkArgument" ]; then
            printf 'set -- %s "$@"\n' "$apkArgument"
        fi
        cat "$kHooks/lib.sh"
        for body in "$@"; do
            sed "$edits" "$body"
        done
    } > "$file"
}

# openRcScript <file> <description> <program> <config> <unit> <condition> [<file that appears once it answers>]
openRcScript() {
    sed -e "s|@DESCRIPTION@|$2|" -e "s|@PROGRAM@|$3|" -e "s|@CONFIG@|$4|" -e "s|@UNIT@|$5|" \
        -e "s|@CONDITION@|$6|" -e "s|@READY@|${7:-}|" "$kOpenRcTemplate" > "$1"
}

# nfpmPack <name> <stage> <hooks dir> <out dir> <summary> <description> <dependency>...
# The stage holds the payload under payload/, the init files under systemd/ and openrc/ and
# Alpine's daily jobs under daily/; an OpenRC script brings the rotation of its log. A dependency
# is a package name, name@ for this very build of it, or format:name for that format alone.
nfpmPack() {
    local -r name=$1 stage=$2 hooks=$3 out=$4 summary=$5 description=$6
    shift 6
    local dependencies=("$@")
    if [ -d "$stage/openrc" ]; then
        dependencies+=(apk:logrotate)
    fi
    local -r config=$stage/nfpm.yaml
    {
        echo "name: $name"
        echo "arch: $kArch"
        echo "platform: linux"
        echo "version: $kVersion"
        echo "release: $kRelease"
        echo "maintainer: Bazarish <gusto@bazari.sh>"
        echo "homepage: https://bazarish.org"
        echo "license: GPL-3.0-only"
        echo "description: |-"
        echo "  $summary"
        echo "  $description"
        echo "contents:"
        (cd "$stage/payload" && find . \( -type f -o -type l \) | sort) | while read -r found; do
            local path=${found#./}
            local target=/$path
            if [ -L "$stage/payload/$path" ]; then
                echo "  - src: $(readlink "$stage/payload/$path")"
                echo "    dst: $target"
                echo "    type: symlink"
            else
                echo "  - src: $stage/payload/$path"
                echo "    dst: $target"
            fi
        done
        for unit in "$stage"/systemd/*; do
            if [ ! -e "$unit" ]; then
                continue
            fi
            for format in deb rpm; do
                echo "  - src: $unit"
                echo "    dst: /usr/lib/systemd/system/$(basename "$unit")"
                echo "    packager: $format"
            done
        done
        for script in "$stage"/openrc/* "$stage"/daily/*; do
            if [ ! -e "$script" ]; then
                continue
            fi
            local target=/etc/init.d
            if [ "$(basename "$(dirname "$script")")" = daily ]; then
                target=/etc/periodic/daily
            fi
            echo "  - src: $script"
            echo "    dst: $target/$(basename "$script")"
            echo "    packager: apk"
            echo "    file_info:"
            echo "      mode: 0755"
        done
        for script in "$stage"/openrc/*; do
            if [ ! -e "$script" ]; then
                continue
            fi
            local rotation=$stage/$(basename "$script").logrotate
            sed "s|@UNIT@|$(basename "$script")|" "$kLogRotation" > "$rotation"
            echo "  - src: $rotation"
            echo "    dst: /etc/logrotate.d/$(basename "$script")"
            echo "    type: config|noreplace"
            echo "    packager: apk"
        done
        echo "overrides:"
        for format in "${kPackFormats[@]}"; do
            echo "  $format:"
            echo "    depends:"
            for dependency in "${dependencies[@]}"; do
                if [ "${dependency%@}" != "$dependency" ]; then
                    echo "      - \"$(dependsOn "$format" "${dependency%@}")\""
                elif [ "${dependency#*:}" != "$dependency" ]; then
                    if [ "$format" = "${dependency%%:*}" ]; then
                        echo "      - \"${dependency#*:}\""
                    fi
                else
                    echo "      - $dependency"
                fi
            done
            echo "    scripts:"
            for hook in "$hooks/$format"/*; do
                if [ -e "$hook" ] && [ "$(basename "$hook")" != postupgrade ]; then
                    echo "      $(basename "$hook"): $hook"
                fi
            done
        done
        if [ -f "$hooks/apk/postupgrade" ]; then
            echo "apk:"
            echo "  scripts:"
            echo "    postupgrade: $hooks/apk/postupgrade"
        fi
    } > "$config"
    mkdir -p "$out"
    nfpm package -f "$config" --packager deb --target "$out/" > /dev/null
    nfpm package -f "$config" --packager rpm --target "$out/" > /dev/null
    # apk finds a package in a repository by this name alone.
    nfpm package -f "$config" --packager apk \
        --target "$out/$name-$(versionFor apk).apk" > /dev/null
}

# hookSet <dir> <sed script> <postinstall body> [<preremove body>]: the hooks of one package in
# every format's layout.
hookSet() {
    local -r dir=$1 edits=$2 install=$3 remove=${4:-}
    mkdir -p "$dir/deb" "$dir/rpm" "$dir/apk"
    for format in deb rpm; do
        writeHook "$dir/$format/postinstall" "" "$edits" "$install"
        writeHook "$dir/$format/postremove" "" "$edits" "$kHooks/postremove.sh"
    done
    writeHook "$dir/apk/postinstall" apk-install "$edits" "$install"
    writeHook "$dir/apk/postupgrade" apk-upgrade "$edits" "$install"
    if [ -n "$remove" ]; then
        writeHook "$dir/deb/preremove" "" "$edits" "$remove"
        writeHook "$dir/rpm/preremove" "" "$edits" "$remove"
        writeHook "$dir/apk/preremove" apk-remove "$edits" "$remove"
    fi
}

# licensesInto <stage> <package> <notices>: the licence, and the notices of what is linked in.
licensesInto() {
    install -D -m 0644 LICENSE "$1/payload/usr/share/doc/$2/LICENSE"
    install -D -m 0644 "$3" "$1/payload/usr/share/doc/$2/THIRD-PARTY-NOTICES"
}

# stripInto <built program> <installed path>
stripInto() {
    install -D -m 0755 "$1" "$2"
    strip --strip-unneeded "$2"
}
