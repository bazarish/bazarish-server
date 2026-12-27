#!/bin/bash
# Bazarish project (c) 2026
# What is on at boot after an install, an upgrade, a removal and a purge. Run as root in a
# throwaway Debian container with systemd as its init:
#   enable-test.sh <dir with the .deb files>
set -euo pipefail

readonly kOut=$1
readonly kUnits=(bazarish-server-core.service bazarish-server-service.service bazarish-facade.service
    bazarish-admin-panel.service bazarish-gateway.service bazarish-gateway-front.path
    bazarish-portal-front.path)
readonly kDisabled=(bazarish-gateway.service bazarish-gateway-front.path)
readonly kPackages=(bazarish-server-core bazarish-server-service bazarish-facade bazarish-admin-panel
    bazarish-gateway bazarish-setup)
readonly kMarks=/var/lib/bazarish-removed
kWork=$(mktemp -d)
readonly kWork
export DEBIAN_FRONTEND=noninteractive

installPackages() {
    apt-get install -y -qq --reinstall "$@" > "$kWork/said" 2>&1 || { cat "$kWork/said" >&2; exit 1; }
}

# expect <step> <enabled|disabled> <unit>...
expect() {
    local -r step=$1 wanted=$2
    shift 2
    for unit in "$@"; do
        local found
        found=$(systemctl is-enabled "$unit" 2>/dev/null) || true
        if [ "$found" != "$wanted" ]; then
            echo "$step: $unit is ${found:-gone}, not $wanted" >&2
            exit 1
        fi
        if [ "$wanted" = enabled ] && ! systemctl is-active --quiet "$unit"; then
            echo "$step: $unit does not run" >&2
            exit 1
        fi
    done
    echo "$step: $wanted $*"
}

expectNoTrace() {
    if [ -n "$(systemctl list-units --all --no-legend 'bazarish*')" ] || [ -n "$(find /etc/systemd/system -name 'bazarish*')" ]; then
        echo "$1: a unit stays behind" >&2
        exit 1
    fi
}

nextVersion() {
    local -r unpacked=$kWork/$(basename "$1" .deb)
    dpkg-deb -R "$1" "$unpacked"
    local -r version=$(sed -n 's/^Version: //p' "$unpacked/DEBIAN/control")
    local -r next=$version.1
    sed -i "s/^Version: .*/Version: $next/; s/(= $version)/(= $next)/" "$unpacked/DEBIAN/control"
    dpkg-deb --root-owner-group -b "$unpacked" "$kWork/$(basename "$1")" > /dev/null
}

readonly kFirst=(./"$kOut"/bazarish-*.deb)
for deb in "${kFirst[@]}"; do
    nextVersion "$deb"
done

installPackages "${kFirst[@]}"
expect install enabled "${kUnits[@]}"
systemctl disable --quiet --now "${kDisabled[@]}"
installPackages "${kFirst[@]}"
expect reinstall disabled "${kDisabled[@]}"
installPackages "$kWork"/*.deb
expect upgrade disabled "${kDisabled[@]}"
expect upgrade enabled bazarish-server-core.service bazarish-server-service.service bazarish-portal-front.path

apt-get remove -y -qq "${kPackages[@]}" > /dev/null 2>&1
expectNoTrace removal
installPackages "$kWork"/*.deb
expect "install after a removal" enabled "${kUnits[@]}"
systemctl disable --quiet --now "${kDisabled[@]}"
installPackages "$kWork"/*.deb
expect "reinstall after that" disabled "${kDisabled[@]}"

apt-get purge -y -qq "${kPackages[@]}" > /dev/null 2>&1
expectNoTrace purge
if [ -e "$kMarks" ]; then
    echo "a purge leaves $kMarks" >&2
    exit 1
fi
installPackages "$kWork"/*.deb
expect "install after a purge" enabled "${kUnits[@]}"
