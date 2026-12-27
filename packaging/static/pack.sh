#!/bin/bash
# Bazarish project (c) 2026
# Runs inside the static builder after build.sh: pack.sh <source tree> <build dir> <output dir>.
set -euo pipefail
umask 022

readonly kSource=$(realpath "${1:?usage: pack.sh <source tree> <build dir> <output dir>}")
readonly kBuild=$(realpath "${2:?usage: pack.sh <source tree> <build dir> <output dir>}")
mkdir -p "${3:?usage: pack.sh <source tree> <build dir> <output dir>}"
readonly kOut=$(realpath "$3")
case $(uname -m) in
    x86_64) readonly kArch=amd64 ;;
    aarch64) readonly kArch=arm64 ;;
    *) echo "pack.sh: no package is made for $(uname -m)" >&2; exit 1 ;;
esac

. "$(dirname "$0")/packlib.sh"
cd "$kSource"
packVersion
readonly kStages=$kBuild/packages
readonly kNotices=packaging/static/THIRD-PARTY-NOTICES
rm -rf "$kStages"

# openSUSE keeps certbot's timer, SELinux hosts the port tool and Alpine the cron service in
# packages of their own.
readonly kFrontNeeds=(nginx certbot "rpm:(certbot-systemd-timer if suse-release)"
    "rpm:(policycoreutils-python-utils if selinux-policy)" apk:busybox-openrc)

# service <package> <kind> <built program> <summary> <description> <needs links: yes|no> [<dependency>...]
service() {
    local -r stage=$kStages/$1
    local -r program=/usr/libexec/$1/$(basename "$3")
    # SELinux gives a service its own domain from libexec, not from lib.
    stripInto "$kBuild/$3" "$stage/payload$program"
    licensesInto "$stage" "$1" "$kNotices"
    install -D -m 0644 "packaging/$1.service" "$stage/systemd/$1.service"
    local condition=":"
    if [ "$6" = yes ]; then
        condition="/usr/bin/bazarish-setup ready $2"
    fi
    local ready=
    if [ "$2" = gateway ] || [ "$2" = admin-panel ]; then
        ready=/var/lib/bazarish/$2/manage.token
    fi
    mkdir -p "$stage/openrc"
    openRcScript "$stage/openrc/$1" "$4" "$program" "$2.json" "$1" "$condition" "$ready"
    hookSet "$stage/hooks" "s/@KIND@/$2/; s/@UNIT@/$1/" "$kHooks/service-postinstall.sh" \
        "$kHooks/service-preremove.sh"
    nfpmPack "$1" "$stage" "$stage/hooks" "$kOut" "$4" "$5" bazarish-setup@ "${@:7}"
}

tree() {
    mkdir -p "$kStages/$1/payload/usr/share/$1/$3"
    cp -r "$2/." "$kStages/$1/payload/usr/share/$1/$3/"
}

stripInto "$kBuild/setup/bazarish-setup" "$kStages/bazarish-setup/payload/usr/bin/bazarish-setup"
licensesInto "$kStages/bazarish-setup" bazarish-setup "$kNotices"
install -D -m 0644 README.md "$kStages/bazarish-setup/payload/usr/share/doc/bazarish-setup/README.md"
install -D -m 0755 packaging/openrc/bazarish-front "$kStages/bazarish-setup/openrc/bazarish-front"
install -D -m 0755 packaging/openrc/bazarish-certbot "$kStages/bazarish-setup/daily/bazarish-certbot"
hookSet "$kStages/bazarish-setup/hooks" "" "$kHooks/setup-postinstall.sh" "$kHooks/setup-preremove.sh"
nfpmPack bazarish-setup "$kStages/bazarish-setup" "$kStages/bazarish-setup/hooks" "$kOut" \
    "Bazarish service setup" \
    "Writes the configs and keys of the Bazarish services and links them, here and across hosts." \
    ca-certificates

service bazarish-server-core server-core server-core/bazarish-server-core \
    "Bazarish server core" "Message delivery and mailboxes; federation over I2P." yes
tree bazarish-server-service server-service/portal portal
install -D -m 0644 packaging/front/bazarish-portal-front.path \
    "$kStages/bazarish-server-service/systemd/bazarish-portal-front.path"
install -D -m 0644 packaging/front/bazarish-portal-front.service \
    "$kStages/bazarish-server-service/systemd/bazarish-portal-front.service"
service bazarish-server-service server-service server-service/bazarish-server-service \
    "Bazarish server service" "Accounts, registration and the service portal of a Bazarish server." yes "${kFrontNeeds[@]}"
service bazarish-facade facade facade-http/bazarish-facade-http \
    "Bazarish facade" "The I2P address clients reach a Bazarish server at." yes
tree bazarish-admin-panel admin-panel/web web
service bazarish-admin-panel admin-panel admin-panel/bazarish-admin-panel \
    "Bazarish admin panel" "The web panel that runs the Bazarish services of one server." no
install -D -m 0644 gateway/README.md \
    "$kStages/bazarish-gateway/payload/usr/share/doc/bazarish-gateway/README.md"
mkdir -p "$kStages/bazarish-gateway/payload/usr/libexec/bazarish-gateway/web"
cp -r gateway/web/. "$kStages/bazarish-gateway/payload/usr/libexec/bazarish-gateway/web/"
tree bazarish-gateway gateway/cover cover
install -D -m 0644 packaging/front/bazarish-gateway-front.path \
    "$kStages/bazarish-gateway/systemd/bazarish-gateway-front.path"
install -D -m 0644 packaging/front/bazarish-gateway-front.service \
    "$kStages/bazarish-gateway/systemd/bazarish-gateway-front.service"
service bazarish-gateway gateway gateway/bazarish-gateway \
    "Bazarish gateway" "Runs the I2P router for Bazarish clients that do not run their own." no "${kFrontNeeds[@]}"
ls -la "$kOut"
