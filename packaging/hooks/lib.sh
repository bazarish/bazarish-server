# Bazarish project (c) 2026
# Shared by every hook; the package build puts it in front of each.

initSystem() {
    if [ -d /run/systemd/system ]; then
        echo systemd
    elif [ -d /run/openrc ]; then
        echo openrc
    else
        echo none
    fi
}

addServiceUser() {
    if getent passwd bazarish > /dev/null; then
        return 0
    fi
    if command -v useradd > /dev/null; then
        useradd --system --user-group --home-dir /var/lib/bazarish --no-create-home \
            --shell /sbin/nologin bazarish
    else
        addgroup -S bazarish
        adduser -S -D -H -h /var/lib/bazarish -s /sbin/nologin -G bazarish bazarish
    fi
}

reloadUnits() {
    if [ "$(initSystem)" = systemd ]; then
        systemctl daemon-reload
    fi
}

# enableService <unit>: on at boot from now on, and running now.
enableService() {
    case $(initSystem) in
        systemd)
            systemctl enable --now "$1.service"
            ;;
        openrc)
            rc-update add "$1" default > /dev/null
            rc-service "$1" start
            ;;
    esac
}

# restartIfEnabled <unit>
restartIfEnabled() {
    case $(initSystem) in
        systemd)
            if systemctl is-enabled --quiet "$1.service"; then
                systemctl restart "$1.service"
            fi
            ;;
        openrc)
            if [ -e "/etc/runlevels/default/$1" ]; then
                rc-service "$1" restart
            fi
            ;;
    esac
}

# stopService <unit>: stopped and off at boot, for a package going away.
stopService() {
    case $(initSystem) in
        systemd)
            systemctl disable --now "$1.service"
            ;;
        openrc)
            rc-service --ifstarted "$1" stop
            if [ -e "/etc/runlevels/default/$1" ]; then
                rc-update del "$1" default > /dev/null
            fi
            ;;
    esac
}

# The first argument says what the package manager is doing: dpkg names it, rpm counts the
# installed copies, and the apk hooks are told by the package build.
isFirstInstall() {
    case "$1" in
        configure) [ -z "${2:-}" ] ;;
        1 | apk-install) true ;;
        *) false ;;
    esac
}

isRemoval() {
    case "$1" in
        remove | 0 | apk-remove) true ;;
        *) false ;;
    esac
}
