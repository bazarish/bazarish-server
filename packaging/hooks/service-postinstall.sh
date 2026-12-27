readonly kKind=@KIND@
readonly kUnit=@UNIT@

case "$1" in
    abort-*) exit 0 ;;
esac
reloadUnits
bazarish-setup init "$kKind"
if isFirstInstall "$@"; then
    if bazarish-setup ready "$kKind"; then
        enableService "$kUnit"
    elif [ "$(initSystem)" = systemd ]; then
        systemctl enable "$kUnit.service"
    elif [ "$(initSystem)" = openrc ]; then
        rc-update add "$kUnit" default > /dev/null
    fi
elif bazarish-setup ready "$kKind"; then
    restartIfEnabled "$kUnit"
fi
case $(initSystem)-$kKind in
    systemd-gateway) readonly kFront=bazarish-gateway-front.path ;;
    systemd-server-service) readonly kFront=bazarish-portal-front.path ;;
    openrc-gateway | openrc-server-service) readonly kFront=bazarish-front ;;
    *) exit 0 ;;
esac
if [ "$(initSystem)" = systemd ]; then
    if isFirstInstall "$@"; then
        systemctl enable --now "$kFront"
    fi
elif isFirstInstall "$@"; then
    rc-update add "$kFront" default > /dev/null
    rc-service "$kFront" restart
else
    restartIfEnabled "$kFront"
fi
