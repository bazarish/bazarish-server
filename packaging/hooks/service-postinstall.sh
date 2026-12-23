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
if [ "$(initSystem)" = openrc ] && { [ "$kKind" = gateway ] || [ "$kKind" = server-service ]; }; then
    rc-update add bazarish-front default > /dev/null
    rc-service bazarish-front restart
fi
if [ "$kKind" = gateway ] && [ "$(initSystem)" = systemd ]; then
    systemctl enable --now bazarish-gateway-front.path
fi
if [ "$kKind" = server-service ] && [ "$(initSystem)" = systemd ]; then
    systemctl enable --now bazarish-portal-front.path
fi
