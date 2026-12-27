readonly kKind=@KIND@
readonly kUnit=@UNIT@

case "$1" in
    abort-*) exit 0 ;;
esac
reloadUnits
bazarish-setup init "$kKind"
kFirst=no
if isFirstInstall "$@"; then
    kFirst=yes
fi
readonly kFirst
if [ "$kFirst" = yes ]; then
    if bazarish-setup ready "$kKind"; then
        enableService "$kUnit"
    else
        enableAtBoot "$kUnit"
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
    if [ "$kFirst" = yes ]; then
        systemctl enable --now "$kFront"
    fi
elif [ "$kFirst" = yes ]; then
    rc-update add "$kFront" default > /dev/null
    rc-service "$kFront" restart
else
    restartIfEnabled "$kFront"
fi
