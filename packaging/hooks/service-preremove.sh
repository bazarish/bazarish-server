if isRemoval "$1"; then
    stopService @UNIT@
    if [ "$(initSystem)" = systemd ]; then
        case @KIND@ in
            gateway) systemctl disable --now bazarish-gateway-front.path ;;
            server-service) systemctl disable --now bazarish-portal-front.path ;;
        esac
    fi
fi
